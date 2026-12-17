// SPDX-License-Identifier: GPL-2.0
/*
 * path-remapper: loads path remapping rules into the kernel.
 *
 * At load time the module reads its configuration file and parses it into
 * an in-kernel rule table. The file is taken from, in order of preference:
 *
 *   1. the "config_path" module parameter,
 *   2. the PATH_REMAPPER_CONFIG environment variable of the process loading
 *      the module (e.g. "PATH_REMAPPER_CONFIG=/x.conf insmod ..."),
 *   3. /etc/path-remapper.
 *
 * Every non-blank line of the file is one rule:
 *
 *   <d><prefix><d><path glob><d><remapped path><d><options><d><exe glob><d><cmdline glob><d>
 *
 * where <d> is the delimiter, i.e. the first character of the line, and
 * <options> lists the syscalls the rule applies to ("openat,read"). Syscall
 * names are validated against the kernel's syscall tables, native and 32-bit
 * compat, and stored as a bitmap indexed by syscall number (see
 * pr_syscalls_table.h): a name is that syscall in every ABI that has it. An "access=<mode>" option among
 * them says which opens the rule redirects: "ro" (the default) only opens
 * that read, "rw" every open. A "scope=<scope>" option says which processes
 * it redirects: "host" (the default) only those in the host's mount
 * namespace and root directory, "all" every process.
 *
 * The rule table is exported read-only through ioctls on /dev/path-remapper
 * (see include/path_remapper.h); a privileged caller may also ask for the
 * file to be re-read. The loaded rules also drive the syscall interception
 * in pr_hook.c, which logs when a syscall touches a matching file.
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/bitmap.h>
#include <linux/capability.h>
#include <linux/ctype.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kernel.h>
#include <linux/kernel_read_file.h>
#include <linux/miscdevice.h>
#include <linux/mm.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/vmalloc.h>

#include "pr_internal.h"

/* Config field lengths fit the glob matcher's fixed scratch (checked once). */
static_assert(PR_STR_MAX <= PR_GLOB_MAX_TOKENS);

#define PR_MAX_FILE_SIZE	(1 << 20)	/* 1 MiB of configuration */
#define PR_MAX_ENV_SIZE		(256 << 10)	/* environment scanned at load */

static const char *const pr_field_names[PR_NR_FIELDS] = {
	"prefix", "path glob", "remapped path", "options", "exe glob",
	"cmdline glob",
};

static char *config_path;
module_param(config_path, charp, 0444);
MODULE_PARM_DESC(config_path,
		 "Configuration file (default: $" PR_CONFIG_ENV " of the loading process, else " PR_DEFAULT_CONFIG ")");

/*
 * pr_cfg is RCU-protected: the syscall hooks read it from atomic context.
 * Writers (load/reload) serialize on pr_write_lock, publish with
 * rcu_assign_pointer(), then free the old config after a grace period.
 */
static struct pr_config __rcu *pr_cfg;
static DEFINE_MUTEX(pr_write_lock);
static u32 pr_generation;
static atomic64_t pr_matches = ATOMIC64_INIT(0);

struct pr_config *pr_config_rcu(void)
{
	return rcu_dereference(pr_cfg);
}

void pr_account_match(void)
{
	atomic64_inc(&pr_matches);
}

static void pr_config_free(struct pr_config *cfg)
{
	unsigned int i;

	if (!cfg)
		return;
	for (i = 0; i < cfg->nr_rules; i++)
		kfree(cfg->rules[i]);
	kvfree(cfg->rules);
	kfree(cfg->source);
	kfree(cfg);
}

/* A value a keyed option ("access=", "scope=") accepts, and what it means. */
struct pr_opt_value {
	const char *name;
	u32 value;
};

static const struct pr_opt_value pr_access_modes[] = {
#define PR_ACCESS_MODE(name, classes) { name, classes },
	PR_ACCESS_MODES
#undef PR_ACCESS_MODE
};

static const struct pr_opt_value pr_scopes[] = {
#define PR_SCOPE(name, scope) { name, scope },
	PR_SCOPES
#undef PR_SCOPE
};

static const struct pr_opt_value pr_actions[] = {
#define PR_ACTION(name, action) { name, action },
	PR_ACTIONS
#undef PR_ACTION
};

/*
 * The "<key>=<value>" options <options> may hold, each at most once, besides
 * the syscall names. what names the value in error messages.
 */
static const struct pr_opt_key {
	const char *key;		/* with its '=' */
	const char *what;
	const struct pr_opt_value *values;
	unsigned int nr_values;
	u32 dflt;			/* when the rule doesn't say */
	size_t offset;			/* of the u32 in struct pr_rule */
} pr_opt_keys[] = {
	{ "access=", "access mode", pr_access_modes,
	  ARRAY_SIZE(pr_access_modes), PR_ACCESS_RO,
	  offsetof(struct pr_rule, access) },
	{ "scope=", "scope", pr_scopes, ARRAY_SIZE(pr_scopes), PR_SCOPE_HOST,
	  offsetof(struct pr_rule, scope) },
	{ "action=", "action", pr_actions, ARRAY_SIZE(pr_actions),
	  PR_ACTION_REMAP, offsetof(struct pr_rule, action) },
};
#define PR_OPT_ACCESS	0	/* index of "access=" in pr_opt_keys[] */

static u32 *pr_opt_field(struct pr_rule *rule, const struct pr_opt_key *k)
{
	return (u32 *)((char *)rule + k->offset);
}

/* Parse the value of option @k. */
static int pr_parse_opt_value(const struct pr_opt_key *k, const char *s,
			      size_t len, u32 *out, unsigned int line)
{
	unsigned int i;

	for (i = 0; i < k->nr_values; i++) {
		if (strlen(k->values[i].name) == len &&
		    !memcmp(k->values[i].name, s, len)) {
			*out = k->values[i].value;
			return 0;
		}
	}
	pr_err("line %u: unknown %s '%.*s'\n", line, k->what,
	       (int)min_t(size_t, len, PR_SYSCALL_NAME_MAX), s);
	return -EINVAL;
}

/*
 * Parse <options> of @rule: ',' or '|' separated syscall names, into
 * rule->syscalls, and at most one of each pr_opt_keys[] option ("access=",
 * "scope=", "action="), into its field of @rule (the key's default if there
 * is none; a pass rule's access defaults to every open). At least one
 * syscall is required.
 */
static int pr_parse_options(struct pr_rule *rule, unsigned int line)
{
	const char *s = rule->field[F_OPTIONS];
	unsigned long have_key = 0;
	bool have_syscall = false;
	unsigned int k;

	static_assert(ARRAY_SIZE(pr_opt_keys) <= BITS_PER_LONG);
	for (k = 0; k < ARRAY_SIZE(pr_opt_keys); k++)
		*pr_opt_field(rule, &pr_opt_keys[k]) = pr_opt_keys[k].dflt;
	for (;;) {
		size_t len = strcspn(s, ",|");
		int nr;

		if (!len) {
			pr_err("line %u: empty syscall name in options\n", line);
			return -EINVAL;
		}
		for (k = 0; k < ARRAY_SIZE(pr_opt_keys); k++) {
			size_t klen = strlen(pr_opt_keys[k].key);

			if (len >= klen && !memcmp(s, pr_opt_keys[k].key, klen))
				break;
		}
		if (k < ARRAY_SIZE(pr_opt_keys)) {
			const struct pr_opt_key *key = &pr_opt_keys[k];
			size_t klen = strlen(key->key);

			if (__test_and_set_bit(k, &have_key)) {
				pr_err("line %u: more than one %s option\n",
				       line, key->key);
				return -EINVAL;
			}
			nr = pr_parse_opt_value(key, s + klen, len - klen,
						pr_opt_field(rule, key), line);
			if (nr)
				return nr;
		} else {
			/* A name is that syscall in every ABI that has it. */
			int cnr = pr_compat_syscall_lookup(s, len);

			nr = pr_syscall_lookup(s, len);
			if (nr < 0 && cnr < 0) {
				pr_err("line %u: unknown syscall '%.*s'\n", line,
				       (int)min_t(size_t, len, PR_SYSCALL_NAME_MAX),
				       s);
				return -EINVAL;
			}
			if (nr >= 0)
				__set_bit(nr, rule->syscalls);
			if (cnr >= 0)
				__set_bit(cnr, rule->syscalls);
			have_syscall = true;
		}
		s += len;
		if (!*s)
			break;
		s++;	/* skip the separator; a trailing one is an error */
	}
	if (!have_syscall) {
		pr_err("line %u: options name no syscall\n", line);
		return -EINVAL;
	}
	if (rule->action == PR_ACTION_PASS && !test_bit(PR_OPT_ACCESS, &have_key))
		rule->access = PR_ACCESS_ALL;
	return 0;
}

/* Parse one line (without its newline). Returns the new rule or ERR_PTR. */
static struct pr_rule *pr_parse_line(const char *line, size_t len,
				     unsigned int lineno)
{
	const char *start[PR_NR_FIELDS], *p, *end = line + len;
	size_t flen[PR_NR_FIELDS], total = 0;
	struct pr_rule *rule;
	unsigned char d;
	char *dst;
	int i, ret;

	if (len < 2) {
		pr_err("line %u: too short\n", lineno);
		return ERR_PTR(-EINVAL);
	}
	d = line[0];
	p = line + 1;
	for (i = 0; i < PR_NR_FIELDS; i++) {
		const char *sep = memchr(p, d, end - p);

		if (!sep) {
			pr_err("line %u: expected 6 fields terminated by '%c', missing %s\n",
			       lineno, d, pr_field_names[i]);
			return ERR_PTR(-EINVAL);
		}
		start[i] = p;
		flen[i] = sep - p;
		if (flen[i] >= PR_STR_MAX) {
			pr_err("line %u: %s longer than %d bytes\n", lineno,
			       pr_field_names[i], PR_STR_MAX - 1);
			return ERR_PTR(-ENAMETOOLONG);
		}
		total += flen[i] + 1;
		p = sep + 1;
	}
	if (p != end) {
		pr_err("line %u: trailing data after the last delimiter\n",
		       lineno);
		return ERR_PTR(-EINVAL);
	}
	/* The remapped path is checked once the options say the action. */
	for (i = F_PREFIX; i <= F_OPTIONS; i++) {
		if (!flen[i] && i != F_REMAPPED) {
			pr_err("line %u: empty %s\n", lineno, pr_field_names[i]);
			return ERR_PTR(-EINVAL);
		}
	}
	if (start[F_PREFIX][0] != '/') {
		pr_err("line %u: prefix must be absolute\n", lineno);
		return ERR_PTR(-EINVAL);
	}

	rule = kzalloc(struct_size(rule, data, total), GFP_KERNEL);
	if (!rule)
		return ERR_PTR(-ENOMEM);
	rule->line = lineno;
	rule->delim = d;
	dst = rule->data;
	for (i = 0; i < PR_NR_FIELDS; i++) {
		rule->field[i] = dst;
		memcpy(dst, start[i], flen[i]);
		dst += flen[i];
		*dst++ = '\0';
	}

	ret = pr_parse_options(rule, lineno);
	if (!ret && rule->action == PR_ACTION_PASS && flen[F_REMAPPED]) {
		pr_err("line %u: an action=pass rule's remapped path must be empty\n",
		       lineno);
		ret = -EINVAL;
	} else if (!ret && rule->action != PR_ACTION_PASS &&
		   start[F_REMAPPED][0] != '/') {
		if (flen[F_REMAPPED])
			pr_err("line %u: remapped path must be absolute\n",
			       lineno);
		else
			pr_err("line %u: empty remapped path\n", lineno);
		ret = -EINVAL;
	} else if (!ret && flen[F_REMAPPED] >= pr_name_buf_min()) {
		/* It is written over the syscall's own copy of its pathname,
		 * which on this kernel may hold no more. */
		pr_err("line %u: remapped path longer than %zu bytes, the most this kernel can substitute\n",
		       lineno, pr_name_buf_min() - 1);
		ret = -ENAMETOOLONG;
	}
	if (ret) {
		kfree(rule);
		return ERR_PTR(ret);
	}
	return rule;
}

static bool pr_line_blank(const char *s, size_t len)
{
	while (len--) {
		if (!isspace(*s++))
			return false;
	}
	return true;
}

static struct pr_config *pr_parse(const char *buf, size_t size)
{
	const char *p = buf, *end = buf + size;
	unsigned int lineno = 0, max_rules = 0;
	struct pr_config *cfg;
	int ret = 0;

	if (memchr(buf, '\0', size)) {
		pr_err("configuration contains NUL bytes\n");
		return ERR_PTR(-EINVAL);
	}

	/* Upper bound on the number of rules: the number of lines. */
	for (p = buf; p < end; p++)
		max_rules += *p == '\n';
	max_rules++;

	cfg = kzalloc(sizeof(*cfg), GFP_KERNEL);
	if (!cfg)
		return ERR_PTR(-ENOMEM);
	cfg->rules = kvcalloc(max_rules, sizeof(*cfg->rules), GFP_KERNEL);
	if (!cfg->rules) {
		kfree(cfg);
		return ERR_PTR(-ENOMEM);
	}

	for (p = buf; p < end;) {
		const char *nl = memchr(p, '\n', end - p);
		size_t len = (nl ? nl : end) - p;
		struct pr_rule *rule;

		lineno++;
		if (len && p[len - 1] == '\r')
			len--;
		if (!pr_line_blank(p, len)) {
			rule = pr_parse_line(p, len, lineno);
			if (IS_ERR(rule)) {
				ret = PTR_ERR(rule);
				break;
			}
			cfg->rules[cfg->nr_rules++] = rule;
			if (rule->action == PR_ACTION_PASS)
				cfg->any_pass = true;
		}
		p += (nl ? nl + 1 : end) - p;
	}

	if (ret) {
		pr_config_free(cfg);
		return ERR_PTR(ret);
	}

	/* Aggregate every rule's syscalls for the interception fast path. */
	for (lineno = 0; lineno < cfg->nr_rules; lineno++)
		bitmap_or(cfg->any_syscalls, cfg->any_syscalls,
			  cfg->rules[lineno]->syscalls, PR_NR_ALL_SYSCALLS);
	return cfg;
}

/*
 * @path as an absolute path, allocated: a later reload re-reads the source,
 * from another process's cwd. A relative path is taken against the current
 * process's cwd; an absolute one is kept as given (not resolved, so a
 * symlinked config is re-read through the symlink).
 */
static char *pr_abs_path(const char *path)
{
	struct path pwd;
	char *buf, *dir, *abs;

	if (path[0] == '/')
		return kstrdup(path, GFP_KERNEL);
	buf = kmalloc(PATH_MAX, GFP_KERNEL);
	if (!buf)
		return NULL;
	get_fs_pwd(current->fs, &pwd);
	dir = d_path(&pwd, buf, PATH_MAX);
	path_put(&pwd);
	if (IS_ERR(dir))
		abs = kstrdup(path, GFP_KERNEL);
	else
		abs = kasprintf(GFP_KERNEL, "%s/%s", dir, path);
	kfree(buf);
	return abs;
}

static struct pr_config *pr_load_file(const char *path)
{
	struct pr_config *cfg;
	struct file *file;
	void *buf = NULL;
	ssize_t size = 0;

	file = filp_open(path, O_RDONLY, 0);
	if (IS_ERR(file)) {
		pr_err("cannot open %s: %ld\n", path, PTR_ERR(file));
		return ERR_CAST(file);
	}
	/* kernel_read_file() refuses empty files; they are simply 0 rules. */
	if (i_size_read(file_inode(file)) > 0)
		size = kernel_read_file(file, 0, &buf, PR_MAX_FILE_SIZE, NULL,
					READING_UNKNOWN);
	fput(file);
	if (size < 0) {
		pr_err("cannot read %s: %zd\n", path, size);
		return ERR_PTR(size);
	}

	cfg = pr_parse(buf, size);
	vfree(buf);
	if (IS_ERR(cfg)) {
		pr_err("invalid configuration in %s\n", path);
		return cfg;
	}

	cfg->source = pr_abs_path(path);
	if (!cfg->source) {
		pr_config_free(cfg);
		return ERR_PTR(-ENOMEM);
	}
	pr_info("loaded %u rule(s) from %s\n", cfg->nr_rules, path);
	return cfg;
}

static void pr_install(struct pr_config *cfg)
{
	struct pr_config *old;

	mutex_lock(&pr_write_lock);
	old = rcu_dereference_protected(pr_cfg,
				        lockdep_is_held(&pr_write_lock));
	rcu_assign_pointer(pr_cfg, cfg);
	pr_generation++;
	mutex_unlock(&pr_write_lock);

	if (old) {
		/* Wait for hooks/ioctls still reading the old config. */
		synchronize_rcu();
		pr_config_free(old);
	}
}

/*
 * Look up PR_CONFIG_ENV in the environment of the current process. This
 * runs from init_module(), i.e. in the context of the process (insmod,
 * modprobe, ...) that is loading us, whose environment block lives in its
 * address space between mm->env_start and mm->env_end.
 */
static char *pr_path_from_env(void)
{
	static const char key[] = PR_CONFIG_ENV "=";
	struct mm_struct *mm = current->mm;
	unsigned long start, len;
	char *env, *p, *val = NULL;

	if (!mm || (current->flags & PF_KTHREAD))
		return NULL;

	spin_lock(&mm->arg_lock);
	start = mm->env_start;
	len = mm->env_end - mm->env_start;
	spin_unlock(&mm->arg_lock);
	if (!len)
		return NULL;
	len = min(len, (unsigned long)PR_MAX_ENV_SIZE);

	env = kvmalloc(len + 1, GFP_KERNEL);
	if (!env)
		return NULL;
	if (copy_from_user(env, (const void __user *)start, len)) {
		kvfree(env);
		return NULL;
	}
	env[len] = '\0';

	for (p = env; p < env + len; p += strlen(p) + 1) {
		if (!strncmp(p, key, sizeof(key) - 1)) {
			val = p + sizeof(key) - 1;
			break;
		}
	}
	if (val && *val)
		val = kstrdup(val, GFP_KERNEL);
	else
		val = NULL;
	kvfree(env);
	return val;
}

/* --- ioctl interface ---------------------------------------------------- */

static long pr_ioctl_info(void __user *arg)
{
	struct pr_config *cfg;
	struct pr_info *info;
	long ret = 0;

	info = kzalloc(sizeof(*info), GFP_KERNEL);
	if (!info)
		return -ENOMEM;

	info->abi_version = PR_ABI_VERSION;
	info->nr_syscalls = PR_NR_SYSCALLS;
	info->compat_base = PR_COMPAT_BASE;
	info->nr_compat_syscalls = PR_NR_COMPAT;
	info->remapped_max = pr_name_buf_min() - 1;
	info->nr_matches = atomic64_read(&pr_matches);
	info->nr_missed = pr_hooks_missed();

	rcu_read_lock();
	cfg = pr_config_rcu();
	info->generation = READ_ONCE(pr_generation);
	if (cfg) {
		info->nr_rules = cfg->nr_rules;
		strscpy(info->source, cfg->source, sizeof(info->source));
	}
	rcu_read_unlock();

	if (copy_to_user(arg, info, sizeof(*info)))
		ret = -EFAULT;
	kfree(info);
	return ret;
}

static long pr_ioctl_get_rule(void __user *arg)
{
	struct pr_rule_info *ri;
	struct pr_config *cfg;
	struct pr_rule *r;
	u32 index;
	long ret = 0;

	if (get_user(index, (u32 __user *)arg))
		return -EFAULT;

	ri = kzalloc(sizeof(*ri), GFP_KERNEL);
	if (!ri)
		return -ENOMEM;

	rcu_read_lock();
	cfg = pr_config_rcu();
	if (!cfg || index >= cfg->nr_rules) {
		ret = -ENOENT;
	} else {
		r = cfg->rules[index];
		ri->index = index;
		ri->line = r->line;
		bitmap_to_arr64(ri->syscalls, r->syscalls, PR_NR_ALL_SYSCALLS);
		ri->delimiter = r->delim;
		ri->access = r->access;
		ri->scope = r->scope;
		ri->action = r->action;
		strscpy(ri->prefix, r->field[F_PREFIX], PR_STR_MAX);
		strscpy(ri->path_glob, r->field[F_PATH_GLOB], PR_STR_MAX);
		strscpy(ri->remapped_path, r->field[F_REMAPPED], PR_STR_MAX);
		strscpy(ri->options_str, r->field[F_OPTIONS], PR_STR_MAX);
		strscpy(ri->exe_glob, r->field[F_EXE_GLOB], PR_STR_MAX);
		strscpy(ri->cmdline_glob, r->field[F_CMDLINE_GLOB], PR_STR_MAX);
	}
	rcu_read_unlock();

	if (!ret && copy_to_user(arg, ri, sizeof(*ri)))
		ret = -EFAULT;
	kfree(ri);
	return ret;
}

/* An empty exe/cmdline glob places no restriction on the process. */
static int pr_match_opt_glob(const char *glob, const char *str,
			     struct pr_glob_scratch *s)
{
	return *glob ? pr_glob_match_scratch(glob, str, false, s) : 1;
}

static long pr_ioctl_match(void __user *arg)
{
	struct pr_glob_scratch *scratch;
	struct pr_config *cfg;
	struct pr_match *m;
	unsigned int i;
	long ret = -ENOENT;

	m = memdup_user(arg, sizeof(*m));
	if (IS_ERR(m))
		return PTR_ERR(m);
	/* Scratch is large; the matcher needs it but must not allocate under
	 * RCU, so it is provided here. */
	scratch = kvmalloc(sizeof(*scratch), GFP_KERNEL);
	if (!scratch) {
		kfree(m);
		return -ENOMEM;
	}
	m->path[PR_STR_MAX - 1] = '\0';
	m->exe[PR_STR_MAX - 1] = '\0';
	m->cmdline[PR_STR_MAX - 1] = '\0';
	memset(m->remapped_path, 0, sizeof(m->remapped_path));
	m->result = 0;

	rcu_read_lock();
	cfg = pr_config_rcu();
	for (i = m->start; cfg && i < cfg->nr_rules; i++) {
		struct pr_rule *r = cfg->rules[i];
		const char *prefix = r->field[F_PREFIX];
		u32 res = PR_RES_PREFIX | PR_RES_PATH;
		int hit;

		if (strncmp(m->path, prefix, strlen(prefix)))
			continue;
		hit = pr_glob_match_scratch(r->field[F_PATH_GLOB], m->path,
					    true, scratch);
		if (hit < 0) {
			ret = hit;
			break;
		}
		if (!hit)
			continue;

		if (m->flags & PR_MATCH_HAVE_EXE) {
			hit = pr_match_opt_glob(r->field[F_EXE_GLOB], m->exe,
						scratch);
			if (hit < 0) {
				ret = hit;
				break;
			}
			if (hit)
				res |= PR_RES_EXE;
		}
		if ((m->flags & PR_MATCH_HAVE_SYSCALL) &&
		    m->syscall < PR_NR_ALL_SYSCALLS &&
		    test_bit(m->syscall, r->syscalls))
			res |= PR_RES_SYSCALL;
		if (m->flags & PR_MATCH_HAVE_CMDLINE) {
			hit = pr_match_opt_glob(r->field[F_CMDLINE_GLOB],
						m->cmdline, scratch);
			if (hit < 0) {
				ret = hit;
				break;
			}
			if (hit)
				res |= PR_RES_CMDLINE;
		}

		m->index = i;
		m->result = res;
		strscpy(m->remapped_path, r->field[F_REMAPPED], PR_STR_MAX);
		ret = 0;
		break;
	}
	rcu_read_unlock();

	if (!ret && copy_to_user(arg, m, sizeof(*m)))
		ret = -EFAULT;
	kvfree(scratch);
	kfree(m);
	return ret;
}

static long pr_ioctl_syscall(void __user *arg)
{
	struct pr_syscall sc;
	const char *name;
	int nr;

	if (copy_from_user(&sc, arg, sizeof(sc)))
		return -EFAULT;
	sc.name[PR_SYSCALL_NAME_MAX - 1] = '\0';

	if (sc.name[0]) {
		if (sc.abi == PR_ABI_COMPAT)
			nr = pr_compat_syscall_lookup(sc.name, strlen(sc.name));
		else if (sc.abi == PR_ABI_NATIVE)
			nr = pr_syscall_lookup(sc.name, strlen(sc.name));
		else
			return -EINVAL;
		if (nr < 0)
			return nr;
		sc.nr = nr;
	} else {
		name = pr_syscall_name(sc.nr);
		if (!name)
			return -ENOENT;
		strscpy(sc.name, name, sizeof(sc.name));
		sc.abi = pr_syscall_is_compat(sc.nr) ? PR_ABI_COMPAT :
						     PR_ABI_NATIVE;
	}

	return copy_to_user(arg, &sc, sizeof(sc)) ? -EFAULT : 0;
}

static long pr_ioctl_reload(void __user *arg)
{
	struct pr_reload *rl;
	struct pr_config *cfg;
	char *path;

	if (!capable(CAP_SYS_ADMIN))
		return -EPERM;

	rl = memdup_user(arg, sizeof(*rl));
	if (IS_ERR(rl))
		return PTR_ERR(rl);
	rl->path[PR_STR_MAX - 1] = '\0';

	if (rl->path[0]) {
		path = kstrdup(rl->path, GFP_KERNEL);
	} else {
		struct pr_config *cfg;

		/* Reuse the current source. Take the writer lock (not RCU) so
		 * the sleeping kstrdup is allowed. */
		mutex_lock(&pr_write_lock);
		cfg = rcu_dereference_protected(pr_cfg,
					        lockdep_is_held(&pr_write_lock));
		path = kstrdup(cfg ? cfg->source : PR_DEFAULT_CONFIG,
			       GFP_KERNEL);
		mutex_unlock(&pr_write_lock);
	}
	kfree(rl);
	if (!path)
		return -ENOMEM;

	/* On failure the currently loaded rules stay in place. */
	cfg = pr_load_file(path);
	kfree(path);
	if (IS_ERR(cfg))
		return PTR_ERR(cfg);
	pr_install(cfg);
	return 0;
}

static long pr_ioctl(struct file *file, unsigned int cmd, unsigned long arg)
{
	void __user *uarg = (void __user *)arg;

	switch (cmd) {
	case PR_IOC_INFO:
		return pr_ioctl_info(uarg);
	case PR_IOC_GET_RULE:
		return pr_ioctl_get_rule(uarg);
	case PR_IOC_MATCH:
		return pr_ioctl_match(uarg);
	case PR_IOC_RELOAD:
		return pr_ioctl_reload(uarg);
	case PR_IOC_SYSCALL:
		return pr_ioctl_syscall(uarg);
	default:
		return -ENOTTY;
	}
}

static const struct file_operations pr_fops = {
	.owner		= THIS_MODULE,
	.unlocked_ioctl	= pr_ioctl,
	.compat_ioctl	= compat_ptr_ioctl,	/* layout is arch independent */
};

static struct miscdevice pr_miscdev = {
	.minor	= MISC_DYNAMIC_MINOR,
	.name	= PR_DEVICE_NAME,
	.fops	= &pr_fops,
	.mode	= 0644,
};

static int __init pr_init(void)
{
	struct pr_config *cfg;
	char *env_path = NULL;
	bool is_default = false;
	const char *path;
	int ret;

	if (config_path && *config_path) {
		path = config_path;
	} else {
		env_path = pr_path_from_env();
		path = env_path;
		if (!path) {
			path = PR_DEFAULT_CONFIG;
			is_default = true;
		}
	}

	pr_syscalls_init();
	cfg = pr_load_file(path);
	if (IS_ERR(cfg)) {
		ret = PTR_ERR(cfg);
		/* A missing default file just means "no rules yet". */
		if (ret != -ENOENT || !is_default)
			goto out;
		cfg = NULL;
		pr_warn("no configuration, starting with an empty rule table\n");
	}
	pr_install(cfg);
	/* The loader's root is the host's: record it before any hook runs. */
	pr_scope_init();

	ret = misc_register(&pr_miscdev);
	if (ret) {
		pr_install(NULL);
		pr_scope_exit();
		goto out;
	}

	/* Best effort: the module still works as a rule store without it. */
	pr_hooks_init();
out:
	kfree(env_path);
	return ret;
}

static void __exit pr_exit(void)
{
	pr_hooks_exit();
	misc_deregister(&pr_miscdev);
	pr_install(NULL);
	pr_scope_exit();
}

module_init(pr_init);
module_exit(pr_exit);

MODULE_LICENSE("GPL");
MODULE_DESCRIPTION("Path remapping rule table configured from a file");
