// SPDX-License-Identifier: GPL-2.0
/*
 * path-remapper syscall interception.
 *
 * Two things are hooked, both matching accesses against the loaded rules
 * exactly as the PR_IOC_MATCH ioctl does:
 *
 *  - Logging (log_hits): kprobes on the VFS entry points that carry a file
 *    (vfs_open for the open family, vfs_read and vfs_write for I/O) observe
 *    accesses and log a rate-limited message when a rule matches. This sees
 *    the resolved, canonical path and covers read/write on already-open fds.
 *
 *  - Redirection (intercept): a kretprobe on getname_flags() catches the
 *    pathname of a path-taking syscall right after the kernel copies it in
 *    from userspace but before it is resolved. When a rule matches, the
 *    kernel-side pathname buffer is overwritten with the rule's remapped
 *    path, so the syscall operates on the remapped path instead.
 *
 * Probe handlers run in atomic context (preemption disabled, must not sleep),
 * which drives the design: the configuration is read under RCU, glob matching
 * uses a preallocated per-CPU scratch, and user memory (the command line) is
 * read with copy_from_user_nofault().
 */
#define pr_fmt(fmt) KBUILD_MODNAME ": " fmt

#include <linux/compat.h>
#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fcntl.h>
#include <linux/file.h>
#include <linux/fs.h>
#include <linux/fs_struct.h>
#include <linux/kprobes.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/nsproxy.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>
#include <linux/unistd.h>
#include <linux/openat2.h>

#include <asm/ptrace.h>
#include <asm/syscall.h>

#include "pr_internal.h"
#include "pr_path.h"

#define PR_CMDLINE_MAX	PR_STR_MAX

/*
 * log_hits: log matching accesses to the kernel log. Matching and the
 * PR_IOC_INFO hit counter run regardless; this only controls the message.
 *
 * intercept: rewrite the path of a matching path-taking syscall to the rule's
 * remapped path. Off by default because it changes syscall behaviour.
 *
 * Both are writable at runtime through /sys/module/path_remapper/parameters/.
 */
static bool log_hits = true;
module_param(log_hits, bool, 0644);
MODULE_PARM_DESC(log_hits,
		 "Log syscalls that touch a file matching a rule (default: Y)");

static bool intercept;
module_param(intercept, bool, 0644);
MODULE_PARM_DESC(intercept,
		 "Redirect a matching syscall's path to the rule's remapped path (default: N)");

/* Per-CPU working memory, used only with preemption disabled (probe ctx). */
struct pr_scratch {
	struct pr_glob_scratch glob;
	char path[PATH_MAX];
	char full[PATH_MAX];		/* a pathname as the absolute path it names */
	char exe[PATH_MAX];
	char cmdline[PR_CMDLINE_MAX];
};

static struct pr_scratch **pr_scratch;	/* [nr_cpu_ids], NULL when disabled */

static int glob_ok(const char *pat, const char *str, bool pathname,
		   struct pr_glob_scratch *g)
{
	return *pat ? pr_glob_match_scratch(pat, str, pathname, g) == 1 : 1;
}

/*
 * Read current's command line into @buf (argv joined with spaces). Returns
 * the string on success, or NULL if it could not be read without faulting.
 */
static const char *read_cmdline(struct mm_struct *mm, char *buf, size_t bufsz)
{
	unsigned long start = READ_ONCE(mm->arg_start);
	unsigned long end = READ_ONCE(mm->arg_end);
	size_t len, i;

	if (end <= start)
		return NULL;
	len = min(end - start, (unsigned long)bufsz - 1);
	if (copy_from_user_nofault(buf, (const void __user *)start, len))
		return NULL;
	buf[len] = '\0';
	for (i = 0; i < len; i++) {
		if (!buf[i])
			buf[i] = ' ';
	}
	while (len && buf[len - 1] == ' ')
		buf[--len] = '\0';
	return buf;
}

/*
 * Common entry checks for both hooks. Returns this CPU's scratch and the
 * current syscall's index in *nr (see pr_syscalls_table.h), or NULL if the
 * context is not interesting (interrupt, kernel thread, not in a syscall,
 * or in a syscall of an ABI the tables don't cover, such as x32).
 * Runs with preemption disabled, so the per-CPU scratch pointer is stable.
 *
 * A compat (32-bit) syscall's number is its own ABI's: it is matched at its
 * compat index. syscall_get_arguments() reads a compat syscall's arguments
 * from that ABI's registers, so pr_open_access() works on it unchanged.
 */
static struct pr_scratch *pr_enter(int *nr)
{
	int n;

	if (in_interrupt())
		return NULL;
	if (!current->mm || (current->flags & PF_KTHREAD))
		return NULL;
	n = syscall_get_nr(current, task_pt_regs(current));
	if (n < 0)
		return NULL;
	if (in_compat_syscall()) {
#if PR_HAVE_COMPAT
#ifdef CONFIG_X86
		if (!in_ia32_syscall())
			return NULL;
#endif
		if (n >= PR_NR_COMPAT)
			return NULL;
		n += PR_COMPAT_BASE;
#else
		return NULL;
#endif
	} else if (n >= PR_NR_SYSCALLS) {
		return NULL;
	}
	*nr = n;
	return pr_scratch[smp_processor_id()];
}

/* For log lines: the ABI tag and the ABI's own number of index @nr. */
static const char *pr_abi_tag(int nr)
{
	return pr_syscall_is_compat(nr) ? "compat:" : "";
}

static int pr_syscall_nr(int nr)
{
	return pr_syscall_is_compat(nr) ? nr - PR_COMPAT_BASE : nr;
}

/* pr_open_access() of a syscall outside the open family. */
#define PR_NOT_AN_OPEN		0
/* ...of an open whose flags could not be read: no mode but "rw" takes it. */
#define PR_ACCESS_UNKNOWN	(1U << 31)
static_assert(!(PR_ACCESS_ALL & PR_ACCESS_UNKNOWN));

/* The PR_ACCESS_* class of an open with these open(2) flags. */
static u32 pr_open_class(u64 flags)
{
	if (flags & O_PATH)
		return PR_ACCESS_PATH;
	if ((flags & O_ACCMODE) == O_RDONLY &&
	    !(flags & (O_CREAT | O_TRUNC | O_APPEND | __O_TMPFILE)))
		return PR_ACCESS_READ;
	return PR_ACCESS_WRITE;
}

/*
 * Classify the current syscall, number @nr, by what it does to the file it
 * opens: PR_NOT_AN_OPEN outside the open family, else a PR_ACCESS_* class,
 * or PR_ACCESS_UNKNOWN if its flags can't be read.
 *
 * The flags come from the syscall's own arguments, saved in the task's
 * pt_regs on entry, so they are the values the syscall was called with.
 * openat2() passes them in a struct open_how in user memory, read without
 * faulting (we are in atomic context); if that fails the open is unknown.
 * Another thread could change that memory after the kernel copied it in,
 * so openat2's class is the caller's word; the redirect's target is opened
 * with the caller's own permissions either way.
 */
static u32 pr_open_access(int nr)
{
	unsigned long args[6];
	u32 kind = pr_sysdesc(nr)->open;

	if (kind == PR_OPEN_NONE)
		return PR_NOT_AN_OPEN;
	if (kind == PR_OPEN_CREAT)	/* O_CREAT|O_WRONLY|O_TRUNC */
		return PR_ACCESS_WRITE;

	syscall_get_arguments(current, task_pt_regs(current), args);
	if (kind == PR_OPEN_OPEN)
		return pr_open_class((unsigned int)args[1]);
	if (kind == PR_OPEN_OPENAT2) {
		u64 flags;

		/* struct open_how is the same in every ABI (__u64 fields). */
		if (args[3] < offsetofend(struct open_how, flags) ||
		    copy_from_user_nofault(&flags,
				(const void __user *)(args[2] +
				offsetof(struct open_how, flags)),
				sizeof(flags)))
			return PR_ACCESS_UNKNOWN;
		return pr_open_class(flags);
	}
	/* open()'s and openat()'s flags are an int: drop what's above it. */
	return pr_open_class((unsigned int)args[2]);
}

/* Does rule @r redirect an access of class @cls (see pr_open_access())? */
static bool pr_access_ok(const struct pr_rule *r, u32 cls)
{
	return cls == PR_NOT_AN_OPEN || r->access == PR_ACCESS_ALL ||
	       (r->access & cls);
}

/*
 * The host, for "scope=host" rules: the initial mount namespace (init_task's,
 * which lives as long as the kernel, so the pointer needs no reference) and
 * the root directory of the process that loaded the module, pinned with a
 * reference until unload. pr_host_valid is false when the loader wasn't in
 * the initial mount namespace: then no process is the host, and host-scoped
 * rules redirect nothing (they fail safe, leaving paths alone).
 */
static struct path pr_host_root;
static bool pr_host_valid;

void pr_scope_init(void)
{
	struct fs_struct *fs = current->fs;

	if (!fs || !current->nsproxy ||
	    current->nsproxy->mnt_ns != init_task.nsproxy->mnt_ns) {
		pr_warn("not loaded from the initial mount namespace: scope=host rules will redirect nothing\n");
		return;
	}
	get_fs_root(fs, &pr_host_root);
	pr_host_valid = true;
	/* Loaded from the initramfs, before switch_root moves every process
	 * to the real root: no process will be on this root afterwards. */
	if (!strcmp(pr_host_root.mnt->mnt_sb->s_type->name, "rootfs"))
		pr_warn("loaded with the initial rootfs as root: after a switch_root, scope=host rules redirect nothing\n");
}

void pr_scope_exit(void)
{
	if (pr_host_valid) {
		pr_host_valid = false;
		path_put(&pr_host_root);
	}
}

/*
 * Is current the host: in the initial mount namespace, with the loader's root
 * directory as its root? Only current changes current->nsproxy and
 * current->fs (and only to NULL on exit), so both are read without
 * task_lock(). fs->root can change under us (chroot(2) by another thread
 * sharing fs), so it is read in an fs->seq read section, without taking the
 * lock: we may be in atomic context, and only compare pointers, never follow
 * them. pr_host_root holds references, so an equal pointer is that very mount
 * and dentry, never a reused one.
 */
/*
 * fs->seq is a seqlock_t on current kernels and a seqcount_spinlock_t on
 * older ones (6.8): read it as whichever it is. The casts keep the branch
 * not taken well typed; _Generic picks the one matching the field.
 */
#define pr_fs_seq_begin(fs) _Generic((fs)->seq,				\
	seqlock_t: read_seqbegin((seqlock_t *)(void *)&(fs)->seq),		\
	default: read_seqcount_begin((seqcount_spinlock_t *)(void *)&(fs)->seq))
#define pr_fs_seq_retry(fs, seq) _Generic((fs)->seq,			\
	seqlock_t: read_seqretry((seqlock_t *)(void *)&(fs)->seq, seq),	\
	default: read_seqcount_retry((seqcount_spinlock_t *)(void *)&(fs)->seq, seq))

static bool pr_current_is_host(void)
{
	struct nsproxy *ns = current->nsproxy;
	struct fs_struct *fs = current->fs;
	unsigned int seq;
	bool same;

	if (!READ_ONCE(pr_host_valid) || !ns || !fs ||
	    ns->mnt_ns != init_task.nsproxy->mnt_ns)
		return false;
	do {
		seq = pr_fs_seq_begin(fs);
		same = path_equal(&fs->root, &pr_host_root);
	} while (pr_fs_seq_retry(fs, seq));
	return same;
}

/*
 * Does rule @r apply to current? *host caches pr_current_is_host() across
 * the rules of one lookup: -1 until it is first needed.
 */
static bool pr_scope_ok(const struct pr_rule *r, int *host)
{
	switch (r->scope) {
	case PR_SCOPE_ALL:
		return true;
	case PR_SCOPE_HOST:
		if (*host < 0)
			*host = pr_current_is_host();
		return *host;
	default:
		return false;
	}
}

/*
 * Find the rule that decides @path for syscall @nr in the current task's
 * context: of the rules that fully match (prefix, path glob, syscall bit,
 * access mode, the exe/cmdline globs, and scope), any action=pass one, else
 * the first. A pass rule wins wherever it is in the file, so once a remap
 * rule has matched, the rest are still searched for a pass rule when the
 * config has one. A pass rule that would match but for an exe or command
 * line that couldn't be read means no rule: the access is left alone.
 * Returns the rule and stores its index in *idx, or NULL. Caller must hold
 * rcu_read_lock() and provide scratch @s (also used for the exe/cmdline text).
 */
static struct pr_rule *pr_find_rule(struct pr_config *cfg, const char *path,
				    int nr, struct pr_scratch *s,
				    unsigned int *idx)
{
	struct mm_struct *mm = current->mm;
	const char *exe = NULL, *cmdline;
	struct pr_rule *found = NULL;
	bool unknown, undecided = false;
	struct file *exe_file;
	unsigned int i;
	u32 cls = pr_open_access(nr);
	int host = -1;

	/* struct file is SLAB_TYPESAFE_BY_RCU: without a reference, an exe_file
	 * replaced meanwhile (exec, PR_SET_MM_EXE_FILE) could be reused under
	 * us. get_file_rcu() takes one only on the file still installed. */
	exe_file = get_file_rcu(&mm->exe_file);
	if (exe_file) {
		exe = file_path(exe_file, s->exe, sizeof(s->exe));
		if (IS_ERR(exe))
			exe = NULL;
		fput(exe_file);
	}
	cmdline = read_cmdline(mm, s->cmdline, sizeof(s->cmdline));

	for (i = 0; i < cfg->nr_rules; i++) {
		struct pr_rule *r = cfg->rules[i];
		const char *prefix = r->field[F_PREFIX];
		const char *eg = r->field[F_EXE_GLOB];
		const char *cg = r->field[F_CMDLINE_GLOB];

		if (!test_bit(nr, r->syscalls))
			continue;
		if (!pr_access_ok(r, cls))
			continue;
		if (strncmp(path, prefix, strlen(prefix)))
			continue;
		if (pr_glob_match_scratch(r->field[F_PATH_GLOB], path, true,
					  &s->glob) != 1)
			continue;
		/* Process globs: an empty glob matches anything; a non-empty
		 * one needs the corresponding value. One that couldn't be
		 * recovered (the command line's pages not resident, say)
		 * matches no remap rule, and leaves a pass rule undecided. */
		unknown = (*eg && !exe) || (*cg && !cmdline);
		if (*eg && exe && !glob_ok(eg, exe, false, &s->glob))
			continue;
		if (*cg && cmdline && !glob_ok(cg, cmdline, false, &s->glob))
			continue;
		if (!pr_scope_ok(r, &host))
			continue;
		if (unknown) {
			if (r->action == PR_ACTION_PASS)
				undecided = true;
			continue;
		}

		if (r->action == PR_ACTION_PASS) {
			*idx = i;
			return r;
		}
		if (!found) {
			found = r;
			*idx = i;
			if (!cfg->any_pass)
				break;
		}
	}
	/* A pass rule that may apply wins as surely as one that does: rather
	 * than remap what it may exempt, leave the access alone. */
	if (found && undecided)
		return NULL;
	return found;
}

/* Logging hook: observe an access to @fpath and log it if a rule matches. */
static void pr_examine(const struct path *fpath)
{
	struct pr_scratch *s;
	struct pr_config *cfg;
	struct pr_rule *r;
	const char *path, *sysname;
	unsigned int idx;
	int nr;

	s = pr_enter(&nr);
	if (!s)
		return;

	rcu_read_lock();
	cfg = pr_config_rcu();
	/* Fast bail: no rule cares about this syscall. */
	if (!cfg || !cfg->nr_rules || !test_bit(nr, cfg->any_syscalls))
		goto out;

	path = d_path(fpath, s->path, sizeof(s->path));
	if (IS_ERR(path))
		goto out;

	r = pr_find_rule(cfg, path, nr, s, &idx);
	if (!r || r->action == PR_ACTION_PASS)
		goto out;

	pr_account_match();
	if (READ_ONCE(log_hits)) {
		sysname = pr_syscall_name(nr);
		pr_info_ratelimited(
			"match: pid=%d comm=%s syscall=%s%s(%d) path=%s rule=%u (line=%u) -> %s\n",
			task_pid_nr(current), current->comm,
			pr_abi_tag(nr), sysname ? sysname : "?",
			pr_syscall_nr(nr), path, idx, r->line,
			r->field[F_REMAPPED]);
	}
out:
	rcu_read_unlock();
}

/* current's cwd. Called under rcu_read_lock(): no reference is taken, and
 * the dentry and mount stay valid until the read side ends. */
static void pr_current_pwd(struct path *pwd)
{
	struct fs_struct *fs = current->fs;
	unsigned int seq;

	do {
		seq = pr_fs_seq_begin(fs);
		*pwd = fs->pwd;
	} while (pr_fs_seq_retry(fs, seq));
}

/*
 * The relative pathname @name of the current syscall, index @nr, as the
 * absolute path it names, in @buf (PATH_MAX), or NULL if that isn't known.
 *
 * @uptr is the user pointer getname_flags() copied @name from: the syscall
 * argument it equals is the pathname, and pr_sysdesc() says whether that
 * argument is resolved against the cwd or a dirfd argument. The directory
 * goes through d_path(), relative to current's root as an absolute path
 * would be, and @name is appended and normalised (pr_path_normalize()):
 * a ".." after a component @name itself names, a trailing '/' or a name
 * through a directory that's been deleted leaves the path unknown.
 *
 * Called under rcu_read_lock(), in atomic context: the dirfd's file is
 * taken with fget_raw() and put with fput(), which never sleeps.
 */
static const char *pr_resolve(const char *name, unsigned long uptr, int nr,
			      char *buf)
{
	const struct pr_sysdesc *d = pr_sysdesc(nr);
	unsigned long args[6];
	struct file *file = NULL;
	const char *ret = NULL;
	struct path base;
	size_t blen, nlen;
	unsigned int i;
	u8 how = 0;
	char *p;

	if (!*name || !uptr)
		return NULL;
	syscall_get_arguments(current, task_pt_regs(current), args);
	for (i = 0; i < ARRAY_SIZE(d->path); i++) {
		if (!d->path[i] || args[i] != uptr)
			continue;
		/* The same string as two pathnames resolved differently. */
		if (how && how != d->path[i])
			return NULL;
		how = d->path[i];
	}
	if (!how)
		return NULL;

	if (how >= PR_PATH_AT(0) &&
	    (int)args[how - PR_PATH_AT(0)] != AT_FDCWD) {
		file = fget_raw((int)args[how - PR_PATH_AT(0)]);
		if (!file)
			return NULL;
		base = file->f_path;
	} else {
		pr_current_pwd(&base);
	}
	/* Not a directory (openat() then fails with ENOTDIR), or gone. */
	if (!base.dentry || !d_is_dir(base.dentry) || d_unlinked(base.dentry))
		goto out;
	p = d_path(&base, buf, PATH_MAX);
	if (IS_ERR(p))
		goto out;
	blen = strlen(p);
	memmove(buf, p, blen + 1);
	nlen = strlen(name);
	if (blen + 1 + nlen >= PATH_MAX)
		goto out;
	if (blen > 1)
		buf[blen] = '/';
	memcpy(buf + (blen > 1 ? blen + 1 : 1), name, nlen + 1);
	if (!pr_path_normalize(buf, blen))
		ret = buf;
out:
	if (file)
		fput(file);
	return ret;
}

/*
 * The pathname @name of the current syscall (index @nr), as rules match
 * it: the absolute path it names. An absolute name is normalised only if it
 * needs to be ("//", "/./", ".."), and used as given if it can't be; a
 * relative one is resolved by pr_resolve(). NULL if it isn't known.
 */
static const char *pr_match_path(const char *name, unsigned long uptr,
				 int nr, char *buf)
{
	if (name[0] != '/')
		return pr_resolve(name, uptr, nr, buf);
	if (pr_path_unclean(name) && strscpy(buf, name, PATH_MAX) > 0 &&
	    !pr_path_normalize(buf, 0))
		return buf;
	return name;
}

/*
 * Bytes available at fn->name, the terminating NUL included, for the in-place
 * overwrite. getname_flags() copies a name that fits into the embedded
 * buffer after the struct filename header (fn->iname), and only a longer
 * one into a separate PATH_MAX buffer. The embedded buffer is the rest of
 * a PATH_MAX allocation on older kernels (6.8 to 6.17). Since 7.0 it is
 * EMBEDDED_NAME_MAX, declared in <linux/fs.h>: struct filename is 192
 * bytes, which leaves under 170 for the name.
 */
size_t pr_name_buf_min(void)
{
#ifdef EMBEDDED_NAME_MAX
	return EMBEDDED_NAME_MAX;
#else
	return PATH_MAX - offsetof(struct filename, iname);
#endif
}

static size_t pr_name_capacity(const struct filename *fn)
{
	return fn->name == fn->iname ? pr_name_buf_min() : PATH_MAX;
}

/*
 * Redirection hook: @fn holds the pathname of a path-taking syscall, freshly
 * copied from userspace (from @uptr) into a kernel buffer, before it is
 * resolved. Rules match the absolute path it names (pr_match_path()). If a
 * rule matches, overwrite that buffer with the remapped path, which is
 * absolute, so a dirfd the syscall was given no longer matters.
 */
static void pr_redirect(struct filename *fn, unsigned long uptr)
{
	struct pr_scratch *s;
	struct pr_config *cfg;
	struct pr_rule *r;
	const char *remapped, *sysname, *path, *as;
	unsigned int idx;
	int nr;

	if (!READ_ONCE(intercept))
		return;
	s = pr_enter(&nr);
	if (!s)
		return;

	rcu_read_lock();
	cfg = pr_config_rcu();
	if (!cfg || !cfg->nr_rules || !test_bit(nr, cfg->any_syscalls))
		goto out;

	path = pr_match_path(fn->name, uptr, nr, s->full);
	if (!path)
		goto out;
	r = pr_find_rule(cfg, path, nr, s, &idx);
	if (!r)
		goto out;
	/* For log lines: the name as given, and what it names if not that. */
	as = path == fn->name ? "" : path;
	if (r->action == PR_ACTION_PASS) {
		if (READ_ONCE(log_hits)) {
			sysname = pr_syscall_name(nr);
			pr_info_ratelimited(
				"pass: pid=%d comm=%s syscall=%s%s(%d) %s%s%s (rule=%u line=%u)\n",
				task_pid_nr(current), current->comm,
				pr_abi_tag(nr), sysname ? sysname : "?",
				pr_syscall_nr(nr), fn->name, *as ? " = " : "",
				as, idx,
				r->line);
		}
		goto out;
	}

	remapped = r->field[F_REMAPPED];
	/* The rule's remapped path replaces fn->name in place, so it must fit
	 * the buffer getname_flags() copied the name into. The parser refuses
	 * remapped paths that can't fit the smaller (embedded) buffer, so this
	 * only guards against a kernel laid out other than expected. */
	if (strlen(remapped) >= pr_name_capacity(fn)) {
		pr_warn_ratelimited("remapped path of rule %u (line %u) doesn't fit the kernel's name buffer; not redirected\n",
				    idx, r->line);
		goto out;
	}

	if (READ_ONCE(log_hits)) {
		sysname = pr_syscall_name(nr);
		pr_info_ratelimited(
			"redirect: pid=%d comm=%s syscall=%s%s(%d) %s%s%s -> %s (rule=%u line=%u)\n",
			task_pid_nr(current), current->comm,
			pr_abi_tag(nr), sysname ? sysname : "?",
			pr_syscall_nr(nr), fn->name, *as ? " = " : "", as,
			remapped, idx,
			r->line);
	}
	strcpy((char *)fn->name, remapped);	/* log message read fn->name first,
						 * and path is done with */
	pr_account_match();
out:
	rcu_read_unlock();
}

static int pr_kp_open(struct kprobe *p, struct pt_regs *regs)
{
	/* int vfs_open(const struct path *path, struct file *file) */
	const struct path *path = (const struct path *)
		regs_get_kernel_argument(regs, 0);

	if (path)
		pr_examine(path);
	return 0;
}
NOKPROBE_SYMBOL(pr_kp_open);

static int pr_kp_rw(struct kprobe *p, struct pt_regs *regs)
{
	/* ssize_t vfs_read/vfs_write(struct file *file, ...) */
	struct file *file = (struct file *)regs_get_kernel_argument(regs, 0);

	if (file)
		pr_examine(&file->f_path);
	return 0;
}
NOKPROBE_SYMBOL(pr_kp_rw);

static struct kprobe pr_kprobes[] = {
	{ .symbol_name = "vfs_open",  .pre_handler = pr_kp_open },
	{ .symbol_name = "vfs_read",  .pre_handler = pr_kp_rw },
	{ .symbol_name = "vfs_write", .pre_handler = pr_kp_rw },
};

/*
 * struct filename *getname_flags(const char __user *filename, int flags)
 *
 * The entry handler keeps @filename, the user pointer, for the return
 * handler: it says which syscall argument the name is (pr_resolve()). struct
 * filename only had it (uptr) until 7.0. In a compiler's clone of the
 * function (getname_flags.part.0) the first argument may be another; then
 * it matches no syscall argument and relative names are just not resolved.
 */
static int pr_entry_getname(struct kretprobe_instance *ri,
			    struct pt_regs *regs)
{
	*(unsigned long *)ri->data = regs_get_kernel_argument(regs, 0);
	return 0;
}
NOKPROBE_SYMBOL(pr_entry_getname);

static int pr_ret_getname(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct filename *fn = (struct filename *)regs_return_value(regs);

	if (!IS_ERR_OR_NULL(fn) && fn->name)
		pr_redirect(fn, *(unsigned long *)ri->data);
	return 0;
}
NOKPROBE_SYMBOL(pr_ret_getname);

static struct kretprobe pr_getname_kretprobe = {
	.kp.symbol_name	= "getname_flags",
	.entry_handler	= pr_entry_getname,
	.handler	= pr_ret_getname,
	.data_size	= sizeof(unsigned long),
};

/* Calls in flight the getname kretprobe tracks, at least and per CPU. */
#define PR_GETNAME_MIN_ACTIVE		256
#define PR_GETNAME_ACTIVE_PER_CPU	64

static bool pr_getname_registered;

u64 pr_hooks_missed(void)
{
	return READ_ONCE(pr_getname_registered) ?
		(u64)READ_ONCE(pr_getname_kretprobe.nmissed) : 0;
}

static void pr_free_scratch(void)
{
	unsigned int cpu;

	if (!pr_scratch)
		return;
	for (cpu = 0; cpu < nr_cpu_ids; cpu++)
		kvfree(pr_scratch[cpu]);
	kfree(pr_scratch);
	pr_scratch = NULL;
}

int pr_hooks_init(void)
{
	unsigned int cpu, i;
	int ret;

	pr_scratch = kcalloc(nr_cpu_ids, sizeof(*pr_scratch), GFP_KERNEL);
	if (!pr_scratch)
		return -ENOMEM;
	for_each_possible_cpu(cpu) {
		pr_scratch[cpu] = kvmalloc(sizeof(*pr_scratch[cpu]), GFP_KERNEL);
		if (!pr_scratch[cpu]) {
			pr_free_scratch();
			return -ENOMEM;
		}
	}

	for (i = 0; i < ARRAY_SIZE(pr_kprobes); i++) {
		ret = register_kprobe(&pr_kprobes[i]);
		if (ret) {
			pr_warn("cannot probe %s (%d); interception disabled\n",
				pr_kprobes[i].symbol_name, ret);
			goto err_kprobes;
		}
	}

	/*
	 * GCC may split getname_flags() into getname_flags() and a clone,
	 * getname_flags.part.0, that getname() calls directly (Ubuntu's 6.8
	 * kernels do): a kretprobe on getname_flags() then misses openat().
	 * getname_flags() calls the clone too, so probe the clone alone if it
	 * exists, and getname_flags() otherwise. Both return the struct
	 * filename the handler wants.
	 */
	/*
	 * A kretprobe tracks each call in flight with an instance from a fixed
	 * pool, by default max(10, 2 * CPUs), and a call that finds the pool
	 * empty is not seen at all: its path is not redirected. getname_flags()
	 * sleeps (it allocates, and copying the name from userspace can fault),
	 * so far more calls than CPUs can be in it at once. Size the pool for
	 * that, and report the calls missed anyway (PR_IOC_INFO).
	 */
	pr_getname_kretprobe.maxactive = max_t(int, PR_GETNAME_MIN_ACTIVE,
					       PR_GETNAME_ACTIVE_PER_CPU *
					       num_possible_cpus());
	pr_getname_kretprobe.kp.symbol_name = "getname_flags.part.0";
	ret = register_kretprobe(&pr_getname_kretprobe);
	if (ret) {
		pr_getname_kretprobe.kp.symbol_name = "getname_flags";
		pr_getname_kretprobe.kp.addr = NULL;
		ret = register_kretprobe(&pr_getname_kretprobe);
	}
	if (ret) {
		pr_warn("cannot probe %s (%d); interception disabled\n",
			pr_getname_kretprobe.kp.symbol_name, ret);
		goto err_kprobes;
	}

	pr_getname_registered = true;
	pr_info("intercepting syscalls (vfs_open/read/write, %s, %d in flight)\n",
		pr_getname_kretprobe.kp.symbol_name,
		pr_getname_kretprobe.maxactive);
	return 0;

err_kprobes:
	while (i--)
		unregister_kprobe(&pr_kprobes[i]);
	pr_free_scratch();
	return ret;
}

void pr_hooks_exit(void)
{
	unsigned int i;

	/* No probe registered means scratch was already freed on failure. */
	if (!pr_scratch)
		return;
	unregister_kretprobe(&pr_getname_kretprobe);
	pr_getname_registered = false;
	for (i = 0; i < ARRAY_SIZE(pr_kprobes); i++)
		unregister_kprobe(&pr_kprobes[i]);
	/* unregister_k*probe() waits for running handlers, so freeing the
	 * per-CPU scratch afterwards is safe. */
	pr_free_scratch();
}
