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

#include <linux/dcache.h>
#include <linux/err.h>
#include <linux/fs.h>
#include <linux/kprobes.h>
#include <linux/limits.h>
#include <linux/mm.h>
#include <linux/path.h>
#include <linux/percpu.h>
#include <linux/printk.h>
#include <linux/rcupdate.h>
#include <linux/sched.h>
#include <linux/sched/mm.h>
#include <linux/sched/task_stack.h>
#include <linux/slab.h>
#include <linux/string.h>
#include <linux/uaccess.h>

#include <asm/ptrace.h>
#include <asm/syscall.h>

#include "pr_internal.h"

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
 * current syscall number in *nr, or NULL if the context is not interesting
 * (interrupt, kernel thread, or not in a syscall). Runs with preemption
 * disabled, so the per-CPU scratch pointer is stable.
 */
static struct pr_scratch *pr_enter(int *nr)
{
	if (in_interrupt())
		return NULL;
	if (!current->mm || (current->flags & PF_KTHREAD))
		return NULL;
	*nr = syscall_get_nr(current, task_pt_regs(current));
	if (*nr < 0 || *nr >= PR_NR_SYSCALLS)
		return NULL;
	return pr_scratch[smp_processor_id()];
}

/*
 * Find the first rule that fully matches @path for syscall @nr in the current
 * task's context (prefix, path glob, syscall bit, and the exe/cmdline globs).
 * Returns the rule and stores its index in *idx, or NULL. Caller must hold
 * rcu_read_lock() and provide scratch @s (also used for the exe/cmdline text).
 */
static struct pr_rule *pr_find_rule(struct pr_config *cfg, const char *path,
				    int nr, struct pr_scratch *s,
				    unsigned int *idx)
{
	struct mm_struct *mm = current->mm;
	const char *exe = NULL, *cmdline;
	struct file *exe_file;
	unsigned int i;

	exe_file = rcu_dereference(mm->exe_file);
	if (exe_file) {
		exe = file_path(exe_file, s->exe, sizeof(s->exe));
		if (IS_ERR(exe))
			exe = NULL;
	}
	cmdline = read_cmdline(mm, s->cmdline, sizeof(s->cmdline));

	for (i = 0; i < cfg->nr_rules; i++) {
		struct pr_rule *r = cfg->rules[i];
		const char *prefix = r->field[F_PREFIX];
		const char *eg = r->field[F_EXE_GLOB];
		const char *cg = r->field[F_CMDLINE_GLOB];

		if (!test_bit(nr, r->syscalls))
			continue;
		if (strncmp(path, prefix, strlen(prefix)))
			continue;
		if (pr_glob_match_scratch(r->field[F_PATH_GLOB], path, true,
					  &s->glob) != 1)
			continue;
		/* Process globs: an empty glob matches anything; a non-empty
		 * one needs the corresponding value, which is skipped (no
		 * match) when it could not be recovered. */
		if (*eg && (!exe || !glob_ok(eg, exe, false, &s->glob)))
			continue;
		if (*cg && (!cmdline || !glob_ok(cg, cmdline, false, &s->glob)))
			continue;

		*idx = i;
		return r;
	}
	return NULL;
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
	if (!r)
		goto out;

	pr_account_match();
	if (READ_ONCE(log_hits)) {
		sysname = pr_syscall_name(nr);
		pr_info_ratelimited(
			"match: pid=%d comm=%s syscall=%s(%d) path=%s rule=%u (line=%u) -> %s\n",
			task_pid_nr(current), current->comm,
			sysname ? sysname : "?", nr, path, idx, r->line,
			r->field[F_REMAPPED]);
	}
out:
	rcu_read_unlock();
}

/*
 * Redirection hook: @fn holds the pathname of a path-taking syscall, freshly
 * copied from userspace into a kernel buffer, before it is resolved. If a
 * rule matches, overwrite that buffer with the remapped path.
 */
static void pr_redirect(struct filename *fn)
{
	struct pr_scratch *s;
	struct pr_config *cfg;
	struct pr_rule *r;
	const char *remapped, *sysname;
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

	r = pr_find_rule(cfg, fn->name, nr, s, &idx);
	if (!r)
		goto out;

	remapped = r->field[F_REMAPPED];
	/* getname_flags() allocates a PATH_MAX buffer for fn->name; a config
	 * field is always shorter, but guard the in-place overwrite anyway. */
	if (strlen(remapped) >= PATH_MAX)
		goto out;

	if (READ_ONCE(log_hits)) {
		sysname = pr_syscall_name(nr);
		pr_info_ratelimited(
			"redirect: pid=%d comm=%s syscall=%s(%d) %s -> %s (rule=%u line=%u)\n",
			task_pid_nr(current), current->comm,
			sysname ? sysname : "?", nr, fn->name, remapped, idx,
			r->line);
	}
	strcpy((char *)fn->name, remapped);	/* log message read fn->name first */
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

/* struct filename *getname_flags(const char __user *filename, int flags) */
static int pr_ret_getname(struct kretprobe_instance *ri, struct pt_regs *regs)
{
	struct filename *fn = (struct filename *)regs_return_value(regs);

	if (!IS_ERR_OR_NULL(fn) && fn->name)
		pr_redirect(fn);
	return 0;
}
NOKPROBE_SYMBOL(pr_ret_getname);

static struct kretprobe pr_getname_kretprobe = {
	.kp.symbol_name	= "getname_flags",
	.handler	= pr_ret_getname,
};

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

	pr_info("intercepting syscalls (vfs_open/read/write, %s)\n",
		pr_getname_kretprobe.kp.symbol_name);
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
	for (i = 0; i < ARRAY_SIZE(pr_kprobes); i++)
		unregister_kprobe(&pr_kprobes[i]);
	/* unregister_k*probe() waits for running handlers, so freeing the
	 * per-CPU scratch afterwards is safe. */
	pr_free_scratch();
}
