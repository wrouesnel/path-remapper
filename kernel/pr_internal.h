/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Internals shared between pr_main.c (config store, ioctls) and pr_hook.c
 * (syscall interception). Not part of the userspace ABI.
 */
#ifndef _PR_INTERNAL_H
#define _PR_INTERNAL_H

#include <linux/bitmap.h>
#include <linux/types.h>

#include "../include/path_remapper.h"
#include "pr_glob.h"
#include "pr_syscalls_table.h"

enum pr_field {
	F_PREFIX,
	F_PATH_GLOB,
	F_REMAPPED,
	F_OPTIONS,
	F_EXE_GLOB,
	F_CMDLINE_GLOB,
	PR_NR_FIELDS,
};

struct pr_rule {
	unsigned int line;
	unsigned char delim;
	u32 access;					/* PR_ACCESS_* it redirects */
	u32 scope;					/* PR_SCOPE_* it applies in */
	u32 action;					/* PR_ACTION_* */
	DECLARE_BITMAP(syscalls, PR_NR_ALL_SYSCALLS);	/* syscalls of <options> */
	char *field[PR_NR_FIELDS];			/* point into data[] */
	char data[];
};

struct pr_config {
	unsigned int nr_rules;
	char *source;
	/* Union of every rule's syscalls, for a quick "is any rule interested
	 * in this syscall?" test in the interception hot path. */
	DECLARE_BITMAP(any_syscalls, PR_NR_ALL_SYSCALLS);
	bool any_pass;		/* some rule is action=pass */
	struct pr_rule **rules;
};

/*
 * The current configuration, RCU-protected so the syscall hooks can read it
 * from atomic context. Call only inside an rcu_read_lock() section; the
 * returned pointer (and everything it points at) is valid until unlock.
 * May be NULL when no configuration is loaded.
 */
struct pr_config *pr_config_rcu(void);

/* Account one logged interception, reported through PR_IOC_INFO. */
void pr_account_match(void);

/* Syscall interception (pr_hook.c). pr_hooks_init() never fails the module
 * load; it logs and continues if a probe cannot be attached. */
int pr_hooks_init(void);
void pr_hooks_exit(void);

/* getname_flags() calls the redirect hook missed because every kretprobe
 * instance was in use: their paths were not redirected. */
u64 pr_hooks_missed(void);

/* The longest remapped path (NUL included) the redirect can always put in
 * place of a syscall's pathname on this kernel (pr_hook.c). */
size_t pr_name_buf_min(void);

/* The host scope (pr_hook.c): pr_scope_init() records the loading process's
 * root as the host's, from init_module(); pr_scope_exit() drops it. */
void pr_scope_init(void);
void pr_scope_exit(void);

#endif /* _PR_INTERNAL_H */
