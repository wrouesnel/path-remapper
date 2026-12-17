/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _PR_SYSCALLS_TABLE_H
#define _PR_SYSCALLS_TABLE_H

#include <linux/kconfig.h>
#include <linux/types.h>
#include <asm/unistd.h>

/*
 * Syscalls are numbered in one index space for both ABIs a process can call
 * the kernel with: the native ABI's numbers are < PR_COMPAT_BASE, and the
 * 32-bit compat ABI's (ia32 on x86, AArch32 on arm64) follow, compat syscall
 * n at PR_COMPAT_BASE + n. Rule bitmaps are PR_NR_ALL_SYSCALLS wide. A
 * kernel without the compat ABI has no compat indices.
 */
#define PR_NR_SYSCALLS		NR_syscalls	/* native ABI: 0 .. this-1 */
#define PR_COMPAT_BASE		PR_NR_SYSCALLS

#if IS_ENABLED(CONFIG_COMPAT) && \
	(!IS_ENABLED(CONFIG_X86) || IS_ENABLED(CONFIG_IA32_EMULATION))
#define PR_HAVE_COMPAT		1
/* Only for PR_NR_COMPAT_TABLE: the entries expand to nothing here. */
#define PR_COMPAT_SYSCALL(n, nr)
#include "pr_syscalls_compat.h"
#undef PR_COMPAT_SYSCALL
#define PR_NR_COMPAT		PR_NR_COMPAT_TABLE
#else
#define PR_HAVE_COMPAT		0
#define PR_NR_COMPAT		0
#endif

#define PR_NR_ALL_SYSCALLS	(PR_COMPAT_BASE + PR_NR_COMPAT)

/* Native syscall number for @len bytes at @name, or -ENOENT. */
int pr_syscall_lookup(const char *name, size_t len);

/* Index of the compat syscall named so, or -ENOENT (always, without it). */
int pr_compat_syscall_lookup(const char *name, size_t len);

/* Name of the syscall at index @idx (either ABI), or NULL if none. */
const char *pr_syscall_name(unsigned int idx);

static inline bool pr_syscall_is_compat(unsigned int idx)
{
	return idx >= PR_COMPAT_BASE;
}

/*
 * What the syscall at an index does with its pathname arguments, for
 * classifying opens (pr_hook.c). Filled in by pr_syscalls_init().
 */
enum pr_open_kind {
	PR_OPEN_NONE,		/* not of the open family */
	PR_OPEN_OPEN,		/* open(path, flags, mode) */
	PR_OPEN_OPENAT,		/* openat(dfd, path, flags, mode) */
	PR_OPEN_OPENAT2,	/* openat2(dfd, path, how, size) */
	PR_OPEN_CREAT,		/* creat(path, mode) */
};

/*
 * pr_sysdesc.path[i], for argument i: how a relative pathname there is
 * resolved. 0 (the default) is "not a pathname, or not known to be one":
 * a relative name there is never matched.
 */
#define PR_PATH_CWD		1		/* against the cwd */
#define PR_PATH_AT(n)		(2 + (n))	/* against dirfd argument n */

struct pr_sysdesc {
	u8 open;		/* enum pr_open_kind */
	u8 path[6];		/* PR_PATH_* of each argument */
};

void pr_syscalls_init(void);
const struct pr_sysdesc *pr_sysdesc(unsigned int idx);

#endif /* _PR_SYSCALLS_TABLE_H */
