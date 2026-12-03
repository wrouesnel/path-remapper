/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _PR_SYSCALLS_TABLE_H
#define _PR_SYSCALLS_TABLE_H

#include <linux/types.h>
#include <asm/unistd.h>

/* Native syscall numbers are < NR_syscalls; rule bitmaps are this wide. */
#define PR_NR_SYSCALLS	NR_syscalls

/* Syscall number for @len bytes at @name, or -ENOENT if there is none. */
int pr_syscall_lookup(const char *name, size_t len);

/* Name of syscall @nr, or NULL if the kernel has no syscall @nr. */
const char *pr_syscall_name(unsigned int nr);

#endif /* _PR_SYSCALLS_TABLE_H */
