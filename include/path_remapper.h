/* SPDX-License-Identifier: GPL-2.0 WITH Linux-syscall-note */
/*
 * path-remapper: userspace <-> kernel ABI.
 *
 * The kernel module exposes /dev/path-remapper. All communication happens
 * through the ioctls below, using fixed-size, NUL-terminated string buffers
 * so that the structures have the same layout on every architecture.
 */
#ifndef _UAPI_PATH_REMAPPER_H
#define _UAPI_PATH_REMAPPER_H

#ifdef __KERNEL__
#include <linux/types.h>
#include <linux/ioctl.h>
#else
#include <stdint.h>
#include <sys/ioctl.h>
typedef uint32_t __u32;
typedef int32_t __s32;
typedef uint64_t __u64;
#endif

#define PR_DEVICE_NAME		"path-remapper"
#define PR_DEFAULT_CONFIG	"/etc/path-remapper"
#define PR_CONFIG_ENV		"PATH_REMAPPER_CONFIG"
#define PR_ABI_VERSION		7

/*
 * Every string field (including the terminating NUL) fits in this. Rules
 * with longer fields are rejected when the configuration is parsed. The
 * limit keeps every ioctl structure below the 16KiB _IOC_SIZE maximum.
 */
#define PR_STR_MAX		2048

/*
 * The <options> field is a ',' or '|' separated list of syscall names (e.g.
 * "openat,read"), plus at most one "access=<mode>" (see PR_ACCESS_*), at
 * most one "scope=<scope>" (see PR_SCOPE_*) and at most one
 * "action=<action>" (see PR_ACTION_*).
 *
 * Syscalls are numbered in one index space covering both ABIs a process may
 * call the kernel with: the native ABI's syscall n is index n (n <
 * pr_info.nr_syscalls), and the 32-bit compat ABI's (ia32 on x86_64,
 * AArch32 on arm64), where the kernel has it, syscall n is index
 * pr_info.compat_base + n (n < pr_info.nr_compat_syscalls). A name in
 * <options> is that syscall in every ABI that has one of that name, so
 * "openat" covers 32-bit programs' openat too, and a name only the compat
 * ABI has ("stat64") is valid. The syscalls are stored as a bitmap indexed
 * by index: bit n of syscalls[] is (syscalls[n / 64] >> (n % 64)) & 1. Use
 * PR_IOC_SYSCALL to translate indices and names.
 */
#define PR_SYSCALL_BITS		2048
#define PR_SYSCALL_WORDS	(PR_SYSCALL_BITS / 64)
#define PR_SYSCALL_NAME_MAX	64

/*
 * Which opens a rule redirects, by what they do to the file. Only syscalls
 * of the open family (open, openat, openat2, creat) are classified; every
 * other syscall a rule lists is redirected whatever its arguments.
 *
 *   PR_ACCESS_READ   O_RDONLY, with none of O_CREAT, O_TRUNC, O_APPEND or
 *                    O_TMPFILE: the open can only read the file.
 *   PR_ACCESS_WRITE  any other open that is not O_PATH: it may write,
 *                    create, truncate or append (creat() is always one).
 *   PR_ACCESS_PATH   O_PATH: only a handle to the inode, no data access.
 *
 * pr_rule_info.access is the set of classes the rule redirects, set by the
 * rule's "access=" option. A rule that redirects every class (PR_ACCESS_ALL,
 * "access=rw") doesn't look at the flags at all, so it also redirects opens
 * whose flags could not be read; any other mode redirects only opens it
 * could classify.
 */
#define PR_ACCESS_READ		(1U << 0)
#define PR_ACCESS_WRITE		(1U << 1)
#define PR_ACCESS_PATH		(1U << 2)
#define PR_ACCESS_ALL		(PR_ACCESS_READ | PR_ACCESS_WRITE | PR_ACCESS_PATH)

#define PR_ACCESS_RO		PR_ACCESS_READ		/* "access=ro", the default */
#define PR_ACCESS_RW		PR_ACCESS_ALL		/* "access=rw" */

/*
 * The modes "access=" accepts, as PR_ACCESS_MODE(name, classes). A new mode
 * (say "wo" or "create") is a new line here, plus a class above if it needs
 * one; the parser, the tool's JSON output and the docs take names from it.
 */
#define PR_ACCESS_MODES \
	PR_ACCESS_MODE("ro", PR_ACCESS_RO) \
	PR_ACCESS_MODE("rw", PR_ACCESS_RW)

/*
 * Which processes a rule redirects, by where they live: pr_rule_info.scope,
 * set by the rule's "scope=" option.
 *
 *   PR_SCOPE_HOST  "scope=host", the default. Only a process in the host's
 *                  mount namespace (init_task's) whose root directory is the
 *                  root of the process that loaded the module. A process in
 *                  another mount namespace (a Nix build sandbox, a container)
 *                  or in a chroot sees the files it names.
 *   PR_SCOPE_ALL   "scope=all": every process, wherever its root is (the
 *                  behaviour before scopes existed).
 *
 * Scopes are values, not sets: a later one could pin a rule to one other
 * mount namespace or chroot. Like PR_ACCESS_MODES, the list below is the
 * one place the names live.
 */
#define PR_SCOPE_HOST		0
#define PR_SCOPE_ALL		1

#define PR_SCOPES \
	PR_SCOPE("host", PR_SCOPE_HOST) \
	PR_SCOPE("all", PR_SCOPE_ALL)

/*
 * What a rule does to the accesses it matches: pr_rule_info.action, set by
 * the rule's "action=" option.
 *
 *   PR_ACTION_REMAP  "action=remap", the default: redirect to the rule's
 *                    remapped path.
 *   PR_ACTION_PASS   "action=pass": leave the access on the path it names,
 *                    whatever any remap rule says. A pass rule wins over
 *                    every remap rule that matches the same access, before
 *                    or after it in the file, so a set of pass rules is an
 *                    exclusion list (e.g. the programs that read files as
 *                    data and must see what is really there). Its remapped
 *                    path must be empty, and its access mode defaults to
 *                    every open ("rw") instead of "ro".
 */
#define PR_ACTION_REMAP		0
#define PR_ACTION_PASS		1

#define PR_ACTIONS \
	PR_ACTION("remap", PR_ACTION_REMAP) \
	PR_ACTION("pass", PR_ACTION_PASS)

struct pr_info {
	__u32 abi_version;		/* out: PR_ABI_VERSION */
	__u32 nr_rules;			/* out: number of loaded rules */
	__u32 generation;		/* out: bumped on every (re)load */
	__u32 nr_syscalls;		/* out: syscall numbers are < this */
	__u64 nr_matches;		/* out: syscalls logged since load */
	char source[PR_STR_MAX];	/* out: file the rules came from */
	/* out: path-taking syscalls the redirect hook missed since load,
	 * because more were in getname_flags() at once than it can track:
	 * their paths were not redirected (nor exempted). */
	__u64 nr_missed;
	__u32 compat_base;		/* out: index of compat syscall 0 */
	__u32 nr_compat_syscalls;	/* out: compat numbers are < this
					 * (0: no compat ABI) */
	__u32 remapped_max;		/* out: longest remapped path this
					 * kernel can substitute, in bytes */
	__u32 reserved;
};

struct pr_rule_info {
	__u32 index;			/* in: rule index, 0 .. nr_rules-1 */
	__u32 line;			/* out: line number in the source file */
	__u32 delimiter;		/* out: delimiter character of the line */
	__u32 access;			/* out: PR_ACCESS_* the rule redirects */
	__u32 scope;			/* out: PR_SCOPE_* it redirects in */
	__u32 action;			/* out: PR_ACTION_* */
	__u64 syscalls[PR_SYSCALL_WORDS];	/* out: syscalls of <options> */
	char prefix[PR_STR_MAX];
	char path_glob[PR_STR_MAX];
	char remapped_path[PR_STR_MAX];
	char options_str[PR_STR_MAX];
	char exe_glob[PR_STR_MAX];
	char cmdline_glob[PR_STR_MAX];
};

/* pr_match.flags (in) */
#define PR_MATCH_HAVE_EXE	(1U << 0)	/* exe[] is valid */
#define PR_MATCH_HAVE_CMDLINE	(1U << 1)	/* cmdline[] is valid */
#define PR_MATCH_HAVE_SYSCALL	(1U << 2)	/* syscall is valid */

/* pr_match.result (out) */
#define PR_RES_PREFIX		(1U << 0)	/* path starts with prefix */
#define PR_RES_PATH		(1U << 1)	/* path matches path glob */
#define PR_RES_EXE		(1U << 2)	/* exe matches exe glob */
#define PR_RES_CMDLINE		(1U << 3)	/* cmdline matches cmdline glob */
#define PR_RES_SYSCALL		(1U << 4)	/* syscall is in the rule's options */

/*
 * PR_IOC_MATCH looks for the first rule with index >= start whose prefix
 * and path glob both match path[]. On success the ioctl returns 0 and fills
 * index/result/remapped_path; if there is no further matching rule it fails
 * with ENOENT. Callers iterate with start = index + 1 to get every match.
 *
 * The exe glob, cmdline glob and syscall list are only checked when the
 * corresponding PR_MATCH_HAVE_* flag is set. cmdline is argv joined with
 * single spaces; syscall is a syscall index (either ABI). A rule's access mode
 * and scope are not checked: they depend on the open and on the process
 * making it, and say which of the syscalls that match get redirected.
 */
struct pr_match {
	__u32 flags;			/* in */
	__u32 start;			/* in */
	__u32 index;			/* out */
	__u32 result;			/* out: PR_RES_* */
	__u32 syscall;			/* in */
	__u32 reserved;
	char path[PR_STR_MAX];		/* in */
	char exe[PR_STR_MAX];		/* in */
	char cmdline[PR_STR_MAX];	/* in */
	char remapped_path[PR_STR_MAX];	/* out */
};

/* PR_IOC_RELOAD: re-read path[] (or the current source if path[0] == 0). */
struct pr_reload {
	char path[PR_STR_MAX];
};

/* pr_syscall.abi */
#define PR_ABI_NATIVE		0
#define PR_ABI_COMPAT		1	/* the 32-bit compat ABI */

/*
 * PR_IOC_SYSCALL translates between syscall names and indices using the
 * module's tables. If name[0] is set, nr is filled in with the index of the
 * syscall of that name in ABI abi (in); otherwise name and abi (out) are
 * filled in from the index nr. Fails with ENOENT for unknown names/indices.
 */
struct pr_syscall {
	__u32 nr;
	__u32 abi;			/* PR_ABI_* */
	char name[PR_SYSCALL_NAME_MAX];
};

#define PR_IOC_MAGIC	0xB7
#define PR_IOC_INFO	_IOR(PR_IOC_MAGIC, 1, struct pr_info)
#define PR_IOC_GET_RULE	_IOWR(PR_IOC_MAGIC, 2, struct pr_rule_info)
#define PR_IOC_MATCH	_IOWR(PR_IOC_MAGIC, 3, struct pr_match)
#define PR_IOC_RELOAD	_IOW(PR_IOC_MAGIC, 4, struct pr_reload)
#define PR_IOC_SYSCALL	_IOWR(PR_IOC_MAGIC, 5, struct pr_syscall)

#endif /* _UAPI_PATH_REMAPPER_H */
