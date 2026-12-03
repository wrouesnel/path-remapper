/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _PR_GLOB_H
#define _PR_GLOB_H

#ifdef __KERNEL__
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#endif

/*
 * Glob matching used for all glob fields of the configuration.
 *
 *   ?        any single character
 *   *        any run of characters
 *   **       any run of characters, including '/'
 *   ** + /   ("**" directly followed by "/") zero or more whole
 *            directories: "a/" "**" "/b" matches "a/b" and "a/x/y/b"
 *   [abc]    character class; ranges ("a-z") and negation ("!" or "^")
 *   \c       the literal character c
 *
 * With @pathname set, '?', '*' and character classes never match '/', so
 * only '**' can cross directory boundaries (used for file paths). Without it
 * '*' and '**' are equivalent (used for exe and command line globs).
 */

/*
 * Longest pattern (in bytes) the matcher accepts. Each pattern byte compiles
 * to at most one token, and the NFA needs one state slot per token plus one.
 * The configuration limits every glob field to PR_STR_MAX-1 bytes, which must
 * not exceed this (checked with a static_assert in the kernel build).
 */
#define PR_GLOB_MAX_TOKENS	2048

enum pr_tok_type {
	TOK_LIT,	/* literal character */
	TOK_ANY,	/* ? */
	TOK_CLASS,	/* [...] */
	TOK_STAR,	/* * */
	TOK_DSTAR,	/* ** */
	TOK_DIRS,	/* consumes nothing; starts a "**" "/" sequence that may be skipped */
};

struct pr_tok {
	unsigned char type;
	unsigned char neg;	/* TOK_CLASS: negated */
	unsigned char c;	/* TOK_LIT: the character */
	unsigned int start;	/* TOK_CLASS: first byte of the class body */
	unsigned int end;	/* TOK_CLASS: offset of the closing ']' */
};

/*
 * Working memory for one match, supplied by the caller so the matcher never
 * allocates. This lets it run from atomic context (the syscall hooks use a
 * per-CPU instance). It is ~37 KiB, so it is never put on the stack.
 */
struct pr_glob_scratch {
	struct pr_tok toks[PR_GLOB_MAX_TOKENS];
	bool st[2][PR_GLOB_MAX_TOKENS + 1];
};

/*
 * Match @str against @pattern using caller-provided @scratch. Returns 1 on
 * match, 0 on mismatch, or -E2BIG if the pattern is too long for @scratch.
 */
int pr_glob_match_scratch(const char *pattern, const char *str, bool pathname,
			  struct pr_glob_scratch *scratch);

/*
 * Convenience wrapper that allocates its own scratch. Returns 1/0 or a
 * negative errno. Must not be called from atomic context (it may sleep);
 * used by userspace tests and non-hot kernel paths.
 */
int pr_glob_match(const char *pattern, const char *str, bool pathname);

#endif /* _PR_GLOB_H */
