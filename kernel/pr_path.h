/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Lexical pathname normalisation, shared by the kernel module (to match a
 * syscall's pathname as the absolute path it names), the userspace tool
 * (to check a relative path the same way) and the host unit tests. Header
 * only, so each builds it without another source file.
 */
#ifndef _PR_PATH_H
#define _PR_PATH_H

#ifdef __KERNEL__
#include <linux/string.h>
#include <linux/types.h>
#else
#include <stdbool.h>
#include <stddef.h>
#include <string.h>
#endif

/*
 * Normalise the absolute path @p in place: collapse runs of '/', drop "."
 * components, and resolve ".." components. Its first @canon bytes are a
 * canonical path (d_path() of a directory: no symlinks, no "." or ".."),
 * and the rest is as a program spelled it.
 *
 * A ".." is resolved only against a component of the canonical part, where
 * the lexical parent is the real one. After a component the program named,
 * which may be a symlink, the real parent is unknown, so the path can't be
 * normalised. Neither can one that ends in '/', "." or ".." (the syscall
 * then requires a directory, which a rewritten path would drop), nor a
 * relative one. A ".." at the root stays at the root, as the kernel does.
 *
 * Returns 0, or -1 if @p can't be normalised (it is then garbage).
 */
static inline int pr_path_normalize(char *p, size_t canon)
{
	size_t r = 1, w = 1, cw = 1, len = strlen(p);

	if (p[0] != '/')
		return -1;
	if (len > 1 && p[len - 1] == '/')
		return -1;
	/* Output is p[0, w), without a trailing '/' unless it is "/"; its
	 * first cw bytes are canonical components only. */
	while (p[r]) {
		size_t s, e;
		bool from_canon;

		while (p[r] == '/')
			r++;
		s = r;
		while (p[r] && p[r] != '/')
			r++;
		e = r;
		from_canon = e <= canon;
		if (e - s == 1 && p[s] == '.') {
			if (!p[r])
				return -1;
			continue;
		}
		if (e - s == 2 && p[s] == '.' && p[s + 1] == '.') {
			if (!p[r])
				return -1;
			if (w == 1)
				continue;
			if (w > cw)
				return -1;
			while (w > 0 && p[w - 1] != '/')
				w--;
			w = w > 1 ? w - 1 : 1;	/* drop the '/', keep a root */
			cw = w;
			continue;
		}
		if (w > 1)
			p[w++] = '/';
		memmove(p + w, p + s, e - s);
		w += e - s;
		if (from_canon)
			cw = w;
	}
	p[w] = '\0';
	return 0;
}

/* Does the absolute path @p need pr_path_normalize() to be matched? */
static inline bool pr_path_unclean(const char *p)
{
	size_t len = strlen(p);

	return strstr(p, "//") || strstr(p, "/./") || strstr(p, "/../") ||
	       (len >= 2 && !strcmp(p + len - 2, "/.")) ||
	       (len >= 3 && !strcmp(p + len - 3, "/.."));
}

#endif /* _PR_PATH_H */
