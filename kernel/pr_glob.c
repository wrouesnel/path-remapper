// SPDX-License-Identifier: GPL-2.0
/*
 * Glob matcher for path-remapper.
 *
 * The pattern is compiled to a token list and matched with a bit-parallel
 * NFA simulation, which runs in O(len(pattern) * len(str)) time without
 * recursion or pathological backtracking. All working memory is supplied by
 * the caller (struct pr_glob_scratch), so the core never allocates and can be
 * called from atomic context. This file builds both in the kernel and in
 * userspace (for the host-side unit tests).
 */
#ifdef __KERNEL__
#include <linux/errno.h>
#include <linux/slab.h>
#include <linux/string.h>
#define pr_alloc(n)	kmalloc((n), GFP_KERNEL)
#define pr_free(p)	kfree(p)
#else
#include <errno.h>
#include <stdlib.h>
#include <string.h>
#define pr_alloc(n)	malloc(n)
#define pr_free(p)	free(p)
#ifndef fallthrough
#define fallthrough	__attribute__((__fallthrough__))
#endif
#endif

#include "pr_glob.h"

/* Find the ']' closing a class whose body starts at @i, or 0 if none. */
static size_t class_end(const char *p, size_t i)
{
	if (p[i] == ']')	/* a leading ']' is literal */
		i++;
	while (p[i] && p[i] != ']') {
		if (p[i] == '\\' && p[i + 1])
			i++;
		i++;
	}
	return p[i] == ']' ? i : 0;
}

static bool class_match(const char *p, const struct pr_tok *t, unsigned char c)
{
	size_t i = t->start;
	bool hit = false;

	while (i < t->end) {
		unsigned char lo, hi;

		if (p[i] == '\\' && i + 1 < t->end)
			i++;
		lo = hi = (unsigned char)p[i++];
		if (p[i] == '-' && i + 1 < t->end) {
			i++;
			if (p[i] == '\\' && i + 1 < t->end)
				i++;
			hi = (unsigned char)p[i++];
		}
		if (c >= lo && c <= hi)
			hit = true;
	}
	return hit != !!t->neg;
}

/* Compile @p into @toks (at most PR_GLOB_MAX_TOKENS). Returns the token
 * count, or -E2BIG if the pattern needs more slots than are available.
 */
static ssize_t compile(const char *p, struct pr_tok *toks)
{
	size_t i = 0, n = 0;

	while (p[i]) {
		struct pr_tok *t;

		/* Every case takes a token per byte at most (the '**' + '/'
		 * case below takes 3 tokens for 3 or more bytes), so a pattern
		 * of PR_GLOB_MAX_TOKENS - 1 bytes always fits. */
		if (n + 1 > PR_GLOB_MAX_TOKENS)
			return -E2BIG;
		t = &toks[n++];
		memset(t, 0, sizeof(*t));
		switch (p[i]) {
		case '?':
			t->type = TOK_ANY;
			i++;
			break;
		case '*':
			if (p[i + 1] != '*') {
				t->type = TOK_STAR;
				i++;
				break;
			}
			while (p[i] == '*')	/* "***" is the same as "**" */
				i++;
			if (p[i] == '/') {
				/* TOK_DIRS, TOK_DSTAR, TOK_LIT('/'): 3 tokens, 3+ bytes */
				if (n + 2 > PR_GLOB_MAX_TOKENS)
					return -E2BIG;
				t->type = TOK_DIRS;
				memset(&toks[n], 0, 2 * sizeof(*toks));
				toks[n++].type = TOK_DSTAR;
				toks[n].type = TOK_LIT;
				toks[n++].c = '/';
				i++;
			} else {
				t->type = TOK_DSTAR;
			}
			break;
		case '[': {
			size_t body = i + 1, end;

			if (p[body] == '!' || p[body] == '^') {
				t->neg = 1;
				body++;
			}
			end = class_end(p, body);
			if (!end) {	/* unterminated: literal '[' */
				t->type = TOK_LIT;
				t->c = '[';
				t->neg = 0;
				i++;
				break;
			}
			t->type = TOK_CLASS;
			t->start = body;
			t->end = end;
			i = end + 1;
			break;
		}
		case '\\':
			if (p[i + 1])
				i++;
			fallthrough;
		default:
			t->type = TOK_LIT;
			t->c = (unsigned char)p[i++];
			break;
		}
	}
	return n;
}

/* Follow the transitions that consume no input (star matching nothing). */
static void closure(const struct pr_tok *toks, size_t n, bool *st)
{
	size_t j;

	for (j = 0; j < n; j++) {
		if (!st[j])
			continue;
		switch (toks[j].type) {
		case TOK_DIRS:
			st[j + 3] = true;	/* zero directories: skip "**" "/" */
			fallthrough;
		case TOK_STAR:
		case TOK_DSTAR:
			st[j + 1] = true;
			break;
		}
	}
}

int pr_glob_match_scratch(const char *pattern, const char *str, bool pathname,
			  struct pr_glob_scratch *s)
{
	struct pr_tok *toks = s->toks;
	bool *cur = s->st[0], *nxt = s->st[1], *tmp;
	size_t j;
	ssize_t n = compile(pattern, toks);

	if (n < 0)
		return n;

	memset(cur, 0, (n + 1) * sizeof(bool));
	cur[0] = true;
	closure(toks, n, cur);

	for (; *str; str++) {
		unsigned char c = (unsigned char)*str;
		bool slash_ok = !(pathname && c == '/');
		bool alive = false;

		memset(nxt, 0, (n + 1) * sizeof(bool));
		for (j = 0; j < (size_t)n; j++) {
			const struct pr_tok *t = &toks[j];

			if (!cur[j])
				continue;
			switch (t->type) {
			case TOK_LIT:
				if (c == t->c)
					nxt[j + 1] = true;
				break;
			case TOK_ANY:
				if (slash_ok)
					nxt[j + 1] = true;
				break;
			case TOK_CLASS:
				if (slash_ok && class_match(pattern, t, c))
					nxt[j + 1] = true;
				break;
			case TOK_STAR:
				if (slash_ok)
					nxt[j] = true;
				break;
			case TOK_DSTAR:
				nxt[j] = true;
				break;
			}
		}
		closure(toks, n, nxt);
		for (j = 0; j <= (size_t)n && !alive; j++)
			alive = nxt[j];
		tmp = cur;
		cur = nxt;
		nxt = tmp;
		if (!alive)
			break;
	}

	return cur[n] && !*str;
}

int pr_glob_match(const char *pattern, const char *str, bool pathname)
{
	struct pr_glob_scratch *s = pr_alloc(sizeof(*s));
	int ret;

	if (!s)
		return -ENOMEM;
	ret = pr_glob_match_scratch(pattern, str, pathname, s);
	pr_free(s);
	return ret;
}
