// SPDX-License-Identifier: GPL-2.0
/* Host-side unit tests for pathname normalisation (kernel/pr_path.h). */
#include <stdio.h>
#include "../kernel/pr_path.h"

static int failures;

/* @want NULL: @in can't be normalised. */
static void check(const char *in, size_t canon, const char *want)
{
	char buf[4096];
	int ret;

	strcpy(buf, in);
	ret = pr_path_normalize(buf, canon);
	if (want ? ret || strcmp(buf, want) : !ret) {
		printf("FAIL: normalize(\"%s\", %zu) = %d \"%s\", want %s\n",
		       in, canon, ret, ret ? "" : buf, want ? want : "failure");
		failures++;
	}
}

static void unclean(const char *p, bool want)
{
	if (pr_path_unclean(p) != want) {
		printf("FAIL: unclean(\"%s\") != %d\n", p, want);
		failures++;
	}
}

int main(void)
{
	/* Already normal. */
	check("/", 0, "/");
	check("/a", 0, "/a");
	check("/a/b/c", 0, "/a/b/c");
	/* Runs of '/' and "." components. */
	check("//a///b", 0, "/a/b");
	check("/a/./b/./c", 0, "/a/b/c");
	check("/./a", 0, "/a");
	/* ".." at the root stays there. */
	check("/../a", 0, "/a");
	check("/../../a/b", 0, "/a/b");
	/* ".." after a component the program named: may be a symlink. */
	check("/a/../b", 0, NULL);
	check("/a/b/../../c", 0, NULL);
	/* ...but after a canonical one (a cwd from d_path) it is resolved. */
	check("/home/u/../x", 7, "/home/x");		/* canon "/home/u" */
	check("/home/u/../../x", 7, "/x");
	check("/home/u/../../../x", 7, "/x");
	check("/home/u/a/../x", 7, NULL);		/* "a" is the program's */
	check("/home/u/./a/b", 7, "/home/u/a/b");
	check("/home/u//a", 7, "/home/u/a");
	/* A trailing '/', "." or "..": the syscall wants a directory. */
	check("/a/", 0, NULL);
	check("/a/.", 0, NULL);
	check("/home/u/..", 7, NULL);
	check("/home/u/.", 7, NULL);
	/* Relative paths are the caller's to make absolute. */
	check("a/b", 0, NULL);
	check("", 0, NULL);

	unclean("/a/b", false);
	unclean("/a.b/c..d/.e", false);
	unclean("/a//b", true);
	unclean("/a/./b", true);
	unclean("/a/../b", true);
	unclean("/a/.", true);
	unclean("/a/..", true);
	unclean("/", false);

	if (failures) {
		printf("%d path test(s) failed\n", failures);
		return 1;
	}
	printf("all path tests passed\n");
	return 0;
}
