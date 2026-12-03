// SPDX-License-Identifier: GPL-2.0
/* Host-side unit tests for the kernel glob matcher (kernel/pr_glob.c). */
#include <stdio.h>
#include "../kernel/pr_glob.h"

static int failures;

static void check(const char *pat, const char *str, int pathname, int want)
{
	int got = pr_glob_match(pat, str, pathname);

	if (got != want) {
		printf("FAIL: glob(\"%s\", \"%s\", pathname=%d) = %d, want %d\n",
		       pat, str, pathname, got, want);
		failures++;
	}
}

int main(void)
{
	/* README example */
	check("/nix/**/cacerts", "/nix/d/cacerts", 1, 1);
	check("/nix/**/cacerts", "/nix/cacerts", 1, 1);
	check("/nix/**/cacerts", "/nix/a/b/c/cacerts", 1, 1);
	check("/nix/**/cacerts", "/nix/a/b/c/cacerts.bak", 1, 0);
	check("/nix/**/cacerts", "/nixos/cacerts", 1, 0);
	check("/nix/**/cacerts", "/nix/a/xcacerts", 1, 0);

	/* single star does not cross '/' in pathname mode */
	check("/nix/*/cacerts", "/nix/d/cacerts", 1, 1);
	check("/nix/*/cacerts", "/nix/a/b/cacerts", 1, 0);
	check("/nix/*/cacerts", "/nix/a/b/cacerts", 0, 1);
	check("/nix/*", "/nix/", 1, 1);
	check("/nix/**", "/nix/a/b", 1, 1);
	check("/nix/a**b", "/nix/a/x/b", 1, 1);
	check("*", "/usr/bin/cat", 0, 1);
	check("*", "", 0, 1);
	check("*", "/usr/bin/cat", 1, 0);
	check("*/cat", "/usr/bin/cat", 0, 1);
	check("cat", "cat", 0, 1);
	check("cat", "cat /etc/x", 0, 0);
	check("cat *", "cat /etc/x", 0, 1);
	check("", "", 1, 1);
	check("", "a", 1, 0);
	check("a", "", 1, 0);

	/* ? and classes */
	check("/tmp/?", "/tmp/a", 1, 1);
	check("/tmp/?", "/tmp/ab", 1, 0);
	check("/tmp?a", "/tmp/a", 1, 0);
	check("/tmp?a", "/tmp/a", 0, 1);
	check("file[0-9].txt", "file7.txt", 1, 1);
	check("file[0-9].txt", "filex.txt", 1, 0);
	check("file[!0-9].txt", "filex.txt", 1, 1);
	check("file[^0-9].txt", "file1.txt", 1, 0);
	check("a[]]b", "a]b", 1, 1);
	check("a[!]]b", "a]b", 1, 0);
	check("a[x-]b", "a-b", 1, 1);
	check("a[/]b", "a/b", 1, 0);
	check("a[/]b", "a/b", 0, 1);
	check("a[b", "a[b", 1, 1);

	/* escapes */
	check("a\\*b", "a*b", 1, 1);
	check("a\\*b", "axb", 1, 0);
	check("a\\[b]", "a[b]", 1, 1);
	check("trailing\\", "trailing\\", 1, 1);

	/* many stars: no exponential blowup */
	check("a*a*a*a*a*a*a*a*a*a*a*a*a*a*b", "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", 0, 0);
	check("**/**/**/**/**/**/x", "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/y", 1, 0);
	check("**/**/**/**/**/**/x", "a/b/c/d/e/f/g/h/i/j/k/l/m/n/o/p/x", 1, 1);

	if (failures) {
		printf("%d glob test(s) failed\n", failures);
		return 1;
	}
	printf("all glob tests passed\n");
	return 0;
}
