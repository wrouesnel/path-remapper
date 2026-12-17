// SPDX-License-Identifier: GPL-2.0
/*
 * compat-open-test: open a file with a 32-bit (ia32) syscall and print it,
 * for the compat ABI tests. Freestanding (no libc), so it builds with any
 * x86-64 gcc: gcc -m32 -static -nostdlib.
 *
 *   compat-open-test [-C DIR] [-d DIR] open|openat PATH
 *
 * -C chdirs to DIR first; -d opens DIR and passes it as openat's dirfd
 * (AT_FDCWD otherwise). PATH is opened O_RDONLY and copied to stdout.
 * Exits 0, or 1 after printing "open: errno N".
 */
#define NR_exit		1
#define NR_read		3
#define NR_write	4
#define NR_open		5
#define NR_chdir	12
#define NR_openat	295
#define O_RDONLY	0
#define O_DIRECTORY	0200000
#define AT_FDCWD	(-100)

static long sys(long nr, long a, long b, long c, long d)
{
	long ret;

	__asm__ volatile ("int $0x80"
			  : "=a" (ret)
			  : "a" (nr), "b" (a), "c" (b), "d" (c), "S" (d)
			  : "memory");
	return ret;
}

static int eq(const char *a, const char *b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a == *b;
}

static long len(const char *s)
{
	long n = 0;

	while (s[n])
		n++;
	return n;
}

static void out(int fd, const char *s)
{
	sys(NR_write, fd, (long)s, len(s), 0);
}

static void die(const char *what, long err)
{
	char num[12], *p = num + sizeof(num) - 1;

	*p = '\0';
	err = -err;
	do
		*--p = '0' + err % 10;
	while (err /= 10);
	out(2, what);
	out(2, ": errno ");
	out(2, p);
	out(2, "\n");
	sys(NR_exit, 1, 0, 0, 0);
}

void cmain(long *sp);
void cmain(long *sp)
{
	int argc = (int)sp[0];
	char **argv = (char **)(sp + 1);
	long dfd = AT_FDCWD, fd, n;
	static char buf[4096];
	int i = 1;

	while (i + 1 < argc && argv[i][0] == '-') {
		if (eq(argv[i], "-C")) {
			n = sys(NR_chdir, (long)argv[i + 1], 0, 0, 0);
			if (n < 0)
				die("chdir", n);
		} else if (eq(argv[i], "-d")) {
			dfd = sys(NR_open, (long)argv[i + 1],
				  O_RDONLY | O_DIRECTORY, 0, 0);
			if (dfd < 0)
				die("open dir", dfd);
		} else {
			break;
		}
		i += 2;
	}
	if (argc - i != 2) {
		out(2, "usage: compat-open-test [-C DIR] [-d DIR] open|openat PATH\n");
		sys(NR_exit, 2, 0, 0, 0);
	}
	if (eq(argv[i], "open"))
		fd = sys(NR_open, (long)argv[i + 1], O_RDONLY, 0, 0);
	else if (eq(argv[i], "openat"))
		fd = sys(NR_openat, dfd, (long)argv[i + 1], O_RDONLY, 0);
	else
		fd = -38;	/* ENOSYS */
	if (fd < 0)
		die("open", fd);
	while ((n = sys(NR_read, fd, (long)buf, sizeof(buf), 0)) > 0)
		sys(NR_write, 1, (long)buf, n, 0);
	sys(NR_exit, 0, 0, 0, 0);
}

__asm__(".globl _start\n"
	"_start:\n"
	"	xorl %ebp, %ebp\n"
	"	movl %esp, %eax\n"
	"	andl $-16, %esp\n"
	"	subl $12, %esp\n"
	"	pushl %eax\n"
	"	call cmain\n"
	"	hlt\n");
