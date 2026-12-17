// SPDX-License-Identifier: GPL-2.0
/*
 * open-test: open a file with a given syscall and flags, the way the access
 * mode tests need, and report what was opened.
 *
 *   open-test [--chroot DIR] [--cwd DIR] [--dirfd DIR] SYSCALL MODE PATH [DATA]
 *
 * SYSCALL is open, openat, openat2 or creat (raw syscalls, so libc can't
 * substitute one for another). MODE is
 *
 *   r    O_RDONLY: print the file's contents to stdout
 *   w    O_WRONLY|O_CREAT|O_TRUNC: write DATA (what podman does unpacking a
 *        layer file)
 *   a    O_WRONLY|O_APPEND: append DATA
 *   p    O_PATH: print the path the descriptor refers to
 *
 * With --chroot it first chroots into DIR (and chdirs to /), like a layer
 * unpacker or a build sandbox. --cwd then chdirs to DIR, and --dirfd opens
 * DIR and passes it to openat/openat2 as the dirfd (AT_FDCWD otherwise),
 * for relative PATHs. Exits 0 on success; on failure prints the
 * error ("open: No such file or directory") and exits 1.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static int dirfd_arg = AT_FDCWD;

static int do_open(const char *sc, const char *path, int flags)
{
	if (!strcmp(sc, "open")) {
#ifdef SYS_open
		return syscall(SYS_open, path, flags, 0644);
#else
		errno = ENOSYS;
		return -1;
#endif
	}
	if (!strcmp(sc, "openat"))
		return syscall(SYS_openat, dirfd_arg, path, flags, 0644);
	if (!strcmp(sc, "openat2")) {
		struct open_how how = { .flags = (unsigned int)flags };

		if (flags & O_CREAT)
			how.mode = 0644;
		return syscall(SYS_openat2, dirfd_arg, path, &how, sizeof(how));
	}
	if (!strcmp(sc, "creat")) {
#ifdef SYS_creat
		return syscall(SYS_creat, path, 0644);
#else
		errno = ENOSYS;
		return -1;
#endif
	}
	fprintf(stderr, "open-test: unknown syscall %s\n", sc);
	exit(2);
}

int main(int argc, char **argv)
{
	const char *sc, *mode, *path, *data = "";
	char buf[4096], link[64];
	ssize_t n;
	int fd, flags;

	if (argc > 2 && !strcmp(argv[1], "--chroot")) {
		if (chroot(argv[2]) || chdir("/")) {
			perror("chroot");
			return 1;
		}
		argc -= 2;
		argv += 2;
	}
	if (argc > 2 && !strcmp(argv[1], "--cwd")) {
		if (chdir(argv[2])) {
			perror("chdir");
			return 1;
		}
		argc -= 2;
		argv += 2;
	}
	if (argc > 2 && !strcmp(argv[1], "--dirfd")) {
		dirfd_arg = open(argv[2], O_RDONLY | O_DIRECTORY | O_CLOEXEC);
		if (dirfd_arg < 0) {
			perror("open dirfd");
			return 1;
		}
		argc -= 2;
		argv += 2;
	}
	if (argc < 4 || argc > 5) {
		fprintf(stderr, "usage: open-test [--chroot DIR] [--cwd DIR] [--dirfd DIR] open|openat|openat2|creat r|w|a|p PATH [DATA]\n");
		return 2;
	}
	sc = argv[1];
	mode = argv[2];
	path = argv[3];
	if (argc == 5)
		data = argv[4];

	switch (mode[0]) {
	case 'r': flags = O_RDONLY; break;
	case 'w': flags = O_WRONLY | O_CREAT | O_TRUNC; break;
	case 'a': flags = O_WRONLY | O_APPEND; break;
	case 'p': flags = O_PATH; break;
	default:
		fprintf(stderr, "open-test: unknown mode %s\n", mode);
		return 2;
	}

	fd = do_open(sc, path, flags | O_CLOEXEC);
	if (fd < 0) {
		fprintf(stderr, "open: %s\n", strerror(errno));
		return 1;
	}
	switch (mode[0]) {
	case 'r':
		while ((n = read(fd, buf, sizeof(buf))) > 0)
			fwrite(buf, 1, n, stdout);
		break;
	case 'w':
	case 'a':
		if (write(fd, data, strlen(data)) != (ssize_t)strlen(data) ||
		    write(fd, "\n", 1) != 1) {
			perror("write");
			return 1;
		}
		break;
	case 'p':
		snprintf(link, sizeof(link), "/proc/self/fd/%d", fd);
		n = readlink(link, buf, sizeof(buf) - 1);
		if (n < 0) {
			perror("readlink");
			return 1;
		}
		buf[n] = '\0';
		puts(buf);
		break;
	}
	close(fd);
	return 0;
}
