// SPDX-License-Identifier: GPL-2.0
/*
 * path-remapper: query the path-remapper kernel module.
 *
 *   path-remapper [--exe EXE] [--cmdline CMDLINE] [--pid PID]
 *                 [--syscall NAME [--compat]] PATH
 *       Print, as JSON, the rules in the kernel that would apply to PATH.
 *       Exit status is 0 if at least one rule fully matches, 1 if none does.
 *   path-remapper --dump
 *       Print the whole in-kernel configuration as JSON.
 *   path-remapper --reload [FILE]
 *       Ask the kernel to re-read FILE (default: $PATH_REMAPPER_CONFIG, or
 *       the file the current rules came from).
 */
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <limits.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "../include/path_remapper.h"
#include "../kernel/pr_path.h"

#define DEVICE "/dev/" PR_DEVICE_NAME

static const char *progname = "path-remapper";

/* From PR_IOC_INFO: syscall indices from here on are the compat ABI's. */
static unsigned int compat_base = PR_SYSCALL_BITS;

static void die(const char *fmt, const char *arg)
{
	int err = errno;

	fprintf(stderr, "%s: ", progname);
	fprintf(stderr, fmt, arg);
	if (err)
		fprintf(stderr, ": %s", strerror(err));
	fputc('\n', stderr);
	exit(2);
}

static void *xcalloc(size_t size)
{
	void *p = calloc(1, size);

	if (!p)
		die("%s", "out of memory");
	return p;
}

static void copy_str(char *dst, const char *src, const char *what)
{
	if (strlen(src) >= PR_STR_MAX) {
		errno = ENAMETOOLONG;
		die("%s", what);
	}
	strcpy(dst, src);
}

/* --- JSON output --------------------------------------------------------- */

static void json_str(const char *s)
{
	putchar('"');
	for (; *s; s++) {
		unsigned char c = (unsigned char)*s;

		switch (c) {
		case '"':  fputs("\\\"", stdout); break;
		case '\\': fputs("\\\\", stdout); break;
		case '\b': fputs("\\b", stdout); break;
		case '\f': fputs("\\f", stdout); break;
		case '\n': fputs("\\n", stdout); break;
		case '\r': fputs("\\r", stdout); break;
		case '\t': fputs("\\t", stdout); break;
		default:
			if (c < 0x20 || c == 0x7f)
				printf("\\u%04x", c);
			else
				putchar(c);
		}
	}
	putchar('"');
}

static void json_key(int indent, const char *key)
{
	printf("%*s", indent, "");
	json_str(key);
	fputs(": ", stdout);
}

static void json_kv_str(int indent, const char *key, const char *val, bool last)
{
	json_key(indent, key);
	json_str(val);
	puts(last ? "" : ",");
}

static void json_kv_uint(int indent, const char *key, unsigned int val, bool last)
{
	json_key(indent, key);
	printf("%u%s\n", val, last ? "" : ",");
}

static void json_kv_u64(int indent, const char *key, unsigned long long val,
			bool last)
{
	json_key(indent, key);
	printf("%llu%s\n", val, last ? "" : ",");
}

static void json_kv_bool(int indent, const char *key, int val, bool last)
{
	json_key(indent, key);
	printf("%s%s\n", val < 0 ? "null" : val ? "true" : "false",
	       last ? "" : ",");
}

/* --- kernel interface ---------------------------------------------------- */

static int open_device(int flags)
{
	int fd = open(DEVICE, flags | O_CLOEXEC);

	if (fd < 0)
		die("cannot open %s (is the path_remapper module loaded?)", DEVICE);
	return fd;
}

static void get_info(int fd, struct pr_info *info)
{
	memset(info, 0, sizeof(*info));
	if (ioctl(fd, PR_IOC_INFO, info) < 0)
		die("%s", "PR_IOC_INFO");
	if (info->abi_version != PR_ABI_VERSION) {
		errno = 0;
		die("%s", "kernel module ABI version mismatch");
	}
	compat_base = info->compat_base;
}

static void get_rule(int fd, unsigned int index, struct pr_rule_info *ri)
{
	memset(ri, 0, sizeof(*ri));
	ri->index = index;
	if (ioctl(fd, PR_IOC_GET_RULE, ri) < 0)
		die("%s", "PR_IOC_GET_RULE");
}

/*
 * Name of syscall @nr according to the kernel module, which is the authority
 * on the syscall table the rules were parsed with. Names are cached.
 */
static const char *syscall_name(int fd, unsigned int nr)
{
	static char *cache[PR_SYSCALL_BITS];
	struct pr_syscall sc;

	if (nr >= PR_SYSCALL_BITS)
		return NULL;
	if (!cache[nr]) {
		memset(&sc, 0, sizeof(sc));
		sc.nr = nr;
		if (ioctl(fd, PR_IOC_SYSCALL, &sc) < 0)
			die("%s", "PR_IOC_SYSCALL");
		cache[nr] = strdup(sc.name);
		if (!cache[nr])
			die("%s", "out of memory");
	}
	return cache[nr];
}

/* Index of the syscall called @name in ABI @abi (PR_ABI_*), or -1 if the
 * kernel has none. */
static int syscall_nr(int fd, const char *name, unsigned int abi)
{
	struct pr_syscall sc;

	memset(&sc, 0, sizeof(sc));
	sc.abi = abi;
	if (strlen(name) >= sizeof(sc.name))
		return -1;
	strcpy(sc.name, name);
	if (ioctl(fd, PR_IOC_SYSCALL, &sc) < 0) {
		if (errno == ENOENT)
			return -1;
		die("%s", "PR_IOC_SYSCALL");
	}
	return (int)sc.nr;
}

/* The "access=" mode name of a rule's PR_ACCESS_* set ("ro", "rw", ...). */
static const char *access_name(unsigned int access)
{
	static char buf[16];

#define PR_ACCESS_MODE(name, classes) if (access == (classes)) return name;
	PR_ACCESS_MODES
#undef PR_ACCESS_MODE
	snprintf(buf, sizeof(buf), "0x%x", access);
	return buf;
}

/* The "scope=" name of a rule's PR_SCOPE_* value ("host", "all", ...). */
static const char *scope_name(unsigned int scope)
{
	static char buf[16];

#define PR_SCOPE(name, value) if (scope == (value)) return name;
	PR_SCOPES
#undef PR_SCOPE
	snprintf(buf, sizeof(buf), "%u", scope);
	return buf;
}

/* The "action=" name of a rule's PR_ACTION_* value ("remap", "pass"). */
static const char *action_name(unsigned int action)
{
	static char buf[16];

#define PR_ACTION(name, value) if (action == (value)) return name;
	PR_ACTIONS
#undef PR_ACTION
	snprintf(buf, sizeof(buf), "%u", action);
	return buf;
}

static bool rule_has_syscall(const struct pr_rule_info *ri, unsigned int nr)
{
	return nr < PR_SYSCALL_BITS && (ri->syscalls[nr / 64] >> (nr % 64)) & 1;
}

static void print_config(int indent, const struct pr_info *info, bool last)
{
	json_key(indent, "config");
	puts("{");
	json_kv_str(indent + 2, "source", info->source, false);
	json_kv_uint(indent + 2, "generation", info->generation, false);
	json_kv_uint(indent + 2, "rule_count", info->nr_rules, false);
	/* Syscalls the kernel has logged as touching a matching file. */
	json_kv_u64(indent + 2, "matches",
		    (unsigned long long)info->nr_matches, false);
	/* Path-taking syscalls the redirect missed under load (should be 0). */
	json_kv_u64(indent + 2, "missed",
		    (unsigned long long)info->nr_missed, false);
	/* Whether rules also see 32-bit (compat ABI) programs' syscalls. */
	json_kv_bool(indent + 2, "compat_abi", info->nr_compat_syscalls > 0,
		     false);
	/* The longest remapped path a rule may have on this kernel. */
	json_kv_uint(indent + 2, "remapped_max", info->remapped_max, true);
	printf("%*s}%s\n", indent, "", last ? "" : ",");
}

/* Every check that was evaluated passed (unevaluated ones don't count). */
static bool rule_applies(const struct pr_match *m)
{
	unsigned int need = PR_RES_PREFIX | PR_RES_PATH;

	if (m->flags & PR_MATCH_HAVE_EXE)
		need |= PR_RES_EXE;
	if (m->flags & PR_MATCH_HAVE_CMDLINE)
		need |= PR_RES_CMDLINE;
	if (m->flags & PR_MATCH_HAVE_SYSCALL)
		need |= PR_RES_SYSCALL;
	return (m->result & need) == need;
}

/* A JSON array of the rule's syscalls of one ABI, by name or by number. */
static void print_syscalls(int fd, int indent, const char *key,
			   const struct pr_rule_info *ri, bool compat,
			   bool numbers)
{
	unsigned int i, from = compat ? compat_base : 0;
	unsigned int to = compat ? PR_SYSCALL_BITS : compat_base;
	bool first = true;

	json_key(indent, key);
	putchar('[');
	for (i = from; i < to; i++) {
		if (!rule_has_syscall(ri, i))
			continue;
		printf("%s", first ? "" : ", ");
		if (numbers)
			printf("%u", i - from);
		else
			json_str(syscall_name(fd, i));
		first = false;
	}
	puts("],");
}

/*
 * Print one rule object. @checks is NULL for --dump; otherwise it holds the
 * PR_RES_* result and which process checks were evaluated.
 */
static void print_rule(int fd, int indent, const struct pr_rule_info *ri,
		       const struct pr_match *checks, bool last)
{
	char delim[2] = { (char)ri->delimiter, 0 };
	int in = indent + 2;

	printf("%*s{\n", indent, "");
	json_kv_uint(in, "index", ri->index, false);
	json_kv_uint(in, "line", ri->line, false);
	json_kv_str(in, "delimiter", delim, false);
	json_kv_str(in, "prefix", ri->prefix, false);
	json_kv_str(in, "path_glob", ri->path_glob, false);
	json_kv_str(in, "remapped_path", ri->remapped_path, false);
	/* The syscalls, in syscall number order, as parsed by the kernel:
	 * the native ABI's, then the 32-bit compat ABI's, by their own
	 * ABI's numbers. */
	print_syscalls(fd, in, "options", ri, false, false);
	print_syscalls(fd, in, "syscall_numbers", ri, false, true);
	print_syscalls(fd, in, "compat_options", ri, true, false);
	print_syscalls(fd, in, "compat_syscall_numbers", ri, true, true);
	json_kv_str(in, "options_raw", ri->options_str, false);
	/* Which opens of the open family the rule redirects. */
	json_kv_str(in, "access", access_name(ri->access), false);
	/* Which processes it redirects, by mount namespace and root. */
	json_kv_str(in, "scope", scope_name(ri->scope), false);
	/* remap, or pass: exempt from every remap rule. */
	json_kv_str(in, "action", action_name(ri->action), false);
	json_kv_str(in, "exe_glob", ri->exe_glob, false);
	json_kv_str(in, "cmdline_glob", ri->cmdline_glob, !checks);
	if (checks) {
		unsigned int r = checks->result;

		json_key(in, "checks");
		puts("{");
		json_kv_bool(in + 2, "prefix", !!(r & PR_RES_PREFIX), false);
		json_kv_bool(in + 2, "path_glob", !!(r & PR_RES_PATH), false);
		json_kv_bool(in + 2, "exe", checks->flags & PR_MATCH_HAVE_EXE ?
			     !!(r & PR_RES_EXE) : -1, false);
		json_kv_bool(in + 2, "cmdline",
			     checks->flags & PR_MATCH_HAVE_CMDLINE ?
			     !!(r & PR_RES_CMDLINE) : -1, false);
		json_kv_bool(in + 2, "syscall",
			     checks->flags & PR_MATCH_HAVE_SYSCALL ?
			     !!(r & PR_RES_SYSCALL) : -1, true);
		printf("%*s},\n", in, "");
		json_kv_bool(in, "applies", rule_applies(checks), true);
	}
	printf("%*s}%s\n", indent, "", last ? "" : ",");
}

static int cmd_dump(void)
{
	struct pr_rule_info *ri = xcalloc(sizeof(*ri));
	struct pr_info info;
	unsigned int i;
	int fd = open_device(O_RDONLY);

	get_info(fd, &info);
	puts("{");
	print_config(2, &info, false);
	json_key(2, "rules");
	puts(info.nr_rules ? "[" : "[]");
	for (i = 0; i < info.nr_rules; i++) {
		get_rule(fd, i, ri);
		print_rule(fd, 4, ri, NULL, i + 1 == info.nr_rules);
	}
	if (info.nr_rules)
		puts("  ]");
	puts("}");
	free(ri);
	close(fd);
	return 0;
}

static int cmd_reload(const char *file)
{
	struct pr_reload *rl = xcalloc(sizeof(*rl));
	char *abs = NULL;
	int fd;

	if (!file)
		file = getenv(PR_CONFIG_ENV);
	if (file && *file) {
		/* The kernel resolves relative paths against our cwd anyway,
		 * but an absolute path is what gets reported as the source. */
		abs = realpath(file, NULL);
		if (!abs)
			die("%s", file);
		copy_str(rl->path, abs, file);
	}

	fd = open_device(O_RDONLY);
	if (ioctl(fd, PR_IOC_RELOAD, rl) < 0)
		die("reload of %s failed (see dmesg)", abs ? abs : "configuration");
	close(fd);
	free(abs);
	free(rl);
	return cmd_dump();
}

static void read_process(const char *pid, char *exe, char *cmdline)
{
	char path[64];
	ssize_t n, i;
	int fd;

	snprintf(path, sizeof(path), "/proc/%s/exe", pid);
	n = readlink(path, exe, PR_STR_MAX - 1);
	if (n < 0)
		die("%s", path);
	exe[n] = '\0';

	snprintf(path, sizeof(path), "/proc/%s/cmdline", pid);
	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		die("%s", path);
	n = read(fd, cmdline, PR_STR_MAX - 1);
	if (n < 0)
		die("%s", path);
	close(fd);
	/* argv is NUL separated; join it with spaces. */
	while (n > 0 && cmdline[n - 1] == '\0')
		n--;
	for (i = 0; i < n; i++) {
		if (cmdline[i] == '\0')
			cmdline[i] = ' ';
	}
	cmdline[n] = '\0';
}

/* Returns false when there is no matching rule with index >= m->start. */
static bool next_match(int fd, struct pr_match *m)
{
	if (ioctl(fd, PR_IOC_MATCH, m) == 0)
		return true;
	if (errno != ENOENT)
		die("%s", "PR_IOC_MATCH");
	errno = 0;
	return false;
}

/*
 * @path as the module matches a syscall's pathname: the absolute path it
 * names, from our cwd if relative, normalised like pr_path_normalize() in
 * the kernel. NULL if it can't be (".." after a named component, say): the
 * kernel then doesn't match a relative name, and an absolute one as given.
 */
static char *match_path(const char *path)
{
	char cwd[PATH_MAX], *buf;

	if (path[0] == '/') {
		buf = strdup(path);
		if (!buf)
			die("%s", "out of memory");
		if (pr_path_unclean(path) && pr_path_normalize(buf, 0))
			strcpy(buf, path);
		return buf;
	}
	if (!getcwd(cwd, sizeof(cwd)))
		die("%s", "getcwd");
	buf = xcalloc(strlen(cwd) + strlen(path) + 2);
	sprintf(buf, "%s/%s", strcmp(cwd, "/") ? cwd : "", path);
	if (!*path || pr_path_normalize(buf, strlen(cwd))) {
		free(buf);
		return NULL;
	}
	return buf;
}

static int cmd_check(const char *path, const char *exe, const char *cmdline,
		     const char *pid, const char *syscall, bool compat)
{
	struct pr_rule_info *ri = xcalloc(sizeof(*ri));
	struct pr_match *m = xcalloc(sizeof(*m));
	struct pr_match *next = xcalloc(sizeof(*next));
	bool any, remapped_found;
	char *remapped = NULL;
	bool passed = false;
	struct pr_info info;
	int fd = open_device(O_RDONLY);

	char *as = match_path(path);

	if (!as) {
		errno = 0;
		die("can't tell what '%s' names: the kernel doesn't match it", path);
	}
	copy_str(m->path, as, "path");
	if (pid) {
		read_process(pid, m->exe, m->cmdline);
		m->flags = PR_MATCH_HAVE_EXE | PR_MATCH_HAVE_CMDLINE;
	}
	if (exe) {
		copy_str(m->exe, exe, "--exe");
		m->flags |= PR_MATCH_HAVE_EXE;
	}
	if (cmdline) {
		copy_str(m->cmdline, cmdline, "--cmdline");
		m->flags |= PR_MATCH_HAVE_CMDLINE;
	}

	get_info(fd, &info);
	if (syscall) {
		int nr = syscall_nr(fd, syscall,
				    compat ? PR_ABI_COMPAT : PR_ABI_NATIVE);

		if (nr < 0) {
			errno = 0;
			die(compat ? "unknown compat syscall '%s'" :
				     "unknown syscall '%s'", syscall);
		}
		m->syscall = nr;
		m->flags |= PR_MATCH_HAVE_SYSCALL;
	}
	puts("{");
	json_kv_str(2, "path", path, false);
	/* The absolute path rules are matched against. */
	json_kv_str(2, "matched_as", as, false);
	json_key(2, "syscall");
	if (syscall) {
		/* nr is the syscall's number in its own ABI. */
		printf("{ \"name\": ");
		json_str(syscall);
		printf(", \"abi\": \"%s\", \"nr\": %u },\n",
		       compat ? "compat" : "native",
		       compat ? m->syscall - compat_base : m->syscall);
	} else {
		puts("null,");
	}
	json_key(2, "process");
	if (m->flags & (PR_MATCH_HAVE_EXE | PR_MATCH_HAVE_CMDLINE)) {
		puts("{");
		if (m->flags & PR_MATCH_HAVE_EXE)
			json_kv_str(4, "exe", m->exe,
				    !(m->flags & PR_MATCH_HAVE_CMDLINE));
		if (m->flags & PR_MATCH_HAVE_CMDLINE)
			json_kv_str(4, "cmdline", m->cmdline, true);
		puts("  },");
	} else {
		puts("null,");
	}
	print_config(2, &info, false);

	/*
	 * Fetch matches one ahead of printing them, so we know whether the
	 * current one is the last element of the JSON array.
	 */
	json_key(2, "matches");
	m->start = 0;
	any = next_match(fd, m);
	puts(any ? "[" : "[],");
	while (any) {
		struct pr_match *tmp;
		bool more;

		get_rule(fd, m->index, ri);
		if (rule_applies(m) && ri->action == PR_ACTION_PASS)
			passed = true;
		else if (rule_applies(m) && !remapped)
			remapped = strdup(m->remapped_path);
		memcpy(next, m, sizeof(*next));
		next->start = m->index + 1;
		more = next_match(fd, next);
		print_rule(fd, 4, ri, m, !more);
		tmp = m;
		m = next;
		next = tmp;
		if (!more)
			puts("  ],");
		any = more;
	}
	/* A pass rule that applies wins over every remap rule. */
	if (passed) {
		free(remapped);
		remapped = NULL;
	}
	json_kv_bool(2, "passed", passed, false);
	json_kv_bool(2, "matched", !!remapped, false);
	json_key(2, "remapped_path");
	if (remapped)
		json_str(remapped);
	else
		fputs("null", stdout);
	puts("\n}");

	remapped_found = remapped != NULL;
	free(remapped);
	free(as);
	free(ri);
	free(m);
	free(next);
	close(fd);
	return remapped_found ? 0 : 1;
}

static void usage(FILE *f)
{
	fprintf(f,
		"usage: %s [--exe EXE] [--cmdline CMDLINE] [--pid PID]\n"
		"                     [--syscall NAME [--compat]] PATH\n"
		"       %s --dump\n"
		"       %s --reload [FILE]\n"
		"\n"
		"Query the path-remapper kernel module through " DEVICE ".\n"
		"\n"
		"  PATH              print the rules that match PATH as JSON; exit 0 if\n"
		"                    any rule applies, 1 otherwise\n"
		"  --exe EXE         also check each rule's exe glob against EXE\n"
		"  --cmdline CMD     also check each rule's cmdline glob against CMD\n"
		"  --pid PID         take EXE and CMD from /proc/PID\n"
		"  --syscall NAME    also check that NAME is in each rule's options\n"
		"  --compat          NAME is a syscall of the 32-bit compat ABI\n"
		"  --dump            print every rule loaded in the kernel\n"
		"  --reload [FILE]   make the kernel re-read FILE (default: $"
		PR_CONFIG_ENV ",\n"
		"                    else the currently loaded file); needs CAP_SYS_ADMIN\n",
		progname, progname, progname);
}

int main(int argc, char **argv)
{
	static const struct option longopts[] = {
		{ "exe", required_argument, NULL, 'e' },
		{ "cmdline", required_argument, NULL, 'c' },
		{ "pid", required_argument, NULL, 'p' },
		{ "syscall", required_argument, NULL, 's' },
		{ "compat", no_argument, NULL, 'C' },
		{ "dump", no_argument, NULL, 'd' },
		{ "reload", no_argument, NULL, 'r' },
		{ "help", no_argument, NULL, 'h' },
		{ NULL, 0, NULL, 0 },
	};
	const char *exe = NULL, *cmdline = NULL, *pid = NULL, *syscall = NULL;
	bool dump = false, reload = false, compat = false;
	int c;

	while ((c = getopt_long(argc, argv, "e:c:p:s:Cdrh", longopts, NULL)) != -1) {
		switch (c) {
		case 'e': exe = optarg; break;
		case 'c': cmdline = optarg; break;
		case 'p': pid = optarg; break;
		case 's': syscall = optarg; break;
		case 'C': compat = true; break;
		case 'd': dump = true; break;
		case 'r': reload = true; break;
		case 'h': usage(stdout); return 0;
		default: usage(stderr); return 2;
		}
	}

	errno = 0;
	if (dump) {
		if (optind != argc || reload) {
			usage(stderr);
			return 2;
		}
		return cmd_dump();
	}
	if (reload) {
		if (argc - optind > 1) {
			usage(stderr);
			return 2;
		}
		return cmd_reload(optind < argc ? argv[optind] : NULL);
	}
	if (argc - optind != 1) {
		usage(stderr);
		return 2;
	}
	if (compat && !syscall) {
		usage(stderr);
		return 2;
	}
	return cmd_check(argv[optind], exe, cmdline, pid, syscall, compat);
}
