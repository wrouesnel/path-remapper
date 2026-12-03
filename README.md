
Format of the /etc/path-remapper file:

```
<delimiter><prefix><delimiter><filepath glob><delimiter><remapped path><delimiter><options><delimiter><process exe glob><delimiter><process commandline glob><delimiter>\n
```

Example of using the file:

```
:/nix/:/nix/**/cacerts:/etc/ssl/certs/java/cacerts:read:*:cat:
```

The current configuration can be checked using the user-land `path-remapper` command to check if a supplied path
would match:

e.g.

```bash
$ path-remapper /nix/d/cacerts
```

This will output a JSON formatted expression of the configuration object in the kernel via an ioctl.


## Implementation

```
include/path_remapper.h   ioctl ABI shared by the module and the tool
kernel/pr_main.c          module: config loading, parser, /dev/path-remapper ioctls
kernel/pr_hook.c          module: kprobe-based syscall interception and logging
kernel/pr_glob.c          glob matcher (also built on the host for unit tests)
kernel/pr_syscalls.c      syscall name <-> number tables (from the generated pr_syscalls.h)
user/path-remapper.c      userspace query tool (JSON output)
tests/                    QEMU harness, guest test suite, glob unit tests
```

Build and test (needs kernel headers, `busybox-static`, `qemu-system-x86`):

```bash
make                 # kernel/path_remapper.ko and user/path-remapper (static)
make check           # host glob tests, then boots the kernel in QEMU and runs tests/guest-tests.sh
```

`tests/run-qemu.sh` boots `/boot/vmlinuz-$(uname -r)` by default (override with `KVER=`/`KERNEL=`),
uses KVM when `/dev/kvm` is writable and TCG otherwise, and validates every JSON document with
`tests/check-log.py`. The console log is kept in `build/console.log`.

### Choosing the configuration file

At load time, the module uses the first of:

1. the `config_path=` module parameter,
2. `PATH_REMAPPER_CONFIG` from the environment of the process loading the module,
3. `/etc/path-remapper` (if this default file is missing, the module loads with no rules).

```bash
sudo PATH_REMAPPER_CONFIG=/srv/remap.conf insmod kernel/path_remapper.ko
```

The module reads the loading process's environment block (the one `/proc/PID/environ` shows), so
the loader has to be `exec`'d with the variable set. kmod's `insmod`/`modprobe` always are.
busybox `sh`, however, runs applets like `insmod` without `exec`, so there you'd use
`env PATH_REMAPPER_CONFIG=... insmod ...`.

### Parsing rules

- Every non-blank line is one rule. The first character is the delimiter, and it can differ from
  line to line. The line must have exactly six fields and end with the delimiter. `\r\n` line
  endings are accepted.
- `prefix`, `filepath glob`, `remapped path` and `options` must not be empty. `prefix` and
  `remapped path` must be absolute. An empty exe/cmdline glob matches any process.
- `options` lists the syscalls the rule applies to, separated by `,` or `|` (e.g. `openat,read`).
  Each name must be a native syscall of the kernel the module was built for, spelled exactly as in
  `__NR_<name>`: `read`, `openat`, `execve`. These are rejected: `exec`, `READ`, `sys_read`,
  compat-only names like `waitpid` on x86_64, and empty entries such as `read,,write` or `read,`.
  At build time Kbuild generates `kernel/pr_syscalls.h` from the target kernel's `<asm/unistd.h>`,
  which gives 382 syscalls on x86_64 6.17. At parse time each name is found by binary search in a
  sorted table. Each rule stores its syscalls as a bitmap indexed by syscall number
  (`DECLARE_BITMAP(syscalls, NR_syscalls)`, 59 bytes on x86_64), so checking a syscall is a
  single `test_bit()`. Duplicates collapse into one bit.
- Each field is limited to 2047 bytes, so each ioctl struct stays below the 16 KiB `_IOC_SIZE` limit.
- If any line is invalid, the whole file is rejected, and the reason and line number are logged
  to `dmesg`. A failed reload keeps the old rules.
- Globs: `?`, `*`, `[a-z]`/`[!a-z]`, `\` escapes and `**`. In path globs `*` doesn't cross `/`,
  `**` does, and `**/` also matches zero directories (`/nix/**/cacerts` matches `/nix/cacerts`).
  In exe/cmdline globs `*` matches `/` too. The cmdline is argv joined with single spaces.

### ioctls on `/dev/path-remapper`

| ioctl             | purpose                                                              |
|-------------------|----------------------------------------------------------------------|
| `PR_IOC_INFO`     | ABI version, rule count, source file, reload generation, match count |
| `PR_IOC_GET_RULE` | fetch rule *n*: all six fields plus the syscall bitmap (`__u64[16]`) |
| `PR_IOC_MATCH`    | next rule at index >= `start` whose prefix and path glob match a path; optionally checks the exe/cmdline globs and a syscall number |
| `PR_IOC_RELOAD`   | re-read the config (needs `CAP_SYS_ADMIN`)                           |
| `PR_IOC_SYSCALL`  | syscall name -> number or number -> name, using the module's own table |

The tool gets syscall names from the module with `PR_IOC_SYSCALL`, not from its own headers, so
the names always match the table the rules were parsed with. The ABI version is 3.

### Syscall interception

The loaded rules are also matched against live syscalls, resolved by name through kallsyms so no
symbol needs to be exported. `kernel/pr_hook.c` recovers, for each candidate syscall:

- the file's path;
- the syscall number, with `syscall_get_nr(current, task_pt_regs(current))`;
- the calling program's exe path (`current->mm->exe_file`) and command line (`mm->arg_start`).

It then runs the same prefix + path-glob + syscall-bit + exe-glob + cmdline-glob check the
`PR_IOC_MATCH` ioctl does. There are two independent behaviours, each with a module parameter.

**Logging (`log_hits`, default `Y`).** Kprobes on the VFS entry points that carry a file —
`vfs_open` (the `open`/`openat` family), `vfs_read` and `vfs_write` — observe accesses. These see
the resolved, canonical path (via `d_path()`, no user copy) and also catch `read`/`write` on
already-open fds. On a match the module bumps a counter (reported as `matches` by `PR_IOC_INFO`)
and, when `log_hits` is set, logs one rate-limited line:

```
path_remapper: match: pid=275 comm=cat syscall=openat(257) path=/watch/target rule=0 (line=1) -> /remapped/secret
```

**Redirection (`intercept`, default `N`).** A kretprobe on `getname_flags()` sees the pathname of a
path-taking syscall just after the kernel copies it in from userspace but *before* it is resolved.
When a rule matches, the module overwrites that kernel-side pathname buffer in place with the rule's
remapped path, so the syscall goes on to operate on the remapped path. `getname_flags()` allocates a
`PATH_MAX` buffer, and rule fields are shorter than that, so the overwrite always fits. This turns,
for example, `openat("/watch/target")` into an open of `/watch/real`:

```
path_remapper: redirect: pid=331 comm=cat syscall=openat(257) /watch/target -> /watch/real (rule=0 line=1)
```

Both parameters can be set at load time (`insmod path_remapper.ko intercept=1 log_hits=0`) or at
runtime through `/sys/module/path_remapper/parameters/`. Matching and the `matches` counter run
regardless of `log_hits`.

Constraints that shaped the design, because probe handlers run in atomic context and must not sleep
or fault:

- The configuration is published under **RCU** (`rcu_assign_pointer` + `synchronize_rcu` on reload),
  so a handler reads it under `rcu_read_lock()` instead of a sleeping lock. A per-config
  `any_syscalls` bitmap (the union of every rule's syscalls) gives a one-`test_bit()` bail-out for
  syscalls no rule cares about.
- The glob matcher never allocates: each CPU owns a preallocated `struct pr_glob_scratch`.
- The command line is read with `copy_from_user_nofault()`; if the pages are not resident the
  cmdline is treated as unavailable and rules that constrain it simply don't match.

Limitations: interception covers native syscalls that reach those functions; the module still works
as a queryable rule store if a probe cannot be attached. Redirection matches the raw path the
program passed to the syscall (as `getname` sees it), so it applies to absolute paths — a relative
path won't match the absolute `prefix`/`path glob`. Redirection only rewrites the path a syscall
resolves; it does not follow the file across an already-open fd.

### `path-remapper` tool

```
path-remapper [--exe EXE] [--cmdline CMD] [--pid PID] [--syscall NAME] PATH
                                                             # rules matching PATH (exit 0 if one applies)
path-remapper --dump                                         # whole in-kernel configuration
path-remapper --reload [FILE]                                # re-read FILE / $PATH_REMAPPER_CONFIG
```

Example output with the configuration above:

```json
{
  "path": "/nix/d/cacerts",
  "syscall": null,
  "process": null,
  "config": {
    "source": "/etc/path-remapper",
    "generation": 1,
    "rule_count": 1,
    "matches": 0
  },
  "matches": [
    {
      "index": 0,
      "line": 1,
      "delimiter": ":",
      "prefix": "/nix/",
      "path_glob": "/nix/**/cacerts",
      "remapped_path": "/etc/ssl/certs/java/cacerts",
      "options": ["read"],
      "syscall_numbers": [0],
      "options_raw": "read",
      "exe_glob": "*",
      "cmdline_glob": "cat",
      "checks": {
        "prefix": true,
        "path_glob": true,
        "exe": null,
        "cmdline": null,
        "syscall": null
      },
      "applies": true
    }
  ],
  "matched": true,
  "remapped_path": "/etc/ssl/certs/java/cacerts"
}
```

`options` holds the syscall names decoded from the kernel's bitmap, in syscall-number order, and
`syscall_numbers` holds their numbers. `null` in `checks` means the check wasn't evaluated because
no exe, cmdline or syscall was given. `applies` is true when every evaluated check passed. The
top-level `remapped_path` comes from the first rule that applies. `config.matches` is the running
count of syscalls the kernel has logged as touching a matching file (see interception, above).
