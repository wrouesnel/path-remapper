
Format of the /etc/path-remapper file:

```
<delimiter><prefix><delimiter><filepath glob><delimiter><remapped path><delimiter><options><delimiter><process exe glob><delimiter><process commandline glob><delimiter>\n
```

Example of using the file:

```
:/nix/:/nix/**/cacerts:/etc/ssl/certs/java/cacerts:read:*:cat:
```

A rule redirects only opens that read the file, unless its options say `access=rw`. This one makes
programs that read Nix's CA bundle read the host's, while a program that creates or writes that
path (say, an image layer being unpacked) writes the path it named:

```
:/nix/:/nix/store/*-nss-cacert-*/etc/ssl/certs/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:openat:::
```

With `openat,access=rw` instead, every `openat` of the bundle, including a create or a write, would
go to `/etc/ssl/certs/ca-certificates.crt`.

A rule also redirects only processes on the host, unless its options say `scope=all`. A process in
its own mount namespace (a Nix build sandbox, a container) or in a chroot opens the path it names,
so a Nix build that archives `nss-cacert`'s store path gets that path's bundle, not the host's (see
[Scopes](#scopes)).

The current configuration can be checked using the user-land `path-remapper` command to check if a supplied path
would match:

e.g.

```bash
$ path-remapper /nix/d/cacerts
```

This will output a JSON formatted expression of the configuration object in the kernel via an ioctl.

## Limitations

path-remapper is a blunt tool. Know what it can't do before relying on it:

- **One configuration for the whole system.** Every loaded rule applies to every process it
  matches, for every user and every service. There is no per-user, per-service or per-cgroup
  configuration.
- **Scopes are all or nothing.** A rule either redirects only processes on the host (`scope=host`,
  the default) or every process in every mount namespace and chroot alike (`scope=all`). It can't
  single out one container, build sandbox or chroot. With `host`, nothing in a mount namespace or
  chroot of its own is redirected. That includes services systemd sandboxes (`PrivateTmp=`,
  `ProtectSystem=`, ...). See [Scopes](#scopes).
- **It matches the path a syscall names, not the file.** Redirection sees the pathname a program
  passed, before the kernel resolves it, and matches the absolute path that names: a relative
  name is taken against the cwd or the dirfd its syscall uses, and `//`, `/./` and `..` against
  the real directory are normalised (see [Pathnames](#pathnames)). A `..` after a component the
  program named, which may be a symlink, can't be resolved that way, so such a name matches only
  as written. A different path to the same file, through a symlink or a bind mount, doesn't match.
  An fd that is already open isn't followed, and io_uring's opens aren't seen.
- **Exe and command line globs identify programs, they don't authenticate them.** Any binary at a
  path that matches an exe glob counts as that program, so an `action=pass` rule exempts whatever
  runs from there. Neither remapping nor exemption is a security boundary.
- **Native and 32-bit syscalls, not x32.** A rule's syscall names cover 32-bit programs' syscalls
  of the same names (ia32 on x86_64, AArch32 on arm64), but x32 programs are never matched.
- **Remapped paths are short on 7.0 and later.** The remapped path is written over the kernel's
  own copy of the syscall's pathname. From 7.0 a short pathname is copied into a buffer of under
  170 bytes, so a rule's remapped path can be no longer than that (167 bytes on x86_64 and
  arm64). The tool reports the limit as `remapped_max`, and a longer one is refused at load.
- **Under extreme load a redirect can be missed.** The module tracks 64 path lookups in flight per
  CPU. A lookup beyond that isn't seen: its path is neither redirected nor exempted. The tool
  reports how many as `missed`.
- **It hooks kernel internals.** Interception uses kprobes on `getname_flags()` and the VFS entry
  points, and rewrites the kernel's copy of the pathname in place. These are not stable
  interfaces, so a new kernel can change or break the behaviour, as 7.0's smaller pathname buffer
  did. Test each kernel you ship it on (see [Syscall interception](#syscall-interception)).
- **Load it from the real root.** `scope=host` rules redirect processes whose root is the
  loader's. Loaded from the initramfs, that is the initial rootfs, which nothing uses after
  `switch_root`, so they then redirect nothing (the module warns).

## Implementation

```
include/path_remapper.h   ioctl ABI shared by the module and the tool
kernel/pr_main.c          module: config loading, parser, /dev/path-remapper ioctls
kernel/pr_hook.c          module: kprobe-based syscall interception and logging
kernel/pr_glob.c          glob matcher (also built on the host for unit tests)
kernel/pr_path.h          pathname normalisation (shared with the tool and the unit tests)
kernel/pr_syscalls.c      syscall name <-> number tables (from the generated pr_syscalls.h and
                          pr_syscalls_compat.h), and what each syscall's arguments are
user/path-remapper.c      userspace query tool (JSON output)
tests/                    QEMU harness, guest test suite, glob unit tests, open-test helper
```

Build and test (needs kernel headers, `busybox-static`, `qemu-system-x86`):

```bash
make                 # kernel/path_remapper.ko and user/path-remapper (static)
make check           # host glob and path tests, then boots the kernel in QEMU and runs tests/guest-tests.sh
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
- `prefix`, `filepath glob` and `options` must not be empty, and neither may `remapped path`,
  except in an `action=pass` rule, where it must be empty (see [Actions](#actions)). `prefix`
  and `remapped path` must be absolute. An empty exe/cmdline glob matches any process.
- `options` lists the syscalls the rule applies to, separated by `,` or `|` (e.g. `openat,read`),
  and may hold one `access=<mode>`, one `scope=<scope>` and one `action=<action>` among them (see
  [Access modes](#access-modes), [Scopes](#scopes) and [Actions](#actions)). At least one
  syscall is required. Each name must be a syscall of the kernel the module was built for, native
  or 32-bit compat, spelled exactly as in `__NR_<name>`: `read`, `openat`, `execve`. A name is
  that syscall in every ABI that has one of the name: `openat` covers 64-bit and 32-bit
  programs' `openat`, and a name only the compat ABI has (`stat64`, `waitpid` on x86_64) covers
  32-bit programs only. These are rejected: `exec`, `READ`, `sys_read`, `ia32_open`, and empty
  entries such as `read,,write` or `read,`. At build time Kbuild generates `kernel/pr_syscalls.h`
  from the target kernel's `<asm/unistd.h>` (382 syscalls on x86_64 6.17), and
  `kernel/pr_syscalls_compat.h` from its `__NR_ia32_*` (x86_64) or `__NR_compat32_*` (arm64,
  6.11 and later) macros (460 on x86_64 6.17). At parse time each name is found by binary search
  in the sorted tables. Both ABIs' syscalls are numbered in one index space, the compat ABI's
  after the native ones, and each rule stores its syscalls as a bitmap over it, so checking a
  syscall is a single `test_bit()`. Duplicates collapse into one bit.
- A rule's `remapped path` can be no longer than the kernel can substitute for a syscall's
  pathname: 167 bytes from 7.0 on, the field limit before (see [Limitations](#limitations)).
- `access=` takes one of the modes below; any other value (`access=wx`, `access=RO`, `access=`),
  or a second `access=`, makes the line invalid. The same goes for `scope=` and `action=`.
- Each field is limited to 2047 bytes, so each ioctl struct stays below the 16 KiB `_IOC_SIZE` limit.
- If any line is invalid, the whole file is rejected, and the reason and line number are logged
  to `dmesg`. A failed reload keeps the old rules.
- Globs: `?`, `*`, `[a-z]`/`[!a-z]`, `\` escapes and `**`. In path globs `*` doesn't cross `/`,
  `**` does, and `**/` also matches zero directories (`/nix/**/cacerts` matches `/nix/cacerts`).
  In exe/cmdline globs `*` matches `/` too. The cmdline is argv joined with single spaces.

### Access modes

`access=` decides which opens of the **open family** (`open`, `openat`, `openat2`, `creat`) a
rule redirects, by what the open does to the file:

| mode | redirects                                                                    |
|------|------------------------------------------------------------------------------|
| `ro` | **default**. Only reads: `O_RDONLY` with none of `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_TMPFILE` |
| `rw` | every open, whatever its flags (the behaviour before access modes existed)   |

So under `ro`, an open that writes, creates, truncates or appends goes to the path the program
named, and so does an `O_PATH` open, and `creat()` is always one of these. An `O_PATH` descriptor
can't read the file, but it can change it (`fchownat(..., AT_EMPTY_PATH)`, reopening through
`/proc/self/fd` for writing), and unpackers use it after creating a file, so `ro` leaves it on the
named path.

The flags come from the syscall's own arguments as saved on syscall entry (`open`/`openat`'s
`flags`). `openat2` passes them in a `struct open_how` in user memory, which the probe reads
without faulting; if that fails, the open counts as unclassified, which only `rw` redirects (`ro`
fails safe and leaves the path alone). Another thread can change `open_how` after the kernel has
copied it, so for `openat2` the classification is the caller's word; this matters little, since
the redirected open runs with the caller's own permissions on the remapped path.

The mode applies only to the open family. Any other syscall a rule lists (`stat`, `execve`,
`truncate`, ...) is redirected whatever its arguments, as before. The logging hooks honour the
mode too: a write open of a file whose rule is `ro` isn't logged as a match.

The modes are listed in one place, `PR_ACCESS_MODES` in `include/path_remapper.h`, as sets of
classes (`PR_ACCESS_READ`, `PR_ACCESS_WRITE`, `PR_ACCESS_PATH`), so a new mode such as `wo` or
`create` is one line there (plus a class, if it needs a finer one).

### Scopes

`scope=` decides which processes a rule redirects, by where they live:

| scope  | redirects                                                                  |
|--------|----------------------------------------------------------------------------|
| `host` | **default**. Only processes in the host's mount namespace whose root directory is the host's root |
| `all`  | every process, whatever its namespace or root (the behaviour before scopes existed) |

The host's mount namespace is the initial one, `init_task`'s. The host's root is the root
directory of the process that loaded the module (`insmod`/`modprobe`, at boot), recorded once at
load and kept until unload; a reload doesn't change it. A process is on the host when its
`nsproxy->mnt_ns` is the initial namespace and its `fs->root` is that same mount and dentry. So
`unshare -m` (even with nothing else changed), a Nix build sandbox (new mount namespace,
`pivot_root`), a container, and a `chroot` in the host's namespace are all off the host, and their
opens go to the paths they name, under any access mode. If the loader itself isn't in the initial
mount namespace, the module logs a warning and no process is on the host, so `host` rules redirect
nothing.

Beware services that systemd sandboxes (`PrivateTmp=`, `ProtectSystem=`, `RootDirectory=`, ...):
they run in their own mount namespace, so `host` rules don't redirect them either. A rule that
must reach them needs `scope=all`.

The logging hooks honour the scope too. The scopes are listed in `PR_SCOPES` in
`include/path_remapper.h`; they are values, not sets, so a later scope can pin a rule to one other
mount namespace or chroot.

### Actions

`action=` decides what a rule does to the accesses it matches:

| action  | does                                                                       |
|---------|----------------------------------------------------------------------------|
| `remap` | **default**. Redirects the access to the rule's remapped path              |
| `pass`  | Leaves the access on the path it names, whatever any remap rule says       |

A pass rule wins over every remap rule that matches the same access, wherever the two are in
the file, so a set of pass rules is an exclusion list. Use it for the programs that read files as
data and must see what is really there: a tool that hashes or archives a directory tree (Nix
dumping a store path to a NAR, a binary cache client pushing one) would otherwise pack the
remapped file's contents under the original name.

```
:/nix/:/nix/**/certifi/cacert.pem:/etc/ssl/certs/ca-certificates.crt:openat:::
:/nix/:/nix/store/**::openat,action=pass:/nix/store/*/bin/nix::
```

Here every host process that opens a certifi bundle gets the host's, except Nix itself.

A pass rule matches like any other: prefix, path glob, syscalls, exe and cmdline globs, scope
and access mode. Its remapped path must be empty, and its access mode defaults to `rw` (every
open), so it exempts writes from an `access=rw` remap rule too. `access=ro` limits it to reads.
With `log_hits`, an exempted syscall logs a `pass:` line instead of `redirect:`, and it doesn't
count as a match. A config without pass rules stops at its first matching rule, as before; one
with pass rules keeps looking for a pass rule after a remap rule matches.

The actions are listed in `PR_ACTIONS` in `include/path_remapper.h`.

### ioctls on `/dev/path-remapper`

| ioctl             | purpose                                                              |
|-------------------|----------------------------------------------------------------------|
| `PR_IOC_INFO`     | ABI version, rule count, source file, reload generation, match count, redirects missed, the compat ABI's index range, the longest remapped path |
| `PR_IOC_GET_RULE` | fetch rule *n*: all six fields, the syscall bitmap (`__u64[32]`, both ABIs), the access mode (`access`, a `PR_ACCESS_*` set) and the scope (`scope`, a `PR_SCOPE_*` value) and the action (`action`, a `PR_ACTION_*` value) |
| `PR_IOC_MATCH`    | next rule at index >= `start` whose prefix and path glob match a path; optionally checks the exe/cmdline globs and a syscall number |
| `PR_IOC_RELOAD`   | re-read the config (needs `CAP_SYS_ADMIN`)                           |
| `PR_IOC_SYSCALL`  | syscall name -> index, in the native or compat ABI, or index -> name and ABI, using the module's own tables |

The tool gets syscall names from the module with `PR_IOC_SYSCALL`, not from its own headers, so
the names always match the table the rules were parsed with. `PR_IOC_MATCH` doesn't look at access
modes, scopes or actions: it says which rules match a path, not which opens they redirect. The
tool's check applies pass rules itself: if a pass rule applies, it reports `"passed": true` and
no remapped path. The ABI version is 7 (version 4 added `pr_rule_info.access`, in the field
that was `reserved`; version 5 added `pr_rule_info.scope`, and a new `reserved`, so the struct and
`PR_IOC_GET_RULE` grew by 8 bytes; version 6 added `pr_rule_info.action`, in that `reserved`;
version 7 made syscall bitmaps 2048 bits, indexing both ABIs, added `pr_info.nr_missed`,
`compat_base`, `nr_compat_syscalls` and `remapped_max`, and `pr_syscall.abi` in its `reserved`).

### Syscall interception

The loaded rules are also matched against live syscalls, resolved by name through kallsyms so no
symbol needs to be exported. `kernel/pr_hook.c` recovers, for each candidate syscall:

- the file's path;
- the syscall number, with `syscall_get_nr(current, task_pt_regs(current))`, and its ABI: a 32-bit
  (compat) syscall is matched at its index in the compat ABI's part of the bitmap, and x32 ones are
  skipped;
- the calling program's exe path (`current->mm->exe_file`) and command line (`mm->arg_start`).

It then runs the same prefix + path-glob + syscall-bit + exe-glob + cmdline-glob check the
`PR_IOC_MATCH` ioctl does, then the rule's access mode and [scope](#scopes). There are two independent behaviours, each with a module parameter.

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
When a rule matches (including its [access mode](#access-modes), for an open), the module
overwrites that kernel-side pathname buffer in place with the rule's
remapped path, so the syscall goes on to operate on the remapped path. The overwrite must fit the
buffer the name is in: a long name is copied into a `PATH_MAX` buffer, and a short one into the
rest of its `struct filename`, which up to 6.17 is most of a `PATH_MAX` allocation, and from 7.0 is
under 170 bytes (`EMBEDDED_NAME_MAX`). Rules whose remapped path can't fit the smaller are refused
at load. Rules match the absolute path the name names (see [Pathnames](#pathnames)), and the
remapped path is absolute, so it replaces a relative name too. This turns, for example,
`openat("/watch/target")` into an open of `/watch/real`:

```
path_remapper: redirect: pid=331 comm=cat syscall=openat(257) /watch/target -> /watch/real (rule=0 line=1)
```

and, from `/watch` and in a 32-bit program, `openat("target")`:

```
path_remapper: redirect: pid=332 comm=cat32 syscall=compat:openat(295) target = /watch/target -> /watch/real (rule=0 line=1)
```

A kretprobe tracks each call in flight with an instance from a fixed pool. A call that finds the
pool empty isn't seen, and `getname_flags()` sleeps (it allocates, and copying the name can
fault), so the pool holds 64 instances per CPU, at least 256. Calls missed anyway are counted
(`PR_IOC_INFO`'s `nr_missed`, the tool's `missed`).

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
- The scope check reads only the caller's own `nsproxy` and `fs`, which no other task replaces, and
  compares `fs->root` with the host's root in an `fs->seq` read section (retrying if a `chroot`
  races it) instead of taking the lock. It only compares pointers, and the module holds
  references to the host root, so an equal pointer can't be a recycled mount or dentry.
- The command line is read with `copy_from_user_nofault()`; if the pages are not resident the
  cmdline is treated as unavailable and rules that constrain it simply don't match. A pass rule
  that would match but for an unavailable exe or cmdline leaves the access alone: no remap rule
  applies either, since the pass rule might.
- The exe is read through a reference taken with `get_file_rcu()`: `struct file` is
  `SLAB_TYPESAFE_BY_RCU`, so one replaced meanwhile (an exec in another thread) could otherwise be
  reused under the hook.
- A relative name's directory is read without sleeping: the cwd under `fs->seq` and RCU, without
  a reference, and a dirfd's file with `fget_raw()` and `fput()`.

Limitations: interception covers native and compat syscalls that reach those functions; x32
syscalls are never matched, and io_uring's opens go through another path. The module still works
as a queryable rule store if a probe cannot be attached. Redirection only rewrites the path a
syscall resolves; it does not follow the file across an already-open fd.

### Pathnames

Redirection matches a rule's prefix and path glob against the absolute path a syscall's pathname
names, which may not be the string the program passed:

- A relative name is joined to the directory the syscall resolves it against: the cwd, or for
  `openat()` and the other `*at()` syscalls the dirfd argument (`AT_FDCWD` is the cwd). The
  directory is named by `d_path()` from the process's root, as an absolute name would be, so a
  cwd reached through a symlink is named by its real path, and in a chroot paths are the chroot's.
  Which argument is a pathname, and which dirfd it goes with, is listed per syscall in
  `kernel/pr_syscalls.c`; a syscall not listed there has no relative name matched, and neither
  does a name through a dirfd that isn't a directory, or a deleted cwd.
- The path is then normalised lexically (`kernel/pr_path.h`): runs of `/` and `.` components go,
  and `..` is resolved, but only against a component of the directory, whose parent is the real
  one. After a component the program named, which may be a symlink, the real parent is unknown:
  then a relative name isn't matched, and an absolute one is matched as written. So is a name
  ending in `/`, `.` or `..`, which the syscall requires to be a directory.

`cd /watch/sub && cat ../target` and `cat /watch//target` read `/watch/real` under a rule for
`/watch/target`; `cat /watch/sub/../target` doesn't. The tool resolves a relative `PATH` the same
way, from its own cwd, and reports the path it matched as `matched_as`.

### `path-remapper` tool

```
path-remapper [--exe EXE] [--cmdline CMD] [--pid PID] [--syscall NAME [--compat]] PATH
                                                             # rules matching PATH (exit 0 if one applies)
path-remapper --dump                                         # whole in-kernel configuration
path-remapper --reload [FILE]                                # re-read FILE / $PATH_REMAPPER_CONFIG
```

Example output with the configuration above:

```json
{
  "path": "/nix/d/cacerts",
  "matched_as": "/nix/d/cacerts",
  "syscall": null,
  "process": null,
  "config": {
    "source": "/etc/path-remapper",
    "generation": 1,
    "rule_count": 1,
    "matches": 0,
    "missed": 0,
    "compat_abi": true,
    "remapped_max": 167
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
      "compat_options": ["read"],
      "compat_syscall_numbers": [3],
      "options_raw": "read",
      "access": "ro",
      "scope": "host",
      "action": "remap",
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
  "passed": false,
  "matched": true,
  "remapped_path": "/etc/ssl/certs/java/cacerts"
}
```

`options` holds the native syscall names decoded from the kernel's bitmap, in syscall-number
order, and `syscall_numbers` holds their numbers; `compat_options` and `compat_syscall_numbers`
are the 32-bit compat ABI's, by that ABI's numbers. `--syscall NAME --compat` checks the compat
ABI's syscall of that name. `access` is the rule's access mode (`ro` when the rule
doesn't say), and `scope` its scope (`host` when it doesn't say). `options_raw` is the field as written, `access=` included. `null` in `checks` means the check wasn't evaluated because
no exe, cmdline or syscall was given. `applies` is true when every evaluated check passed. The
top-level `remapped_path` comes from the first rule that applies. `config.matches` is the running
count of syscalls the kernel has logged as touching a matching file (see interception, above),
`config.missed` the path lookups the redirect missed under load, `config.compat_abi` whether
32-bit programs' syscalls are matched, and `config.remapped_max` the longest remapped path a rule
may have on this kernel. `matched_as` is the absolute path rules were matched against (see
[Pathnames](#pathnames)).
