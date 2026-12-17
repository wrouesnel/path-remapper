#!/usr/bin/env python3
"""Validate the serial console log of a QEMU test run (see run-qemu.sh).

usage: check-log.py CONSOLE_LOG UNISTD_64_H [UNISTD_32_H]

UNISTD_32_H, the 32-bit compat ABI's numbers, cross-checks rules' compat
syscalls too.
"""
import json
import re
import sys

log = open(sys.argv[1], errors="replace").read().replace("\r\n", "\n")
failures = []

# Syscall name -> number of the kernel under test.
syscalls = {m[0]: int(m[1]) for m in
            re.findall(r"^#define __NR_(\w+) (\d+)$", open(sys.argv[2]).read(), re.M)}
syscalls.pop("syscalls", None)  # __NR_syscalls is the table size, not a syscall
compat = {}
if len(sys.argv) > 3:
    compat = {m[0]: int(m[1]) for m in
              re.findall(r"^#define __NR_(\w+) (\d+)$", open(sys.argv[3]).read(), re.M)}
    compat.pop("syscalls", None)

if "=== GUEST DONE" not in log:
    failures.append("guest did not finish (no '=== GUEST DONE' marker)")

# Every JSON block the userspace tool printed must parse.
blocks = {}
for name, body in re.findall(r"=== JSON BEGIN (\S+)\n(.*?)\n=== JSON END \1", log, re.S):
    try:
        blocks[name] = json.loads(body)
    except json.JSONDecodeError as e:
        failures.append(f"JSON block {name!r} is invalid: {e}")
print(f"host: parsed {len(blocks)} JSON blocks")

# Every rule the tool printed must name its syscalls consistently with the
# kernel's own syscall table: same numbers, sorted by number, no duplicates.
nsys = 0
for name, doc in blocks.items():
    for rule in doc.get("rules", []) + doc.get("matches", []):
        names, nrs = rule["options"], rule["syscall_numbers"]
        want = [syscalls.get(n) for n in names]
        if want != nrs or nrs != sorted(set(nrs)):
            failures.append(f"{name}: syscalls {names} reported as {nrs}, kernel has {want}")
        nsys += len(nrs)
        cnames, cnrs = rule["compat_options"], rule["compat_syscall_numbers"]
        if compat:
            want = [compat.get(n) for n in cnames]
            if want != cnrs or cnrs != sorted(set(cnrs)):
                failures.append(f"{name}: compat syscalls {cnames} reported as {cnrs}, kernel has {want}")
            # A name is the syscall in every ABI that has it.
            for n in names:
                if n in compat and n not in cnames:
                    failures.append(f"{name}: {n} is in the compat ABI too but not among the rule's compat syscalls")
            nsys += len(cnrs)
        if rule.get("access") not in ("ro", "rw"):
            failures.append(f"{name}: rule access {rule.get('access')!r} is not a known mode")
        if rule.get("scope") not in ("host", "all"):
            failures.append(f"{name}: rule scope {rule.get('scope')!r} is not a known scope")
    sc = doc.get("syscall")
    table = compat if sc and sc["abi"] == "compat" else syscalls
    if sc and table and table.get(sc["name"]) != sc["nr"]:
        failures.append(f"{name}: --syscall {doc['syscall']} disagrees with the kernel")
print(f"host: cross-checked {nsys} syscall numbers against {sys.argv[2]}")

def expect(name, pred, what):
    doc = blocks.get(name)
    if doc is None:
        failures.append(f"missing JSON block {name!r}")
    elif not pred(doc):
        failures.append(f"{name}: {what}")

expect("readme", lambda d: d["matched"] and d["remapped_path"] == "/etc/ssl/certs/java/cacerts"
       and d["process"] is None and d["matches"][0]["checks"]["exe"] is None
       and d["matches"][0]["options"] == ["read"] and d["matches"][0]["syscall_numbers"] == [0]
       and d["matches"][0]["checks"]["syscall"] is None, "README example result")
expect("readme_sys_bad", lambda d: not d["matched"] and d["syscall"] == {"name": "write", "abi": "native", "nr": 1}
       and d["matches"][0]["checks"]["syscall"] is False, "syscall check")
expect("env_syscall", lambda d: [m["checks"]["syscall"] for m in d["matches"]] == [False, True]
       and d["remapped_path"] == "/srv/opt", "syscall filtering")
expect("sysedge", lambda d: d["rules"][0]["syscall_numbers"][-1] == max(syscalls.values()),
       "highest syscall stored in the top bitmap word")
expect("readme_nomatch", lambda d: d["matches"] == [] and d["remapped_path"] is None, "no match")
expect("readme_proc_bad", lambda d: not d["matched"] and d["matches"][0]["checks"]["exe"] is True
       and d["matches"][0]["checks"]["cmdline"] is False, "process checks")
expect("readme_dump", lambda d: d["config"]["rule_count"] == 1 and d["rules"][0]["prefix"] == "/nix/"
       and d["rules"][0]["path_glob"] == "/nix/**/cacerts" and d["rules"][0]["exe_glob"] == "*",
       "dump contents")
expect("env_dump", lambda d: [r["line"] for r in d["rules"]] == [1, 3, 4, 5, 6]
       and [r["delimiter"] for r in d["rules"]] == [":", "|", "#", ",", ":"]
       and d["rules"][3]["exe_glob"] == "" and d["rules"][4]["cmdline_glob"] == "*",
       "rules parsed from PATH_REMAPPER_CONFIG file")
expect("env_multi", lambda d: [m["index"] for m in d["matches"]] == [1, 2]
       and d["remapped_path"] == "/usr/lib/jvm/default/bin/java", "multiple matches, first wins")
expect("env_exe", lambda d: [m["applies"] for m in d["matches"]] == [False, True]
       and d["remapped_path"] == "/srv/opt", "exe glob filtering")
expect("env_star", lambda d: [m["index"] for m in d["matches"]] == [2], "* stays within a directory")
expect("escape", lambda d: d["remapped_path"] == '/weird "quoted" \\ path', "JSON escaping round trip")
expect("access_ro", lambda d: d["rules"][0]["access"] == "ro"
       and "access" not in d["rules"][0]["options_raw"], "access defaults to ro")
expect("access_ro2", lambda d: d["rules"][0]["access"] == "ro" and d["rules"][0]["options"] == ["openat"],
       "explicit access=ro is not a syscall")
expect("access_rw", lambda d: d["rules"][0]["access"] == "rw" and d["rules"][1]["access"] == "rw"
       and d["rules"][0]["options"] == ["open", "creat", "openat", "openat2"], "access=rw")
expect("access_ro", lambda d: d["rules"][0]["scope"] == "host"
       and "scope" not in d["rules"][0]["options_raw"], "scope defaults to host")
expect("scope_all", lambda d: [r["scope"] for r in d["rules"]] == ["all", "all"]
       and [r["access"] for r in d["rules"]] == ["rw", "rw"]
       and "openat" in d["rules"][1]["options"], "scope=all with access=rw")
expect("scope_mixed", lambda d: [r["scope"] for r in d["rules"]] == ["host", "all"]
       and [r["options"] for r in d["rules"]] == [["openat"], ["openat"]], "scope=all is not a syscall")
expect("intercept_before", lambda d: d["config"]["matches"] == 0, "no interceptions before any access")
expect("intercept_after", lambda d: d["config"]["matches"] > 0, "interceptions counted after a matching access")

# The kernel must log the matching file access with its path and remapped path.
if not re.search(r"path_remapper: match: .*path=/watch/target .*-> /remapped/secret", log):
    failures.append("no kernel interception log line for /watch/target")
# ...and the redirect it performed when intercept was enabled.
if not re.search(r"path_remapper: redirect: .*/watch/target -> /watch/real", log):
    failures.append("no kernel redirect log line for /watch/target")

passes = len(re.findall(r"^PASS: ", log, re.M))
guest_fails = re.findall(r"^FAIL: .*", log, re.M)
failures += [f"guest {f}" for f in guest_fails]
m = re.search(r"^RESULT: (\d+) passed, (\d+) failed", log, re.M)
if not m:
    failures.append("no RESULT line from guest")
print(f"guest: {passes} checks passed, {len(guest_fails)} failed")

for f in failures:
    print("FAIL:", f)
print("OVERALL:", "FAIL" if failures else "PASS")
sys.exit(1 if failures else 0)
