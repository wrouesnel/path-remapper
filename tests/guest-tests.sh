#!/bin/sh
# Test suite run as PID 1's child inside the QEMU guest. Every check prints
# "PASS: ..." or "FAIL: ..."; JSON outputs are wrapped in markers so the host
# (tests/check-log.py) can validate them too. The last line is
# "RESULT: <passed> passed, <failed> failed".

KO=/path_remapper.ko
PASSED=0
FAILED=0
OUT=/tmp/out.json

pass() { PASSED=$((PASSED + 1)); echo "PASS: $*"; }
fail() { FAILED=$((FAILED + 1)); echo "FAIL: $*"; }

# run NAME CMD...: run CMD, keep stdout in $OUT, stderr in /tmp/err, set $RC,
# and hand the JSON to the host for validation.
run() {
	name=$1
	shift
	"$@" >"$OUT" 2>/tmp/err
	RC=$?
	if [ -s "$OUT" ]; then
		echo "=== JSON BEGIN $name"
		cat "$OUT"
		echo "=== JSON END $name"
	fi
	if [ -s /tmp/err ]; then
		sed 's/^/    stderr: /' /tmp/err
	fi
}

expect_rc() {  # expect_rc WANT DESCRIPTION
	if [ "$RC" -eq "$1" ]; then pass "$2 (exit $RC)"; else fail "$2 (exit $RC, want $1)"; fi
}

expect_out() {  # expect_out FIXED-STRING DESCRIPTION
	if grep -qF -- "$1" "$OUT"; then pass "$2"; else fail "$2: '$1' not in output"; fi
}

expect_no_out() {
	if grep -qF -- "$1" "$OUT"; then fail "$2: '$1' unexpectedly in output"; else pass "$2"; fi
}

expect_dmesg() {
	if dmesg | grep -qF -- "$1"; then pass "$2"; else fail "$2: '$1' not in dmesg"; fi
}

unload() { rmmod path_remapper 2>/dev/null; }

# NOTE: loaders are started through "env" on purpose. busybox sh runs applets
# such as insmod in a forked child *without* exec, so "VAR=x insmod" would
# leave the kernel-visible environment block (and /proc/PID/cmdline) of the
# parent shell in place. env(1) really exec()s, like kmod's insmod does.

echo "=== path-remapper guest tests on $(uname -r)"

# --- 1. default /etc/path-remapper, the README example ---------------------
mkdir -p /etc
printf ':/nix/:/nix/**/cacerts:/etc/ssl/certs/java/cacerts:read:*:cat:\n' >/etc/path-remapper

env -u PATH_REMAPPER_CONFIG insmod $KO
RC=$?; expect_rc 0 "insmod with default config"
[ -c /dev/path-remapper ] && pass "/dev/path-remapper exists" || fail "/dev/path-remapper missing"
expect_dmesg "loaded 1 rule(s) from /etc/path-remapper" "kernel logged default config load"

run readme path-remapper /nix/d/cacerts
expect_rc 0 "README example path matches"
expect_out '"remapped_path": "/etc/ssl/certs/java/cacerts"' "remapped path reported"
expect_out '"source": "/etc/path-remapper"' "source is /etc/path-remapper"
expect_out '"matched": true' "matched is true"

run readme_deep path-remapper /nix/store/abc-jdk/lib/security/cacerts
expect_rc 0 "** matches several directories"

run readme_nomatch path-remapper /nix/d/cacerts.old
expect_rc 1 "glob mismatch does not match"
expect_out '"matches": []' "no matches listed"
expect_out '"remapped_path": null' "remapped path is null"

run readme_prefix path-remapper /usr/nix/d/cacerts
expect_rc 1 "prefix mismatch does not match"

run readme_proc_ok path-remapper --exe /bin/cat --cmdline cat /nix/d/cacerts
expect_rc 0 "exe and cmdline globs match"
expect_out '"exe": true' "exe check true"
expect_out '"cmdline": true' "cmdline check true"

run readme_proc_bad path-remapper --exe /bin/cat --cmdline "ls -l" /nix/d/cacerts
expect_rc 1 "cmdline glob mismatch means rule does not apply"
expect_out '"cmdline": false' "cmdline check false"
expect_out '"applies": false' "rule reported as not applying"

env sleep 60 &
SLEEP_PID=$!
# Until the child has exec'd sleep, /proc/PID/cmdline is this shell's or env's.
for i in 1 2 3 4 5 6 7 8 9 10; do
	[ "$(tr '\0' ' ' </proc/$SLEEP_PID/cmdline 2>/dev/null)" = "sleep 60 " ] && break
	usleep 100000
done
run readme_pid path-remapper --pid $SLEEP_PID /nix/d/cacerts
expect_rc 1 "--pid: 'sleep 60' is not 'cat'"
expect_out '"cmdline": "sleep 60"' "--pid reads /proc/PID/cmdline"
kill $SLEEP_PID

run readme_sys_ok path-remapper --syscall read /nix/d/cacerts
expect_rc 0 "--syscall read applies"
expect_out '"syscall": true' "syscall check true"

run readme_sys_bad path-remapper --syscall write /nix/d/cacerts
expect_rc 1 "--syscall write does not apply"
expect_out '"syscall": false' "syscall check false"

run readme_sys_unknown path-remapper --syscall exec /nix/d/cacerts
expect_rc 2 "--syscall with an unknown name is an error"
if grep -q "unknown syscall 'exec'" /tmp/err; then pass "unknown --syscall reported"; else fail "unknown --syscall not reported"; fi

run readme_dump path-remapper --dump
expect_rc 0 "--dump"
expect_out '"rule_count": 1' "dump shows one rule"
expect_out '"cmdline_glob": "cat"' "dump shows cmdline glob"
unload

# --- 2. file named by PATH_REMAPPER_CONFIG ----------------------------------
cat >/tmp/alt.conf <<'EOF'
:/nix/:/nix/**/cacerts:/etc/ssl/certs/java/cacerts:read:*:cat:

|/opt/|/opt/*/bin/java|/usr/lib/jvm/default/bin/java|read,execve|/usr/bin/*|*|
#/opt/#/opt/**#/srv/opt#write|read|openat#*#*#
,/home/,/home/*/.config/app[0-9].conf,/etc/app.conf,openat2,,,
EOF
printf '%s\r\n' ':/tmp/:/tmp/crlf:/tmp/crlf-target:read:*:*:' >>/tmp/alt.conf

env PATH_REMAPPER_CONFIG=/tmp/alt.conf insmod $KO
RC=$?; expect_rc 0 "insmod with PATH_REMAPPER_CONFIG"
expect_dmesg "loaded 5 rule(s) from /tmp/alt.conf" "kernel read the file named by the environment"

run env_dump path-remapper --dump
expect_out '"source": "/tmp/alt.conf"' "source is the env file"
expect_out '"rule_count": 5' "five rules (blank line skipped)"
expect_out '"line": 6' "CRLF line parsed with correct line number"
expect_out '"options": ["read", "execve"]' "syscall names parsed"
expect_out '"syscall_numbers": [0, 59]' "syscall numbers stored"
expect_out '"options": ["read", "write", "openat"]' "syscalls reported in number order"
expect_out '"delimiter": "#"' "'#' works as a delimiter"

run env_multi path-remapper /opt/jdk/bin/java
expect_rc 0 "/opt path matches"
expect_out '"index": 1' "single-star rule matched"
expect_out '"index": 2' "double-star rule matched as well"
expect_out '"remapped_path": "/usr/lib/jvm/default/bin/java"' "first applicable rule wins"

run env_exe path-remapper --exe /opt/jdk/bin/java /opt/jdk/bin/java
expect_rc 0 "exe glob filters rules"
expect_out '"remapped_path": "/srv/opt"' "rule with non-matching exe skipped"

run env_star path-remapper /opt/a/b/bin/java
expect_out '"remapped_path": "/srv/opt"' "single * does not cross '/'"

run env_syscall path-remapper --syscall openat /opt/jdk/bin/java
expect_rc 0 "--syscall selects rules listing that syscall"
expect_out '"remapped_path": "/srv/opt"' "rule without openat skipped"
expect_out '"syscall": { "name": "openat", "abi": "native", "nr": 257 }' "syscall number resolved by the kernel"

run env_class path-remapper --exe /x --cmdline y /home/alice/.config/app7.conf
expect_rc 0 "character class and empty process globs"
run env_class_bad path-remapper /home/alice/.config/appX.conf
expect_rc 1 "character class mismatch"
unload

# --- 3. module parameter overrides the environment -------------------------
printf '@/p/@/p/*@/q@read@*@*@\n' >/tmp/param.conf
env PATH_REMAPPER_CONFIG=/tmp/alt.conf insmod $KO config_path=/tmp/param.conf
RC=$?; expect_rc 0 "insmod with config_path parameter"
run param path-remapper --dump
expect_out '"source": "/tmp/param.conf"' "config_path takes precedence over the environment"
unload

# A relative config path is the loader's: a reload from elsewhere re-reads it.
(cd /tmp && env PATH_REMAPPER_CONFIG=param.conf insmod $KO)
RC=$?; expect_rc 0 "insmod with a relative config path"
run param_rel path-remapper --dump
expect_out '"source": "/tmp/param.conf"' "relative config path stored as absolute"
run param_rel_reload sh -c 'cd / && path-remapper --reload'
expect_rc 0 "reload of a relative config path from another directory"
unload

# --- 4. errors ----------------------------------------------------------------
env PATH_REMAPPER_CONFIG=/tmp/does-not-exist insmod $KO 2>/dev/null
RC=$?; [ $RC -ne 0 ] && pass "insmod fails for missing env file" || { fail "insmod succeeded for missing env file"; unload; }

check_bad() {  # check_bad DESCRIPTION DMESG-TEXT LINE
	printf '%s\n' "$3" >/tmp/bad.conf
	dmesg -c >/dev/null
	if env PATH_REMAPPER_CONFIG=/tmp/bad.conf insmod $KO 2>/dev/null; then
		fail "$1: insmod accepted it"
		unload
	else
		pass "$1: rejected"
		expect_dmesg "$2" "$1: reason logged"
	fi
}
check_bad "too few fields" "line 1: expected 6 fields" ':/a/:/a/*:/b:read:*:'
check_bad "trailing data" "line 1: trailing data" ':/a/:/a/*:/b:read:*:*:x'
check_bad "unknown syscall" "line 1: unknown syscall 'fly'" ':/a/:/a/*:/b:read,fly:*:*:'
check_bad "not a syscall name" "unknown syscall 'exec'" ':/a/:/a/*:/b:exec:*:*:'
check_bad "syscall prefix" "unknown syscall 'rea'" ':/a/:/a/*:/b:rea:*:*:'
check_bad "case sensitive" "unknown syscall 'READ'" ':/a/:/a/*:/b:READ:*:*:'
check_bad "sys_ prefix" "unknown syscall 'sys_read'" ':/a/:/a/*:/b:sys_read:*:*:'
check_bad "compat ABI prefix" "unknown syscall 'ia32_open'" ':/a/:/a/*:/b:ia32_open:*:*:'
check_bad "empty name" "empty syscall name" ':/a/:/a/*:/b:read,,write:*:*:'
check_bad "trailing separator" "empty syscall name" ':/a/:/a/*:/b:read,:*:*:'
check_bad "space in list" "unknown syscall ' write'" ':/a/:/a/*:/b:read, write:*:*:'
check_bad "relative remap" "must be absolute" ':/a/:/a/*:b:read:*:*:'
check_bad "empty glob" "line 1: empty path glob" ':/a/::/b:read:*:*:'
check_bad "unknown access mode" "line 1: unknown access mode 'wx'" ':/a/:/a/*:/b:openat,access=wx:*:*:'
check_bad "access mode case" "unknown access mode 'RO'" ':/a/:/a/*:/b:openat,access=RO:*:*:'
check_bad "empty access mode" "unknown access mode ''" ':/a/:/a/*:/b:openat,access=:*:*:'
check_bad "two access modes" "more than one access= option" ':/a/:/a/*:/b:access=ro,openat,access=rw:*:*:'
check_bad "access without syscalls" "line 1: options name no syscall" ':/a/:/a/*:/b:access=rw:*:*:'
check_bad "access key spelling" "unknown syscall 'access:rw'" '|/a/|/a/*|/b|openat,access:rw|*|*|'
check_bad "unknown scope" "line 1: unknown scope 'world'" ':/a/:/a/*:/b:openat,scope=world:*:*:'
check_bad "scope case" "unknown scope 'HOST'" ':/a/:/a/*:/b:openat,scope=HOST:*:*:'
check_bad "empty scope" "unknown scope ''" ':/a/:/a/*:/b:openat,scope=:*:*:'
check_bad "two scopes" "more than one scope= option" ':/a/:/a/*:/b:scope=host,openat,scope=all:*:*:'
check_bad "scope without syscalls" "line 1: options name no syscall" ':/a/:/a/*:/b:scope=all,access=rw:*:*:'
check_bad "unknown action" "line 1: unknown action 'skip'" ':/a/:/a/*:/b:openat,action=skip:*:*:'
check_bad "two actions" "more than one action= option" ':/a/:/a/*::openat,action=pass,action=pass:*:*:'
check_bad "pass with a remapped path" "line 1: an action=pass rule's remapped path must be empty" ':/a/:/a/*:/b:openat,action=pass:*:*:'
check_bad "remap without a remapped path" "line 1: empty remapped path" ':/a/:/a/*::openat:*:*:'
check_bad "explicit remap without a remapped path" "line 1: empty remapped path" ':/a/:/a/*::openat,action=remap:*:*:'
check_bad "relative prefix" "line 1: prefix must be absolute" ':a/:/a/*:/b:openat:*:*:'
printf ':/a/:/a/*:/b:read:*:*:\n\n:/a/:/a/*:/b:bogus:*:*:\n' >/tmp/bad.conf
dmesg -c >/dev/null
env PATH_REMAPPER_CONFIG=/tmp/bad.conf insmod $KO 2>/dev/null && unload
expect_dmesg "line 3: unknown syscall 'bogus'" "error reports the right line number"

# Edge cases of the syscall bitmap: duplicates, similar names, and the
# highest-numbered syscall of the kernel (written by run-qemu.sh).
SYSMAX=$(cat /syscall-max)
printf ':/s/:/s/*:/t:read,read,readv,pread64,openat,openat2,%s:*:*:\n' "$SYSMAX" >/tmp/sys.conf
env PATH_REMAPPER_CONFIG=/tmp/sys.conf insmod $KO
RC=$?; expect_rc 0 "insmod with many syscalls including $SYSMAX"
run sysedge path-remapper --dump
expect_out '"options": ["read", "pread64", "readv", "openat", "openat2", "'"$SYSMAX"'"]' "duplicates folded, similar names distinct"
run sysedge_max path-remapper --syscall "$SYSMAX" /s/x
expect_rc 0 "highest syscall number matches"
run sysedge_pwrite path-remapper --syscall pwrite64 /s/x
expect_rc 1 "unlisted syscall does not match"
unload

# --- 5. missing default file: load with no rules ------------------------------
rm /etc/path-remapper
env -u PATH_REMAPPER_CONFIG insmod $KO
RC=$?; expect_rc 0 "insmod without any config file"
run empty path-remapper --dump
expect_out '"rule_count": 0' "empty rule table"
run empty_check path-remapper /nix/d/cacerts
expect_rc 1 "nothing matches with no rules"

# --- 6. reload through the ioctl ------------------------------------------------
run reload path-remapper --reload /tmp/alt.conf
expect_rc 0 "reload from an explicit file"
expect_out '"rule_count": 5' "reloaded rules visible"
expect_out '"generation": 2' "generation bumped"

run reload_env env PATH_REMAPPER_CONFIG=/tmp/param.conf path-remapper --reload
expect_rc 0 "reload uses \$PATH_REMAPPER_CONFIG"
expect_out '"source": "/tmp/param.conf"' "reloaded from env file"

printf 'garbage\n' >/tmp/garbage.conf
run reload_bad path-remapper --reload /tmp/garbage.conf
expect_rc 2 "reload of an invalid file fails"
run reload_kept path-remapper --dump
expect_out '"source": "/tmp/param.conf"' "old rules kept after failed reload"

echo 'nobody:x:65534:65534:nobody:/:/bin/sh' >/etc/passwd
echo 'nobody:x:65534:' >/etc/group
run reload_eperm su nobody -s /bin/sh -c "path-remapper --reload /tmp/alt.conf"
expect_rc 2 "unprivileged reload refused"
if grep -q "Operation not permitted" /tmp/err; then pass "EPERM for unprivileged reload"; else fail "no EPERM for unprivileged reload"; fi
run user_query su nobody -s /bin/sh -c "path-remapper /p/x"
expect_rc 0 "unprivileged users can query"

# --- 7. misc ----------------------------------------------------------------------
run badarg path-remapper
expect_rc 2 "usage error without arguments"
cat >/tmp/esc.conf <<'EOF'
:/e/:/e/*:/weird "quoted" \ path:read:*:*:
EOF
path-remapper --reload /tmp/esc.conf >/dev/null
run escape path-remapper /e/x
expect_out '"remapped_path": "/weird \"quoted\" \\ path"' "JSON escaping"
unload

# --- 8. syscall interception: log real file accesses --------------------------
# With rules loaded, the module kprobes vfs_open/read/write and logs (and
# counts) syscalls that touch a file a rule matches.
mkdir -p /watch
printf 'secret\n' >/watch/target
printf 'other\n'  >/watch/ignore.txt
printf ':/watch/:/watch/target:/remapped/secret:openat,read:*:*:\n' >/tmp/intercept.conf
dmesg -c >/dev/null
env PATH_REMAPPER_CONFIG=/tmp/intercept.conf insmod $KO
RC=$?; expect_rc 0 "insmod for interception"
expect_dmesg "intercepting syscalls" "kprobes attached"

run intercept_before path-remapper --dump
expect_out '"matches": 0' "no interceptions logged yet"

cat /watch/target    >/dev/null   # openat + read on the watched file
cat /watch/ignore.txt >/dev/null  # a file no rule matches
expect_dmesg "path=/watch/target" "matching file access logged"
expect_dmesg "-> /remapped/secret" "log names the remapped path"
if dmesg | grep -qF "path=/watch/ignore.txt"; then fail "non-matching file was logged"; else pass "non-matching file not logged"; fi

run intercept_after path-remapper --dump
expect_no_out '"matches": 0' "interception counter incremented"

# The syscall list gates logging: reload with a rule that lists only 'write'.
printf ':/watch/:/watch/target:/remapped/secret:write:*:*:\n' >/tmp/intercept2.conf
path-remapper --reload /tmp/intercept2.conf >/dev/null
dmesg -c >/dev/null
cat /watch/target >/dev/null      # read + openat, neither is 'write'
if dmesg | grep -qF "path=/watch/target"; then fail "read logged though only write is listed"; else pass "read not logged when rule lists only write"; fi
echo more >>/watch/target         # write is listed
expect_dmesg "path=/watch/target" "write to the watched file logged"
if dmesg | grep -q "syscall=write"; then pass "log names the write syscall"; else fail "write syscall not named"; fi

# A cmdline glob that cannot match must also gate logging.
printf ':/watch/:/watch/target:/r:openat,read:*:this-cmdline-never-matches:\n' >/tmp/intercept3.conf
path-remapper --reload /tmp/intercept3.conf >/dev/null
dmesg -c >/dev/null
cat /watch/target >/dev/null
if dmesg | grep -qF "path=/watch/target"; then fail "logged despite non-matching cmdline glob"; else pass "cmdline glob gates interception"; fi

# The 'log_hits' module parameter turns logging off at runtime; hits are
# still matched and counted.
matches() { path-remapper --dump | sed -n 's/.*"matches": \([0-9]*\).*/\1/p'; }
path-remapper --reload /tmp/intercept.conf >/dev/null
P=/sys/module/path_remapper/parameters/log_hits
[ "$(cat $P)" = Y ] && pass "log_hits defaults to Y" || fail "log_hits default is $(cat $P)"
echo 0 >$P
dmesg -c >/dev/null
N0=$(matches)
cat /watch/target >/dev/null
if dmesg | grep -qF "path=/watch/target"; then fail "logged while log_hits=0"; else pass "log_hits=0 disables logging"; fi
N1=$(matches)
[ "$N1" -gt "$N0" ] && pass "hits still counted with log_hits=0 ($N0 -> $N1)" || fail "hits not counted with log_hits=0 ($N0 -> $N1)"
echo 1 >$P
cat /watch/target >/dev/null
expect_dmesg "path=/watch/target" "log_hits=1 re-enables logging"
unload

# log_hits can also be given at load time.
dmesg -c >/dev/null
env PATH_REMAPPER_CONFIG=/tmp/intercept.conf insmod $KO log_hits=0
RC=$?; expect_rc 0 "insmod with log_hits=0"
cat /watch/target >/dev/null
if dmesg | grep -qF "path=/watch/target"; then fail "logged with log_hits=0 at load"; else pass "log_hits=0 at load time disables logging"; fi
[ "$(matches)" -gt 0 ] && pass "hits counted with log_hits=0 at load" || fail "no hits counted with log_hits=0 at load"
unload

# --- 9. syscall interception: redirect the path (intercept=Y) -----------------
# With intercept on, a matching path-taking syscall is redirected to the rule's
# remapped path. It is directly observable: reading /watch/target returns the
# contents of /watch/real.
printf 'ORIGINAL\n'   >/watch/target
printf 'REDIRECTED\n' >/watch/real
printf ':/watch/:/watch/target:/watch/real:openat,read:*:*:\n' >/tmp/redir.conf

env PATH_REMAPPER_CONFIG=/tmp/redir.conf insmod $KO
RC=$?; expect_rc 0 "insmod for redirection"
Q=/sys/module/path_remapper/parameters/intercept
[ "$(cat $Q)" = N ] && pass "intercept defaults to N" || fail "intercept default is $(cat $Q)"

cat /watch/target >"$OUT" 2>/dev/null
expect_out 'ORIGINAL' "intercept=N reads the original file"
expect_no_out 'REDIRECTED' "intercept=N does not redirect the path"

echo 1 >$Q
dmesg -c >/dev/null
cat /watch/target >"$OUT" 2>/dev/null
expect_out 'REDIRECTED' "intercept=Y redirects openat to the remapped path"
expect_no_out 'ORIGINAL' "original file is no longer read"
expect_dmesg "/watch/target -> /watch/real" "redirection logged with old and new path"

# The redirect is gated by the rule's syscall list: without openat, an open
# cannot be redirected.
printf ':/watch/:/watch/target:/watch/real:read:*:*:\n' >/tmp/redir2.conf
path-remapper --reload /tmp/redir2.conf >/dev/null
cat /watch/target >"$OUT" 2>/dev/null
expect_out 'ORIGINAL' "open not redirected when the rule omits openat"

# Turning intercept off restores normal behaviour.
path-remapper --reload /tmp/redir.conf >/dev/null
echo 0 >$Q
cat /watch/target >"$OUT" 2>/dev/null
expect_out 'ORIGINAL' "intercept=0 stops redirecting"
unload

# intercept can also be enabled at load time.
env PATH_REMAPPER_CONFIG=/tmp/redir.conf insmod $KO intercept=1
RC=$?; expect_rc 0 "insmod with intercept=1"
cat /watch/target >"$OUT" 2>/dev/null
expect_out 'REDIRECTED' "intercept=1 at load time redirects"
unload

# --- 10. access modes: which opens a redirect applies to ----------------------
# A rule redirects only opens that read unless it says access=rw: an open that
# writes, creates, truncates or appends, and an O_PATH open, goes to the path
# the program named. open-test makes each open family syscall directly.
OT=/bin/open-test
# open(2) and creat(2) exist on x86_64, not on arm64 (asm-generic).
case $(uname -m) in
x86_64) RD_SC="open openat openat2"; WR_SC="open openat openat2 creat" ;;
*)      RD_SC="openat openat2";      WR_SC="openat openat2" ;;
esac
SC_LIST=$(echo $WR_SC | tr ' ' ,)
reset_files() { printf 'ORIGINAL\n' >/watch/target; printf 'REDIRECTED\n' >/watch/real; }
reset_files
# The second rule is kcm's nss-cacert rule in miniature: its target directory
# doesn't exist in a chroot of an image layer being unpacked.
cat >/tmp/acc-ro.conf <<'EOF2'
:/watch/:/watch/target:/watch/real:SC_LIST:*:*:
:/unpack/:/unpack/*-cacert/ca-bundle.crt:/etc/ssl/certs/ca-certificates.crt:openat:::
EOF2
sed -i "s/SC_LIST/$SC_LIST/" /tmp/acc-ro.conf
sed 's/:\*:\*:$/|access=rw:*:*:/; s/:openat:::$/:openat,access=rw:::/' /tmp/acc-ro.conf >/tmp/acc-rw.conf
printf ':/watch/:/watch/target:/watch/real:access=ro,openat:*:*:\n' >/tmp/acc-ro2.conf
dmesg -c >/dev/null
# log_hits=0 keeps kernel lines (ignore_loglevel) out of the JSON on the
# console; it is turned on where a check reads the log.
LH=/sys/module/path_remapper/parameters/log_hits
env PATH_REMAPPER_CONFIG=/tmp/acc-ro.conf insmod $KO intercept=1 log_hits=0
RC=$?; expect_rc 0 "insmod for access modes"

run access_ro path-remapper --dump
expect_out '"access": "ro"' "access defaults to ro"
expect_out '"scope": "host"' "scope defaults to host"

echo 1 >$LH
for sc in $RD_SC; do
	$OT $sc r /watch/target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "ro: $sc O_RDONLY is redirected"
done
expect_dmesg "/watch/target -> /watch/real" "ro: read redirect logged"

dmesg -c >/dev/null
for sc in $WR_SC; do
	reset_files
	$OT $sc w /watch/target "WROTE-$sc" 2>/tmp/err
	RC=$?; expect_rc 0 "ro: $sc O_WRONLY|O_CREAT|O_TRUNC succeeds"
	cat /watch/real >"$OUT"
	expect_out 'REDIRECTED' "ro: $sc write leaves the remapped file alone"
	# Read the source back with the module bypassed (intercept=0).
	echo 0 >/sys/module/path_remapper/parameters/intercept
	cat /watch/target >"$OUT"
	echo 1 >/sys/module/path_remapper/parameters/intercept
	expect_out "WROTE-$sc" "ro: $sc write went to the named path"
done
if dmesg | grep -q "redirect:"; then fail "ro: a write open was redirected"; else pass "ro: no write open redirected"; fi
echo 0 >$LH

reset_files
$OT openat a /watch/target APPENDED
echo SHELL >>/watch/target
echo 0 >/sys/module/path_remapper/parameters/intercept
cat /watch/target >"$OUT"
echo 1 >/sys/module/path_remapper/parameters/intercept
expect_out 'APPENDED' "ro: O_APPEND goes to the named path"
expect_out 'SHELL' "ro: shell >> goes to the named path"
cat /watch/real >"$OUT"
expect_no_out 'APPENDED' "ro: remapped file not appended to"

$OT openat p /watch/target >"$OUT" 2>&1
expect_out '/watch/target' "ro: O_PATH is not redirected"
$OT openat2 p /watch/target >"$OUT" 2>&1
expect_out '/watch/target' "ro: openat2 O_PATH is not redirected"

# The podman layer unpack: in a chroot that has no remapped file, creating
# the named file works, because the create isn't redirected.
rm -rf /tmp/croot && mkdir -p /tmp/croot/unpack/aaaa-cacert
$OT --chroot /tmp/croot openat w /unpack/aaaa-cacert/ca-bundle.crt INCHROOT 2>/tmp/err
RC=$?; expect_rc 0 "ro: create inside an empty chroot succeeds"
grep -q INCHROOT /tmp/croot/unpack/aaaa-cacert/ca-bundle.crt 2>/dev/null &&
	pass "ro: file written inside the chroot" || fail "ro: file not written inside the chroot"
# A chroot isn't the host (scope=host): even with its own remapped file, a
# read in it gets the file it names.
mkdir -p /tmp/croot/etc/ssl/certs
printf 'SANDBOX-BUNDLE\n' >/tmp/croot/etc/ssl/certs/ca-certificates.crt
$OT --chroot /tmp/croot openat r /unpack/aaaa-cacert/ca-bundle.crt >"$OUT" 2>&1
expect_out 'INCHROOT' "ro: read in a chroot gets the file it names (scope=host)"

path-remapper --reload /tmp/acc-ro2.conf >/dev/null
run access_ro2 path-remapper --dump
expect_out '"access": "ro"' "explicit access=ro"
expect_out '"options": ["openat"]' "access= is not a syscall"
expect_out '"options_raw": "access=ro,openat"' "options_raw keeps access="

# access=rw: every open is redirected, as before access modes.
path-remapper --reload /tmp/acc-rw.conf >/dev/null
run access_rw path-remapper --dump
expect_out '"access": "rw"' "access=rw reported"
reset_files
$OT openat r /watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "rw: reads redirected"
$OT openat w /watch/target RWWRITE
$OT openat2 a /watch/target RWAPPEND
cat /watch/real >"$OUT"
expect_out 'RWWRITE' "rw: openat write goes to the remapped file"
expect_out 'RWAPPEND' "rw: openat2 append goes to the remapped file"
echo 0 >/sys/module/path_remapper/parameters/intercept
cat /watch/target >"$OUT"
echo 1 >/sys/module/path_remapper/parameters/intercept
expect_out 'ORIGINAL' "rw: named file untouched"
$OT openat p /watch/target >"$OUT" 2>&1
expect_out '/watch/real' "rw: O_PATH redirected"
rm -rf /tmp/croot && mkdir -p /tmp/croot/unpack/aaaa-cacert
$OT --chroot /tmp/croot openat w /unpack/aaaa-cacert/ca-bundle.crt INCHROOT 2>/tmp/err
RC=$?; expect_rc 0 "rw: create in an empty chroot succeeds (scope=host)"
# scope=all: a chroot is redirected too, as before scopes.
sed 's/|access=rw:/|access=rw|scope=all:/; s/,access=rw:/,access=rw,scope=all:/' /tmp/acc-rw.conf >/tmp/acc-rw-all.conf
path-remapper --reload /tmp/acc-rw-all.conf >/dev/null
run scope_all path-remapper --dump
expect_out '"scope": "all"' "scope=all reported"
rm -rf /tmp/croot && mkdir -p /tmp/croot/unpack/aaaa-cacert
$OT --chroot /tmp/croot openat w /unpack/aaaa-cacert/ca-bundle.crt INCHROOT 2>/tmp/err
RC=$?; expect_rc 1 "rw,all: create in an empty chroot fails (the old behaviour)"
grep -q "No such file or directory" /tmp/err && pass "rw,all: ENOENT in the chroot" || fail "rw,all: not ENOENT: $(cat /tmp/err)"
unload

# --- 11. scopes: which processes a redirect applies to ------------------------
# scope=host (the default) redirects only processes in the initial mount
# namespace whose root is the loader's; scope=all redirects every process.
reset_files
cat >/tmp/scope.conf <<'EOF2'
:/watch/:/watch/target:/watch/real:openat:*:*:
:/watch/:/watch/target2:/watch/real:openat,scope=all:*:*:
EOF2
printf 'ORIGINAL2\n' >/watch/target2
env PATH_REMAPPER_CONFIG=/tmp/scope.conf insmod $KO intercept=1 log_hits=0
RC=$?; expect_rc 0 "insmod for scopes"
run scope_mixed path-remapper --dump
$OT openat r /watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "host: host process is redirected"
unshare -m $OT openat r /watch/target >"$OUT" 2>&1
expect_out 'ORIGINAL' "host: unshare -m process is not redirected"
unshare -m $OT openat r /watch/target2 >"$OUT" 2>&1
expect_out 'REDIRECTED' "all: unshare -m process is redirected"
# A Nix-sandbox-like process: new mount and pid namespaces, a private root.
# (The initramfs root is rootfs, which pivot_root refuses, so it chroots.)
rm -rf /tmp/sbx && mkdir -p /tmp/sbx/watch /tmp/sbx/bin
printf 'SANDBOX-ORIGINAL\n' >/tmp/sbx/watch/target
printf 'SANDBOX-REAL\n' >/tmp/sbx/watch/real
cp $OT /tmp/sbx/bin/open-test
unshare -mpf chroot /tmp/sbx /bin/open-test openat r /watch/target >"$OUT" 2>&1
expect_out 'SANDBOX-ORIGINAL' "host: unshare -mpf + chroot sandbox reads its own named file"
# Its own /watch, without /watch/real: it reads its target, where scope=all
# would send it to a file that isn't there.
unshare -m sh -c "mount -t tmpfs none /watch && printf 'TMPFS\n' >/watch/target && printf 'TMPFS2\n' >/watch/target2 && $OT openat r /watch/target && $OT openat r /watch/target2" >"$OUT" 2>&1
expect_out 'TMPFS' "host: a new namespace with its own /watch reads its own file"
expect_out 'No such file' "all: the same namespace is redirected, to a file it lacks"
$OT --chroot / openat r /watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "host: chroot to the host root is still the host"
nsenter -m/proc/1/ns/mnt $OT openat r /watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "host: nsenter back into the host namespace is the host"
dmesg -c >/dev/null
echo 1 >$LH
$OT --chroot /tmp/sbx openat r /watch/target >/dev/null 2>&1
if dmesg | grep -q "match:\|redirect:"; then fail "host: chroot open logged as a match"; else pass "host: chroot open not logged as a match"; fi
echo 0 >$LH
unload

# --- 12. pass rules: processes exempt from every remap rule -------------------
# action=pass leaves an access on the path it names, whatever remap rule
# matches, before or after it: the programs that read files as data (an
# archiver hashing a store path) must see what is really there.
reset_files
mkdir -p /tmp/archiver
cp $OT /tmp/archiver/open-test
AR=/tmp/archiver/open-test
cat >/tmp/pass.conf <<'EOF2'
:/watch/:/watch/target:/watch/real:openat:*:*:
:/watch/:/watch/**::openat,action=pass:/tmp/archiver/*::
:/watch/:/watch/target2:/watch/real:openat,access=rw:*:*:
EOF2
printf 'ORIGINAL2\n' >/watch/target2
env PATH_REMAPPER_CONFIG=/tmp/pass.conf insmod $KO intercept=1 log_hits=0
RC=$?; expect_rc 0 "insmod for pass rules"
run pass_dump path-remapper --dump
expect_out '"action": "pass"' "pass: action reported"
expect_out '"action": "remap"' "remap: action defaults to remap"
# The pass rule (index 1) defaults to every open; the remap rules to ro / rw.
expect_out '"access": "rw"' "pass: access defaults to rw"
$OT openat r /watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "pass: other processes are still redirected"
$AR openat r /watch/target >"$OUT" 2>&1
expect_out 'ORIGINAL' "pass: exempt process reads the file it names (remap rule before it)"
$AR openat r /watch/target2 >"$OUT" 2>&1
expect_out 'ORIGINAL2' "pass: exempt process reads the file it names (remap rule after it)"
reset_files
$AR openat w /watch/target2 "AR-WROTE" 2>/tmp/err
cat /watch/real >"$OUT"
expect_out 'REDIRECTED' "pass: exempt write leaves the access=rw remapped file alone"
dmesg -c >/dev/null
echo 1 >$LH
$AR openat r /watch/target >/dev/null 2>&1
expect_dmesg "pass: pid=" "pass: exemption logged"
if dmesg | grep -q "redirect:.*open-test"; then fail "pass: exempt open logged as a redirect"; else pass "pass: exempt open not logged as a redirect"; fi
echo 0 >$LH
run pass_check path-remapper --exe $AR --syscall openat /watch/target
expect_out '"passed": true' "pass: check reports passed"
expect_out '"matched": false' "pass: check reports no remap"
expect_rc 1 "pass: check exits as unmatched"
run pass_check_other path-remapper --exe /bin/cat --syscall openat /watch/target
expect_out '"passed": false' "pass: check for another exe is not passed"
expect_out '"matched": true' "pass: check for another exe is remapped"
unload

# --- 13. 32-bit (compat ABI) programs -----------------------------------------
# A rule's syscall names cover the compat ABI's syscalls of the same name, so
# a 32-bit program's opens are redirected like a 64-bit one's.
CT=/bin/compat-open-test
if [ -x $CT ]; then
	reset_files
	cat >/tmp/compat.conf <<'EOF2'
:/watch/:/watch/target:/watch/real:open,openat:*:*:
:/c/:/c/*:/watch/real:waitpid,stat64:*:*:
EOF2
	env PATH_REMAPPER_CONFIG=/tmp/compat.conf insmod $KO intercept=1 log_hits=1
	RC=$?; expect_rc 0 "insmod for compat rules"
	run compat_dump path-remapper --dump
	expect_out '"compat_abi": true' "compat: kernel has the compat ABI"
	expect_out '"compat_options": ["open", "openat"]' "compat: open,openat cover the compat ABI's"
	expect_out '"compat_options": ["waitpid", "stat64"]' "compat: compat-only names accepted"
	expect_out '"options": [],' "compat: compat-only names add no native syscall"
	dmesg -c >/dev/null
	$CT open /watch/target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "compat: 32-bit open redirected"
	$CT openat /watch/target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "compat: 32-bit openat redirected"
	expect_dmesg "syscall=compat:openat(295)" "compat: redirect logged with the compat ABI's number"
	$OT openat r /watch/target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "compat: 64-bit openat still redirected"
	run compat_check path-remapper --syscall openat --compat /watch/target
	expect_rc 0 "compat: check of a compat syscall matches"
	expect_out '"abi": "compat", "nr": 295' "compat: check reports the compat number"
	run compat_check_native_only path-remapper --syscall stat64 /watch/target
	expect_rc 2 "compat: stat64 is not a native syscall"
	echo 0 >$LH
	unload
	# Without a compat name in the rule, 32-bit opens are left alone.
	printf ':/watch/:/watch/target:/watch/real:read:*:*:\n' >/tmp/compat2.conf
	env PATH_REMAPPER_CONFIG=/tmp/compat2.conf insmod $KO intercept=1 log_hits=0
	$CT openat /watch/target >"$OUT" 2>&1
	expect_out 'ORIGINAL' "compat: a 32-bit open no rule names is not redirected"
	unload
else
	echo "SKIP: compat ABI tests (no $CT)"
fi

# --- 14. remapped paths fit the kernel's pathname buffer -------------------------
# The remapped path is written over the syscall's own copy of its pathname,
# which since 7.0 is under 170 bytes for a short name: a rule whose remapped
# path is longer than the kernel reports is refused, one that long works.
printf ':/x/:/x/*:/y:openat:*:*:\n' >/tmp/rmax.conf
env PATH_REMAPPER_CONFIG=/tmp/rmax.conf insmod $KO
run rmax path-remapper --dump
RMAX=$(sed -n 's/.*"remapped_max": \([0-9]*\).*/\1/p' "$OUT")
unload
if [ -n "$RMAX" ] && [ "$RMAX" -lt 2047 ]; then
	pass "remapped_max reported ($RMAX)"
	mkdir -p /r
	LONG=/r/$(printf '%*s' $((RMAX - 3)) '' | tr ' ' a)
	printf 'LONG-REMAP\n' >"$LONG"
	printf 'R-ORIGINAL\n' >/r/short
	printf ':/r/:/r/short:%s:openat:*:*:\n' "$LONG" >/tmp/rmax.conf
	env PATH_REMAPPER_CONFIG=/tmp/rmax.conf insmod $KO intercept=1 log_hits=0
	RC=$?; expect_rc 0 "a remapped path of remapped_max bytes is accepted"
	$OT openat r /r/short >"$OUT" 2>&1
	expect_out 'LONG-REMAP' "a remapped path of remapped_max bytes replaces a short name"
	unload
	check_bad "remapped path longer than remapped_max" "longer than $RMAX bytes, the most this kernel can substitute" \
		":/r/:/r/short:${LONG}b:openat:*:*:"
else
	pass "remapped_max ($RMAX) is past any rule field: nothing to refuse"
fi

# --- 15. relative and unnormalised pathnames ------------------------------------
# Rules match the absolute path a syscall's pathname names: a relative one
# against the cwd or the dirfd, "//" and "/./" collapsed, and ".." resolved
# against the (canonical) directory, but not after a component the program
# named, which may be a symlink.
reset_files
mkdir -p /watch/sub
rm -f /lnk && ln -s /watch /lnk
cat >/tmp/rel.conf <<'EOF2'
:/watch/:/watch/target:/watch/real:open,openat,openat2:*:*:
:/watch/:/watch/target:/watch/real:openat,scope=all:*:*:
EOF2
env PATH_REMAPPER_CONFIG=/tmp/rel.conf insmod $KO intercept=1 log_hits=1
RC=$?; expect_rc 0 "insmod for relative paths"
dmesg -c >/dev/null
for sc in $RD_SC; do
	$OT --cwd /watch $sc r target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "relative: $sc of a name in the cwd"
done
expect_dmesg "target = /watch/target -> /watch/real" "relative: redirect logs what the name names"
$OT --cwd / openat r watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: a name a directory down"
$OT --dirfd /watch openat r target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: openat against a dirfd"
$OT --dirfd /watch openat2 r target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: openat2 against a dirfd"
$OT --cwd / --dirfd /watch openat r target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: the dirfd, not the cwd"
$OT --cwd /watch --dirfd / openat r target >"$OUT" 2>&1
expect_out 'open: No such file' "relative: a dirfd elsewhere names another file"
$OT --cwd /watch/sub openat r ../target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: .. against the canonical cwd"
$OT --cwd /lnk openat r target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: a cwd reached through a symlink"
$OT --cwd /watch openat r sub/../target >"$OUT" 2>&1
expect_out 'ORIGINAL' "relative: .. after a named component isn't resolved"
$OT --cwd /watch openat r ./target >"$OUT" 2>&1
expect_out 'REDIRECTED' "relative: ./ prefix"
$OT openat r /watch//target >"$OUT" 2>&1
expect_out 'REDIRECTED' "absolute: // collapsed"
$OT openat r /watch/./target >"$OUT" 2>&1
expect_out 'REDIRECTED' "absolute: /./ dropped"
$OT openat r /watch/sub/../target >"$OUT" 2>&1
expect_out 'ORIGINAL' "absolute: .. after a named component isn't resolved"
$OT openat r /../watch/target >"$OUT" 2>&1
expect_out 'REDIRECTED' "absolute: .. at the root"
# A chroot names paths from its own root (scope=all reaches it).
mkdir -p /tmp/croot/watch /tmp/croot/bin
printf 'C-ORIGINAL\n' >/tmp/croot/watch/target
printf 'C-REDIRECTED\n' >/tmp/croot/watch/real
$OT --chroot /tmp/croot --cwd /watch openat r target >"$OUT" 2>&1
expect_out 'C-REDIRECTED' "relative: in a chroot, from the chroot's root"
if [ -x $CT ]; then
	$CT -C /watch openat target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "relative: 32-bit openat of a name in the cwd"
	$CT -d /watch openat target >"$OUT" 2>&1
	expect_out 'REDIRECTED' "relative: 32-bit openat against a dirfd"
fi
run rel_check sh -c 'cd /watch/sub && path-remapper ../target'
expect_rc 0 "relative: check matches what a relative path names"
expect_out '"matched_as": "/watch/target"' "relative: check reports the absolute path"
run rel_check_bad sh -c 'cd /watch && path-remapper sub/../target'
expect_rc 2 "relative: check refuses a path it can't tell"
echo 0 >$LH
unload

[ -e /dev/path-remapper ] && fail "device still present after rmmod" || pass "device removed on rmmod"

if dmesg | grep -qE "BUG|WARNING|Oops|KASAN"; then
	fail "kernel reported a problem"
	dmesg | grep -E -A20 "BUG|WARNING|Oops|KASAN"
else
	pass "no kernel warnings"
fi

echo "RESULT: $PASSED passed, $FAILED failed"
