#!/bin/sh
# Boot a kernel in QEMU with an initramfs containing the module, the
# userspace tool and tests/guest-tests.sh, then validate the console log.
#
#   KVER    kernel release the module is built for (default: uname -r)
#   KERNEL  kernel image to boot (default: /boot/vmlinuz-$KVER)
set -eu

ROOT=$(cd "$(dirname "$0")/.." && pwd)
KVER=${KVER:-$(uname -r)}
KERNEL=${KERNEL:-/boot/vmlinuz-$KVER}
BUILD=$ROOT/build
KO=$ROOT/kernel/path_remapper.ko
TOOL=$ROOT/user/path-remapper
OPENTEST=$BUILD/open-test
BUSYBOX=${BUSYBOX:-$(command -v busybox)}
KDIR=${KDIR:-/lib/modules/$KVER/build}
# Syscall numbers of the target kernel, to cross-check what the guest reports.
UNISTD=$KDIR/arch/x86/include/generated/uapi/asm/unistd_64.h

for f in "$KO" "$TOOL" "$OPENTEST" "$UNISTD"; do
	[ -f "$f" ] || { echo "missing $f; run 'make' first" >&2; exit 1; }
done
file -L "$BUSYBOX" | grep -q 'statically linked' ||
	{ echo "$BUSYBOX is not static; install busybox-static" >&2; exit 1; }
file "$TOOL" | grep -q 'statically linked' ||
	{ echo "$TOOL is not static; build with 'make LDFLAGS=-static'" >&2; exit 1; }

mkdir -p "$BUILD"
# Distribution kernels are often only readable by root.
if [ -r "$KERNEL" ]; then
	cp "$KERNEL" "$BUILD/vmlinuz"
else
	sudo cat "$KERNEL" >"$BUILD/vmlinuz"
fi

rm -rf "$BUILD/initramfs"
mkdir -p "$BUILD/initramfs/bin" "$BUILD/initramfs/sbin" "$BUILD/initramfs/etc"
for d in proc sys dev tmp; do mkdir -p "$BUILD/initramfs/$d"; done
cp "$BUSYBOX" "$BUILD/initramfs/bin/busybox"
for applet in $("$BUSYBOX" --list); do
	[ "$applet" = busybox ] || ln -sf busybox "$BUILD/initramfs/bin/$applet"
done
cp "$TOOL" "$BUILD/initramfs/bin/path-remapper"
cp "$OPENTEST" "$BUILD/initramfs/bin/open-test"
# The 32-bit open-test, for the compat ABI tests (x86-64 only, optional).
[ -f "$BUILD/compat-open-test" ] && cp "$BUILD/compat-open-test" "$BUILD/initramfs/bin/compat-open-test"
cp "$KO" "$BUILD/initramfs/path_remapper.ko"
cp "$ROOT/tests/init" "$BUILD/initramfs/init"
cp "$ROOT/tests/guest-tests.sh" "$BUILD/initramfs/guest-tests.sh"
# The highest-numbered native syscall, for the bitmap edge case test.
sed -n 's/^#define __NR_\([a-z0-9_]*\) \([0-9]*\)$/\2 \1/p' "$UNISTD" |
	grep -v ' syscalls$' | sort -n | tail -1 | cut -d' ' -f2 >"$BUILD/initramfs/syscall-max"
(cd "$BUILD/initramfs" && find . | cpio -o -H newc --quiet | gzip -1) >"$BUILD/initramfs.cpio.gz"

ACCEL=tcg
[ -w /dev/kvm ] && ACCEL=kvm
echo "booting $KERNEL in QEMU ($ACCEL)..."
timeout ${QEMU_TIMEOUT:-900} qemu-system-x86_64 \
	-machine q35,accel=$ACCEL -cpu max -smp 2 -m 1024 \
	-kernel "$BUILD/vmlinuz" -initrd "$BUILD/initramfs.cpio.gz" \
	-append "console=ttyS0 panic=-1 rdinit=/init ignore_loglevel" \
	-nographic -no-reboot -monitor none -serial stdio \
	</dev/null >"$BUILD/console.log" 2>&1 || true

sed -n '/=== path-remapper guest tests/,$p' "$BUILD/console.log" | grep -v '^=== JSON\|^ \|^{\|^}\|^\]' || true
echo "full console log: $BUILD/console.log"
UNISTD32=$KDIR/arch/x86/include/generated/uapi/asm/unistd_32.h
python3 "$ROOT/tests/check-log.py" "$BUILD/console.log" "$UNISTD" $([ -f "$UNISTD32" ] && echo "$UNISTD32")
