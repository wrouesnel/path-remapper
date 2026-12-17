# path-remapper: kernel module, userspace tool and tests.
KDIR ?= /lib/modules/$(shell uname -r)/build

all: module user

module:
	$(MAKE) -C kernel KDIR=$(KDIR)

# Linked statically so the binary can run in the minimal QEMU initramfs.
user:
	$(MAKE) -C user CFLAGS="-O2 -Wall -Wextra -Werror" LDFLAGS=-static

glob-test:
	$(CC) -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
		-o build/glob_test tests/glob_test.c kernel/pr_glob.c
	build/glob_test

path-test:
	@mkdir -p build
	$(CC) -O2 -Wall -Wextra -Werror -fsanitize=address,undefined \
		-o build/path_test tests/path_test.c
	build/path_test

# Opens a file with a chosen syscall and flags, for the access mode tests.
open-test:
	@mkdir -p build
	$(CC) -O2 -Wall -Wextra -Werror -static -o build/open-test tests/open-test.c

# A 32-bit (ia32) open-test, freestanding so it needs no 32-bit libc, for
# the compat ABI tests on x86-64.
compat-open-test:
	@mkdir -p build
	$(CC) -m32 -static -nostdlib -ffreestanding -fno-pic -no-pie \
		-fno-stack-protector -fno-asynchronous-unwind-tables -O2 \
		-Wall -Wextra -Werror -o build/compat-open-test tests/compat-open-test.c

check: all
	@mkdir -p build
	$(MAKE) glob-test
	$(MAKE) path-test
	$(MAKE) open-test
	$(MAKE) compat-open-test
	tests/run-qemu.sh

clean:
	$(MAKE) -C kernel clean
	$(MAKE) -C user clean
	rm -rf build

.PHONY: all module user glob-test path-test open-test compat-open-test check clean
