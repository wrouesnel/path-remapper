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

# Opens a file with a chosen syscall and flags, for the access mode tests.
open-test:
	@mkdir -p build
	$(CC) -O2 -Wall -Wextra -Werror -static -o build/open-test tests/open-test.c

check: all
	@mkdir -p build
	$(MAKE) glob-test
	$(MAKE) open-test
	tests/run-qemu.sh

clean:
	$(MAKE) -C kernel clean
	$(MAKE) -C user clean
	rm -rf build

.PHONY: all module user glob-test open-test check clean
