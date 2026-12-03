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

check: all
	@mkdir -p build
	$(MAKE) glob-test
	tests/run-qemu.sh

clean:
	$(MAKE) -C kernel clean
	$(MAKE) -C user clean
	rm -rf build

.PHONY: all module user glob-test check clean
