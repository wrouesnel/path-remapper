CC ?= cc
CFLAGS ?= -O2 -Wall -Wextra
LDFLAGS ?=

path-remapper: path-remapper.c ../include/path_remapper.h
	$(CC) $(CFLAGS) -o $@ path-remapper.c $(LDFLAGS)

clean:
	rm -f path-remapper

.PHONY: clean
