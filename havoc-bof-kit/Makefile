# havoc-bof-kit - build Beacon Object Files (x64 COFF) with MinGW-w64.
#
#   make          build every dist/<name>.x64.o
#   make check    build, then run static COFF checks (scripts/check.sh)
#   make clean    remove build output
#
# Adding a BOF: drop src/<category>/<name>.c (post, recon or credentials)
# and run `make`.  The file must export `void go(char *args, int len)`.

CC      := x86_64-w64-mingw32-gcc
CFLAGS  := -Os -Wall -Wextra -Wno-unused-function -Wno-unused-parameter \
           -Iinclude \
           -fno-stack-protector -fno-asynchronous-unwind-tables \
           -fno-unwind-tables -fno-jump-tables -fno-ident \
           -ffreestanding -fno-builtin -fno-tree-loop-distribute-patterns \
           -fno-common

SRCS    := $(sort $(wildcard src/post/*.c src/recon/*.c src/credentials/*.c))
OBJS    := $(addprefix dist/,$(patsubst %.c,%.x64.o,$(notdir $(SRCS))))

.PHONY: all check clean

all: $(OBJS)

dist:
	@mkdir -p dist

dist/%.x64.o: src/post/%.c include/bofcommon.h include/beacon.h | dist
	$(CC) $(CFLAGS) -c $< -o $@

dist/%.x64.o: src/recon/%.c include/bofcommon.h include/beacon.h | dist
	$(CC) $(CFLAGS) -c $< -o $@

dist/%.x64.o: src/credentials/%.c include/bofcommon.h include/beacon.h | dist
	$(CC) $(CFLAGS) -c $< -o $@

check: all
	@./scripts/check.sh

clean:
	@rm -f dist/*.x64.o
