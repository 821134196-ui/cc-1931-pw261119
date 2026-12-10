# libpgwaudit - composable LD_PRELOAD libc-call audit interposer.
#
# Targets:
#   make            build the library, the independent test interposers and
#                   the workload/probe binaries into build/
#   make gen        regenerate the wrappers from scripts/gen_hooks.py
#   make check      run the full verification matrix (tests/run_tests.sh)
#   make clean      remove build outputs
#
# The build is toolchain-agnostic: it uses cc/readelf/nm/objdump from PATH
# if present, otherwise the Debian binutils + Zig 0.13 wrappers stored under
# .toolchain/ (see .toolchain/bin).  Override with CC=... or ZIG=...

# Toolchain: prefer an explicit CC= override; otherwise use the host cc when
# it exists, else Zig's cc.  Binutils come from PATH or .toolchain/bin.
ifeq (,$(filter command line environment,$(origin CC)))
CC := $(shell command -v cc 2>/dev/null)
endif
ifeq (,$(strip $(CC)))
ZIG ?= $(shell command -v zig 2>/dev/null)
ifeq ($(ZIG),)
ZIG := $(wildcard $(CURDIR)/.toolchain/zig/zig)
endif
CC := $(ZIG) cc
endif
READELF := $(shell command -v readelf 2>/dev/null)
ifeq ($(READELF),)
READELF := readelf
endif

BUILD   := build
GEN     := generated
SRC     := src

HOST    := -target x86_64-linux-gnu
OPT     := -O2 -fPIC
CFLAGS  := $(HOST) $(OPT) -fno-builtin -fvisibility=hidden -fno-stack-protector \
           -Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers \
           -Iinclude -Isrc -I$(GEN)
LDFLAGS := $(HOST) -shared -Wl,--version-script=$(GEN)/exports.map \
           -Wl,-z,defs -Wl,-z,relro,-z,now

LIB_SRCS := $(GEN)/hooks.c $(SRC)/capture.c $(SRC)/resolve.c $(SRC)/init.c \
            $(SRC)/writer.c $(SRC)/ring.c $(SRC)/util.c $(SRC)/fallbacks.c
LIB_OBJS := $(patsubst %,$(BUILD)/%.o, \
            $(notdir $(basename $(LIB_SRCS))))
LIB      := $(BUILD)/libpgwaudit.so

# Workload driver: its own libc calls must not be folded into mem* builtins
# that would bypass the interposed symbols under test.
APP_CFLAGS := $(HOST) -O2 -Iinclude -fno-builtin-memcpy -fno-builtin-memset \
              -fno-builtin-memmove
PROGS := workload loadcheck api_probe write_probe status_probe stall_app \
         loop_probe sink_probe sink_probe2 wait_probe broken_probe

.PHONY: all gen check clean

all: $(LIB) $(PROGS:%=$(BUILD)/%) vendor

gen: $(GEN)/hooks.c

$(GEN)/hooks.c: scripts/gen_hooks.py
	python3 -I scripts/gen_hooks.py

$(BUILD)/%.o: $(SRC)/%.c $(wildcard src/*.h) $(wildcard include/*.h) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(BUILD)/hooks.o: $(GEN)/hooks.c $(wildcard src/*.h) $(wildcard include/*.h) | $(BUILD)
	$(CC) $(CFLAGS) -c $< -o $@

$(LIB): $(LIB_OBJS)
	$(CC) $(LDFLAGS) -o $@ $^
ifeq ($(shell command -v $(READELF) >/dev/null 2>&1 && echo y),y)
	@$(READELF) -V $@ >/dev/null && echo "built $@"
endif

vendor: $(BUILD)/libvendor_a.so $(BUILD)/libvendor_naive.so \
        $(BUILD)/libvendor_b.so $(BUILD)/libvendor_broken.so \
        $(BUILD)/libvendor_missing.so

$(BUILD)/libvendor_a.so: tests/vendorA/vendor_a.c | $(BUILD)
	$(CC) $(HOST) -O2 -fPIC -shared -o $@ $< -ldl

$(BUILD)/libvendor_naive.so: tests/vendorA/vendor_a.c | $(BUILD)
	$(CC) $(HOST) -O2 -fPIC -shared -DVENDOR_NAIVE_RECURSE=1 -o $@ $< -ldl

$(BUILD)/libvendor_b.so: tests/vendorB/vendor_b.c tests/vendorB/vendor_b.map | $(BUILD)
	$(CC) $(HOST) -O2 -fPIC -shared -o $@ $< \
	    -Wl,--version-script=tests/vendorB/vendor_b.map

$(BUILD)/libvendor_broken.so: tests/vendorB/broken.c | $(BUILD)
	$(CC) $(HOST) -O2 -fPIC -shared -o $@ $<

# A downstream hook whose symbols never reach the dynamic table: hidden
# definitions model a bad version script / stale build.  The audit wrapper
# must resolve past it to libc.
$(BUILD)/libvendor_missing.so: tests/vendorB/broken.c | $(BUILD)
	$(CC) $(HOST) -O2 -fPIC -shared -DBROKEN_MISSING=1 -o $@ $<

$(BUILD)/%: tests/app/%.c $(LIB) | $(BUILD)
	$(CC) $(APP_CFLAGS) -o $@ $< -ldl

$(BUILD):
	mkdir -p $(BUILD)

check: all
	tests/run_tests.sh

clean:
	rm -rf $(BUILD)
