#!/usr/bin/env bash
# build.sh - dependency-free equivalent of `make all`.
#
# Uses the host C compiler when one is on PATH; otherwise Zig 0.13 from
# .toolchain (the environment here ships Zig but no gcc).  Pass CC=... to
# override.  All outputs go to build/.
set -euo pipefail
cd "$(dirname "$0")"

BUILD=build
SRC=src
GEN=generated
mkdir -p "$BUILD"

if [ -z "${CC:-}" ]; then
    if command -v cc >/dev/null 2>&1; then
        CC="$(command -v cc)"
    elif [ -x .toolchain/zig/zig ]; then
        CC="$(pwd)/.toolchain/zig/zig cc"
    else
        echo "no C compiler found (set CC=...)" >&2
        exit 1
    fi
fi
HOST="-target x86_64-linux-gnu"
case "$CC" in *zig*) : ;; *) HOST="" ;; esac

CFLAGS="$HOST -O2 -fPIC -fno-builtin -fvisibility=hidden -fno-stack-protector \
-Wall -Wextra -Wno-unused-parameter -Wno-missing-field-initializers \
-Iinclude -Isrc -I$GEN"
APP_CFLAGS="$HOST -O2 -Iinclude -fno-builtin-memcpy -fno-builtin-memset \
-fno-builtin-memmove"

echo "== regenerating wrappers =="
python3 -I scripts/gen_hooks.py

echo "== compiling library =="
for f in hooks capture resolve init writer ring util fallbacks; do
    src="$SRC/$f.c"; [ "$f" = hooks ] && src="$GEN/hooks.c"
    $CC $CFLAGS -c "$src" -o "$BUILD/$f.o"
done
$CC $HOST -shared -o "$BUILD/libpgwaudit.so" "$BUILD"/*.o \
    -Wl,--version-script="$GEN/exports.map" -Wl,-z,defs -Wl,-z,relro,-z,now

echo "== compiling test interposers =="
$CC $HOST -O2 -fPIC -shared -o "$BUILD/libvendor_a.so" tests/vendorA/vendor_a.c -ldl
$CC $HOST -O2 -fPIC -shared -DVENDOR_NAIVE_RECURSE=1 \
    -o "$BUILD/libvendor_naive.so" tests/vendorA/vendor_a.c -ldl
$CC $HOST -O2 -fPIC -shared -o "$BUILD/libvendor_b.so" tests/vendorB/vendor_b.c \
    -Wl,--version-script=tests/vendorB/vendor_b.map
$CC $HOST -O2 -fPIC -shared -o "$BUILD/libvendor_broken.so" tests/vendorB/broken.c
$CC $HOST -O2 -fPIC -shared -DBROKEN_MISSING=1 \
    -o "$BUILD/libvendor_missing.so" tests/vendorB/broken.c

echo "== compiling workloads/probes =="
for p in workload loadcheck api_probe write_probe status_probe stall_app \
         loop_probe sink_probe sink_probe2 wait_probe broken_probe; do
    $CC $APP_CFLAGS -o "$BUILD/$p" "tests/app/$p.c" -ldl
done

echo "built $BUILD/libpgwaudit.so and $(ls "$BUILD" | wc -l) artifacts"
