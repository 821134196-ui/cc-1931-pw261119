# libpgwaudit

Composable `LD_PRELOAD` libc-call audit interposer for a payment gateway.

**Guarantees, each asserted by `tests/run_tests.sh` (40 checks, all passing):**

| Requirement | Result |
|---|---|
| coexisting `LD_PRELOAD` hooks, real chain logged, downstream never swallowed | 13 audit events + 2 downstream markers in **both** orderings |
| peak throughput ≥ 200,000 events/s | **~1.1–1.6 M/s** to a real file (JSONL on disk) |
| log ring ≤ 128 MiB | bounded lock-free ring, default 32 MiB, hard clamp 128 MiB |
| request path survives any failing hook | dead hook logged `ret:-1,errno:38`; missing symbol falls back to libc; `fork`-child and full-ring cases complete in <1 s |
| RTLD_NEXT recursion | self-referencing downstream hook cut: exit 0, errno preserved, one `guarded:true` event, `loops=1` |
| library ordering changes | identical chain both ways (see matrix) |
| symbol version qualification | 10 chained GLIBC nodes + `PGW_AUDIT_1.0`; `memcpy@@GLIBC_2.14` and compat `memcpy@GLIBC_2.2.5` |
| non-intercepted functions | `clock_gettime`/`fopen` unhooked, no events |
| audit buffer full | 300k calls in 0.116 s to a blocked FIFO, drops counted, recording stays on |

## Quick start

```sh
./build.sh                     # or: make all
PGW_AUDIT_LOG=/var/log/pgw.jsonl LD_PRELOAD=./build/libpgwaudit.so ./your_service
./build.sh && tests/run_tests.sh   # full verification matrix
```

No link step, no source change. With `PGW_AUDIT_LOG` unset the library is
fully inert: it still resolves the downstream chain for correct forwarding,
but allocates nothing and starts no thread.

`build.sh` uses the host `cc` if present and Zig 0.13 from `.toolchain/`
otherwise (`CC=/path/to/compiler` overrides). Make targets: `all`, `gen`,
`check`, `clean` (mirrors `build.sh`; `make` itself is not installed in this
sandbox).

## How the requirements are met

### Coexisting hooks and the real call chain

Each wrapper exports a **versioned default alias** (`write@@GLIBC_2.2.5`,
`memcpy@@GLIBC_2.14`, …) generated from a single symbol manifest
(`scripts/gen_hooks.py`, 95 symbols, 10 version nodes) and resolves its
downstream target per symbol at init:

1. `dlsym(RTLD_NEXT, name)` — preserves unversioned interposers,
2. `dlvsym(RTLD_NEXT, name, version)` — preserves versioned and compat forms,
3. a raw-syscall fallback only if both fail (event tagged `fallback:true`).

A pointer that resolves back to our own wrapper is rejected, so a chain can
never end in a self-call. The downstream call is never skipped on the normal
path, and `errno` is returned exactly as the original call produced it.

### RTLD_NEXT recursion

* **Same-symbol re-entry**: a per-thread stack of active symbol ids detects a
downstream hook forwarding by name back into our wrapper. The inner call is
recorded with `"guarded":true` and takes the bounded syscall fallback; the
outer call completes normally. No loop, no hang.
* **Depth cap** (8 frames): deeper nesting falls back instead of forwarding.

### Symbol versioning

`.symver` directives live in the same translation unit as the wrappers (a
separate TU is rejected by lld), and the `.so` links with
`generated/exports.map`. `readelf -V` shows the chained nodes and the API
node; the tests assert it.

### Non-intercepted functions

Only manifest symbols are wrapped; `clock_gettime`, `fopen`, stdio, malloc
and the rest are untouched and unlogged.

### Audit buffer full

A bounded Vyukov MPMC ring (`mmap`, 256 B slots, power-of-two capacity)
drops the **newest** event when full and counts it; producers never block.
The writer emits a `"gap"` event so the log records the loss.

### Failing hooks

A broken downstream implementation is logged faithfully and its callers
continue; a symbol missing from the dynamic table resolves past to libc; sink
errors disable recording without terminating the process. The fork child
stops recording and drops inherited pending lines; sinks are opened
`O_APPEND|O_CLOEXEC` so a re-initialising process cannot truncate another
process's log.

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `PGW_AUDIT_LOG` | *(unset)* | Log path; `-`/`stdout` = stdout. Unset ⇒ inert. |
| `PGW_AUDIT_RING_MB` | `32` | Ring size in MiB, clamped 1..128. |
| `PGW_AUDIT_SAMPLE` | `1` | Record 1 in N calls (power-of-two), for peak volume. |
| `PGW_AUDIT_MEM` | `0` | Also audit `memcpy`/`memmove`/`memset`/`memcmp` + `_chk`. |
| `PGW_AUDIT_MEM_SAMPLE` | `1` | Record 1 in N memory calls. |
| `PGW_AUDIT_CAPTURE` | `0` | Capture bounded payload prefix (DANGER: application data). |
| `PGW_AUDIT_WRITER` | `1` | `0` = render synchronously at exit. |
| `PGW_AUDIT_BATCH` | `512` | Events per write batch (1..8192). |

Log volume at 200k/s is ~38 MB/s at the ~190-byte default line; use
`PGW_AUDIT_SAMPLE` to trade completeness for volume.

## Introspection API

`include/pgw_audit.h`: `pgw_audit_get_status()`,
`pgw_audit_symbol_hooked()`, `pgw_audit_function_list()`,
`pgw_audit_coverage_report()`, `pgw_audit_selftest()` — exported under
`PGW_AUDIT_1.0`, safe from any thread, reached via
`dlsym(RTLD_DEFAULT, ...)`.

## Layout

```
scripts/gen_hooks.py   symbol manifest -> wrappers, .symver, version script,
                       coverage (single source of truth)
src/                   hot path, resolver, ring, writer, init, fallbacks
generated/             generator outputs (checked in)
include/pgw_audit.h    public API
tests/                 workload, independent interposers, verification matrix
build.sh / Makefile    dependency-free build
docs/                  design.md, coverage.md
```
