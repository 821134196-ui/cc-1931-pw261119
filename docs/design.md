# Design

This document explains how the interposer is built and why each mechanism
exists. For the requirement-by-requirement summary see the [README](../README.md).

## 1. Surface generation (single source of truth)

`scripts/gen_hooks.py` holds one table of 95 symbol entries: name, glibc
version, signature template, renderer class and flags (`R` = has a
raw-syscall fallback, `M` = memory op, `A` = audited). From it the build
generates:

| Output | Purpose |
|---|---|
| `generated/hooks.c` | the wrapper bodies, the self-pointer table, the symbol manifest, and all `.symver` directives |
| `generated/exports.map` | ld version script: chained GLIBC nodes + `PGW_AUDIT_1.0` |
| `generated/coverage.h` | the strings returned by the coverage API |
| `generated/symbols.txt` | human-readable manifest for review |

The wrappers are compiled into the same object as the `.symver` directives
on purpose. Putting the alias in a separate translation unit makes the alias
target undefined there, which lld rejects at link time with
`default version symbol close@@GLIBC_2.2.5 must be defined`.

The version-script is a chain (`GLIBC_2.2.5` ← `2.3.4` ← … ← `2.34`), so a
preloaded object presents exactly the same versioned names libc would.

## 2. Wrapper structure

Every wrapper is a fixed sequence, generated per signature:

```c
int on = pgw_frame_enter(&fr, IDX);            /* TLS frame, recursion guard */
NEXT_T next = pgw_next_load(IDX);              /* resolved downstream, no dlsym per call */
if (!(on & PGW_FR_LIMIT))                       /* guard path skips forwarding */
    r = next(args...);                         /* real libc call */
pgw_frame_leave(&fr);
if (!(on & PGW_FR_AUDIT)) {                    /* not audit-enabled/sampled */
    errno = rerr ? rerr : saved_errno;
    return r;                                  /* zero overhead when idle */
}
... capture -> emit -> return ...
```

Properties this buys:

* **No allocation, no libc call on the hot path.** Timestamps come from
  `rdtsc` calibrated against `CLOCK_MONOTONIC`; capture uses bounded
  `memcpy`-style loops; publishing is a lock-free ring push.
* **errno preserved exactly.** A call's result is stored with its errno
  (`rerr = (r == -1) ? errno : 0`), and after the audit bookkeeping the
  caller sees the original `errno`, whether the call failed or succeeded.
* **The downstream call is never skipped** on the normal path. Forwarding
  uses `pgw_next_load(IDX)`, a pointer resolved once during init.

## 3. Resolution: RTLD_NEXT, dlvsym, self-detection

`src/resolve.c` fills one slot per symbol id. Resolution order:

1. `dlsym(RTLD_NEXT, name)` — returns the next definition in load order.
   This is the unversioned path and it preserves *any* downstream interposer,
   versioned or not, because the caller is us (our own definition was
   already passed).
2. `dlvsym(RTLD_NEXT, name, version)` — picks the downstream definition with
   exactly that version, e.g. for `memcpy@GLIBC_2.2.5`.
3. If either pointer lands on one of our own wrappers (checked against the
   exported `g_wrappers[]` table), it is rejected (`counter_chain_self`).

Only if all of that fails does the wrapper use the raw-syscall fallback in
`src/fallbacks.c`, and the event carries `fallback:true`. The fallback exists
for a *broken chain*, never as a replacement for a working one.

Why dlsym-first and not dlvsym-first: an unversioned downstream hook is
invisible to `dlvsym`, so trying `dlvsym` first would skip it. The reverse
is not true: a versioned downstream hook is found by `dlsym` and then
confirmed by `dlvsym` when needed.

## 4. Re-entry and recursion guard

The classic `LD_PRELOAD` failure is a hook that calls the symbol by name
(`write(...)`) and re-enters itself. Two independent mechanisms bound it:

* **Per-thread symbol stack** (`t_sym_stack[8]`). If the same symbol is
  already active deeper in this thread's chain, the inner call is not
  forwarded again. It takes the bounded raw-syscall fallback, still completes
  its request, and is recorded with `"guarded":true` at depth > 0. The
  caller's original call then returns its true result.
* **Depth cap** (`PGW_MAX_NEST = 8`). Deeper nesting falls back rather than
  forwards, so a resolver that itself re-enters cannot grow the stack.

Calendar-style nested calls of different symbols (`openat` → `write`) are
unaffected because the stack compares symbol ids, not depth alone. Each
frame stores its own `guard` flag; no TLS global is shared between nested
frames, which is what made an earlier implementation silently lose the flag.

## 5. The ring

`src/ring.c` is a Vyukov MPMC bounded queue:

* `mmap(MAP_PRIVATE|MAP_ANONYMOUS)` — never a libc allocator, works in a
  constructor.
* Power-of-two capacity of 256-byte slots (`PGW_SLOT_SIZE`). Default
  `PGW_AUDIT_RING_MB=32` ⇒ 131072 slots; clamped to `1..128 MiB` so the
  memory requirement cannot be exceeded.
* A per-slot sequence number and a single CAS to claim a slot; **drop-newest**
  on full (the producer is never blocked). Push and pop copy the whole slot,
  including the correlation ids, so the log can reconstruct a call tree even
  when events cross threads.
* After `fork()`, the child resets ring sequence state and stops recording
  (no writer thread exists there); the parent's slots are never read
  cross-process.

Counters (`attempted`, `enqueued`, `dropped`, `written`, `lost`,
`write_errors`, `output_stalled`, `recursion_loops`, `fallbacks`, …) are
plain relaxed atomics, padded to cache lines, exposed through
`pgw_audit_get_status()`.

## 6. Writer

A single writer thread (`src/writer.c`) started at constructor time via
`pthread_create` looked up with `dlsym` (portable across the libpthread
split in glibc 2.34):

* pops slots, renders JSONL into a fixed buffer (no allocation),
* batches up to `PGW_AUDIT_BATCH` events or ~1 KiB and writes with raw `write`,
* **wake/sleep** through a futex word on the ring object (no polling spin),
* **stall handling**: an `EAGAIN` from a non-blocking sink retries for 250
  ms, then discards the current batch and increments `output_stalled`; a
  hard error disables recording (`sink_broken`) but never terminates the
  process.
* A **gap event** (`event:"gap","reason":"ring_full"`) is emitted when the
  producer side dropped events, so the log records missing ranges.
* Batches are only written when they end on a complete line; a fork snapshot
  or a partial render cannot publish half a JSON object.
* **Correlation**: `call_id` (monotonic per thread), `parent_id` (the
  innermost open id, via `t_open_id`), `depth`, `tid`, `pid`. A nested call
  therefore points at its caller; the guarded re-entry appears as a child of
  the outer event.

Fork safety: `pthread_atfork` handlers are registered. `prepare` and `parent`
do **not** flush the pending buffer — the writer thread is still running and
two concurrent writers to the same fd could interleave bytes. The child drops
the inherited pending batch (`pgw_writer_forget_pending`), disables recording
and marks the writer down. Sink files are opened `O_APPEND|O_CLOEXEC`: an
`LD_PRELOAD` child that re-initialises the library against the same path
appends complete lines instead of truncating the parent's log, and the fd
does not leak into an exec'd image that does not preload us.

On normal exit the destructor stops producers, signals the writer, waits up
to 2 s for it to drain, then flushes. Short-lived processes therefore still
produce complete logs (this was the cause of an earlier "0-byte log" bug when
the writer never got scheduled).

## 7. Fallbacks

`src/fallbacks.c` implements a raw-syscall equivalent for every entry whose
flags include `R`. It is compiled only to satisfy the abstraction: it runs
solely when resolution failed, and the event is tagged `PGW_SF_FALLBACK`.
`fork`/`vfork` deliberately answer `ENOSYS` (a raw `clone` cannot set up the
child's TLS/stack safely); memory operations have no syscall equivalent and
are documented as unreachable. On aarch64 the legacy wrappers are emulated
over their `*at` counterparts.

## 8. Summary of the verification matrix

`tests/run_tests.sh` asserts all of the following on every run:

| Check | Evidence |
|---|---|
| ordering changes | `audit,vendor` and `vendor,audit` both yield 13 audit events and the vendor's 2 markers |
| RTLD_NEXT recursion | naive self-referencing hook: exit 0, `errno` intact, one `guarded` event, `loops=1` |
| symbol versions | `readelf -V`: 10 chained GLIBC nodes, `PGW_AUDIT_1.0`; both `memcpy@`/`@@` forms |
| non-intercepted | `clock_gettime`/`fopen` report unhooked and produce no events |
| buffer full | blocked FIFO + 1 MiB ring: 300k calls in ~0.1 s, drops counted, recording stays on |
| hook failure | dead hook logged `ret:-1,errno:38`; missing symbol falls back to libc; unrelated calls succeed |
| JSON integrity | every line parses, including after fork/exec and 8-thread runs |
| throughput | ≥ 1.1 M events/s to a real file (requirement: 200 k/s) |
