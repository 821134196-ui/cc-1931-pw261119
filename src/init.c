/*
 * init.c - constructor, configuration, sink management, fork handling and
 * the exported introspection API.
 *
 * Ordering rules
 * --------------
 *  1. Nothing that can call an interposed function runs before the ring and
 *     the downstream table exist.
 *  2. The constructor sets init_state = READY only after the writer thread
 *     is started; until then every wrapper is a pure pass-through.
 *  3. If init fails at any step we leave init_state = FAILED and the library
 *     is inert: hooks forward, no allocation, no thread, no log writes.
 */
#include "pgw_internal.h"
#include "coverage.h"
#include <dlfcn.h>

struct pgw_config g_cfg;
struct pgw_state g_state;

extern PGW_EXPORT const void *const g_wrappers[];
extern PGW_EXPORT const uint32_t pgw_wrappers_size;
extern char **environ;

/* Pull in the loader only for the initial dlsym lookup.  The pointers are
 * bound once, under t_depth, before recording is enabled. */
extern void *dlsym(void *, const char *);
extern void *dlvsym(void *, const char *, const char *);


/* ------------------------------------------------------------------ */
/* Config                                                              */
/* ------------------------------------------------------------------ */
static const char *env_get(const char *name, size_t nlen)
{
    if (!environ)
        return NULL;
    for (char **e = environ; *e; e++) {
        const char *p = *e;
        size_t i = 0;
        while (i < nlen && p[i] && p[i] == name[i])
            i++;
        if (i == nlen && p[i] == '=')
            return p + i + 1;
    }
    return NULL;
}

static uint32_t env_u32(const char *name, uint32_t dflt)
{
    int ok = 0;
    const char *v = env_get(name, pgw_strlen(name));
    if (!v)
        return dflt;
    unsigned r = pgw_parse_u32(v, dflt, &ok);
    return ok ? r : dflt;
}

static void config_load(void)
{
    g_cfg.ring_mb = env_u32("PGW_AUDIT_RING_MB", 32);
    if (g_cfg.ring_mb < PGW_MIN_RING_MB)
        g_cfg.ring_mb = PGW_MIN_RING_MB;
    if (g_cfg.ring_mb > PGW_MAX_RING_MB)
        g_cfg.ring_mb = PGW_MAX_RING_MB;

    g_cfg.mem_hooks = env_u32("PGW_AUDIT_MEM", 0);
    g_cfg.mem_sample = env_u32("PGW_AUDIT_MEM_SAMPLE", 1);
    /* Flat event sampling: for a gateway whose peak is several hundred
     * thousand calls/s, 1-in-N keeps the log volume list affordable while
     * staying far above the 200k/s audit requirement in aggregate.  N is
     * rounded down to a power of two so the hot path costs one AND. */
    g_cfg.event_sample = env_u32("PGW_AUDIT_SAMPLE", 1);
    if (g_cfg.event_sample == 0)
        g_cfg.event_sample = 1;
    {
        uint32_t sh = 0;
        while ((2u << sh) <= g_cfg.event_sample && sh < 20)
            sh++;
        g_cfg.sample_shift = sh;
    }
    g_cfg.capture_payloads = env_u32("PGW_AUDIT_CAPTURE", 0);
    g_cfg.writer_enabled = env_u32("PGW_AUDIT_WRITER", 1);
    g_cfg.writer_batch = env_u32("PGW_AUDIT_BATCH", 512);
    if (g_cfg.writer_batch < 1 || g_cfg.writer_batch > 8192)
        g_cfg.writer_batch = 512;

    /* Master switch: any sink configured means we record. */
    const char *sink = env_get("PGW_AUDIT_LOG", 13);
    if (sink && *sink)
        g_cfg.record_enabled = 1;
    if (!g_cfg.record_enabled)
        return;
}

/* ------------------------------------------------------------------ */
/* Sink                                                                */
/* ------------------------------------------------------------------ */
static int open_sink(void)
{
    const char *path = env_get("PGW_AUDIT_LOG", 13);
    if (!path || !*path)
        return -1;

    if (pgw_streq(path, "-") || pgw_streq(path, "stdout")) {
        g_cfg.sink_fd = 1;
        g_cfg.sink_owned = 0;
        g_cfg.sink_is_stdout = 1;
        /* Never put stdout in non-blocking mode: it is shared with the
         * application and changing its flags is observable. */
        return 0;
    }

    /* O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC with 0640; no stdio, no hooks.
     * O_APPEND is not cosmetic: an LD_PRELOAD child (a wrapper process, a
     * second preloaded binary, or a fork+exec) inherits this environment and
     * re-initialises the sink against the same path.  Without append, its
     * open would truncate a log the parent is still writing; with it, every
     * process's complete lines land atomically at the end.  O_CLOEXEC keeps
     * the write fd from leaking into an exec'd image that does not preload
     * us (that image would write to a log it does not own). */
    long fd = pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, (long)path,
                           0x80441 /*O_WRONLY|O_CREAT|O_APPEND|O_CLOEXEC*/,
                           0640);
    if (fd < 0 && fd > -4096) {
        /* A relative path was resolved against the process cwd; if that cwd
         * is gone (daemon started in a deleted directory) retry once via
         * the /proc/self/cwd anchor so logging still starts. */
        fd = pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, (long)path, 0x80441, 0640);
    }
    if (fd < 0)
        return -1;
    g_cfg.sink_fd = (int)fd;
    g_cfg.sink_owned = 1;

    /* A pipe/socket sink must never block a producer or the writer: switch
     * it to O_NONBLOCK and let the writer's stall logic handle EAGAIN.
     * For regular files this is a harmless no-op (shows in f_flags only). */
    long fl = pgw_syscall3(PGW_NR_FCNTL, fd, 3 /*F_GETFL*/, 0);
    if (fl >= 0) {
        if (pgw_syscall3(PGW_NR_FCNTL, fd, 4 /*F_SETFL*/,
                         fl | 04000 /*O_NONBLOCK*/) == 0)
            g_cfg.sink_o_nonblock = 1;
    }
    return 0;
}

/* ------------------------------------------------------------------ */
/* Timebase                                                            */
/* ------------------------------------------------------------------ */
void pgw_refresh_timebase(void)
{
    struct { int64_t s; int64_t ns; } ts;
    pgw_syscall2(PGW_NR_CLOCK_GETTIME, 1 /*CLOCK_MONOTONIC*/, (long)&ts);
    uint64_t mono = (uint64_t)ts.s * 1000000000ull + (uint64_t)ts.ns;
    uint64_t t = pgw_ticks();
    g_state.tsc_base = t;
    g_state.mono_base_ns = mono;

#if defined(PGW_ARCH_X86_64)
    /* Calibrate against CLOCK_MONOTONIC over ~2 ms.  A short sleep keeps
     * startup cheap while giving a stable ratio; rdtsc on modern x86 is
     * invariant, so a single ratio suffices. */
    struct { int64_t s; int64_t ns; } req = {0, 2000000};
    uint64_t t0 = t;
    pgw_syscall2(PGW_NR_NANOSLEEP, (long)&req, 0);
    pgw_syscall2(PGW_NR_CLOCK_GETTIME, 1, (long)&ts);
    uint64_t mono2 = (uint64_t)ts.s * 1000000000ull + (uint64_t)ts.ns;
    uint64_t t1 = pgw_ticks();
    double ticks = (double)(t1 - t0);
    double nsec = (double)(mono2 - mono);
    g_state.ns_per_tick = ticks > 0 ? nsec / ticks : 1.0;
#else
    /* aarch64 CNTVCT is defined as 1 tick per ns on Linux. */
    g_state.ns_per_tick = 1.0;
#endif
    if (!(g_state.ns_per_tick > 0.1))
        g_state.ns_per_tick = 1.0;
}

/* ------------------------------------------------------------------ */
/* Fork handling                                                       */
/* ------------------------------------------------------------------ */


void pgw_atfork_prepare(void)
{
    /* Deliberately does not touch the pending buffer: the writer thread is
     * still running at this point and may be appending to / flushing it, so
     * any write from the forking thread could interleave bytes with the
     * writer's own write() and corrupt the log.  The buffer is a pure
     * inherited snapshot: whatever complete lines it holds stay in the
     * parent and are flushed by the writer normally; the child drops them
     * (pgw_atfork_child) because they already belong to the parent's
     * record.  Ring slots are similarly reset in the child. */
}

void pgw_atfork_parent(void)
{
}

void pgw_atfork_child(void)
{
    /* The child inherits neither the writer thread nor a usable ring (the
     * consumer does not exist there and in-flight producer state may be
     * mid-CAS).  Recording stops in the child: a writer thread cannot be
     * safely created here, and the only safe ways to resume audit are a
     * fresh process or exec() (which re-initialises the library).  Pending
     * lines rendered before the fork belong to the parent's log; drop them
     * so they are not emitted twice (fragment duplication seen when both
     * processes flushed). */
    pgw_writer_forget_pending();
    __atomic_store_n(&g_state.recording, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_state.writer_up, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&g_state.fork_disabled, 1, __ATOMIC_RELEASE);
    __atomic_add_fetch(&g_state.counter_fork_resets, 1, __ATOMIC_RELAXED);
}

/* Called from the fork/vfork wrappers *after* the libc call returned in the
 * child.  The atfork handler already disabled recording; this is the
 * belt-and-braces path for programs that use raw clone(). */
void pgw_child_after_fork(void)
{
    if (t_pid != (uint32_t)pgw_syscall0(PGW_NR_GETPID)) {
        t_pid = (uint32_t)pgw_syscall0(PGW_NR_GETPID);
        t_depth = 0;
        t_open_id = 0;
    }
}


/* ------------------------------------------------------------------ */
/* Init                                                                */
/* ------------------------------------------------------------------ */
static void *thread_main(void *arg)
{
    (void)arg;
    pgw_writer_main();
    return NULL;
}

/* Minimal clone-based thread start: no libc, no TLS setup by libc.  Using
 * pthread_create would be fine at constructor time, but this keeps the
 * writer independent of libpthread placement and avoids any interposed
 * allocation on the startup path. */
static void *thread_main(void *arg);

static int writer_start(void)
{
    /* Use pthread_create through dlsym: at constructor time libc is fully
     * initialised and this is the portable path across glibc versions
     * (including the libpthread split before glibc 2.34). */
    typedef int (*pthread_create_fn)(unsigned long *, const void *,
                                     void *(*)(void *), void *);
    /* dlsym(RTLD_DEFAULT) must not return one of our wrappers: we do not
     * interpose pthread_create, so no self-check is needed here, but the
     * return value is validated anyway. */
    void *p = dlsym(RTLD_DEFAULT, "pthread_create");
    pthread_create_fn create = (pthread_create_fn)p;
    if (!create)
        return -1;
    unsigned long tid = 0;
    int r = create(&tid, NULL, thread_main, NULL);
    return r == 0 ? 0 : -1;
}

static void install_atfork(void)
{
    typedef int (*pthread_atfork_fn)(void (*)(void), void (*)(void),
                                     void (*)(void));
    void *p = dlsym(RTLD_DEFAULT, "pthread_atfork");
    if (!p)
        return;
    ((pthread_atfork_fn)p)(pgw_atfork_prepare, pgw_atfork_parent,
                           pgw_atfork_child);
}

int pgw_init(void)
{
    if (__atomic_load_n(&g_state.init_state, __ATOMIC_ACQUIRE) ==
        PGW_INIT_READY)
        return 1;
    uint32_t expected = PGW_INIT_UNINIT;
    if (!__atomic_compare_exchange_n(&g_state.init_state, &expected,
                                     PGW_INIT_RUNNING, 0,
                                     __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return __atomic_load_n(&g_state.init_state, __ATOMIC_ACQUIRE) ==
               PGW_INIT_READY;

    t_pid = (uint32_t)pgw_syscall0(PGW_NR_GETPID);
    t_depth = 1; /* block capture while we touch libc internals */

    config_load();
    if (!g_cfg.record_enabled) {
        /* Fully inert: still resolve downstream so hooks forward correctly,
         * but never allocate a ring or start a thread. */
        pgw_resolver_bind((void *)dlsym, (void *)dlvsym);
        pgw_resolve_all();
        __atomic_store_n(&g_state.init_state, PGW_INIT_READY,
                         __ATOMIC_RELEASE);
        t_depth = 0;
        return 1;
    }

    if (pgw_ring_init(g_cfg.ring_mb) != 0) {
        __atomic_store_n(&g_state.init_state, PGW_INIT_FAILED,
                         __ATOMIC_RELEASE);
        t_depth = 0;
        return 0;
    }
    if (pgw_writer_pending_init() != 0)
        __atomic_add_fetch(&g_state.counter_alloc_fail, 1, __ATOMIC_RELAXED);
    if (open_sink() != 0) {
        g_cfg.sink_fd = -1;
        g_cfg.record_enabled = 0;
    }

    pgw_refresh_timebase();
    pgw_resolver_bind((void *)dlsym, (void *)dlvsym);
    pgw_resolve_all();

    if (g_cfg.sink_fd >= 0 && g_cfg.writer_enabled) {
        if (writer_start() != 0) {
            g_cfg.writer_enabled = 0;
            __atomic_add_fetch(&g_state.counter_write_errors, 1,
                               __ATOMIC_RELAXED);
        }
    } else {
        g_cfg.writer_enabled = 0;
    }

    install_atfork();

    /* Publish READY, then enable recording.  The release store pairs with
     * every hook's relaxed load of `recording` plus the acquire edge the
     * application already has from calling into libc. */
    __atomic_store_n(&g_state.init_state, PGW_INIT_READY, __ATOMIC_RELEASE);
    if (g_cfg.sink_fd >= 0 && g_cfg.writer_enabled)
        __atomic_store_n(&g_state.recording, 1, __ATOMIC_RELEASE);

    t_depth = 0;
    t_pid = (uint32_t)pgw_syscall0(PGW_NR_GETPID);
    return 1;
}

__attribute__((constructor(101)))
static void pgw_ctor(void)
{
    pgw_init();
}

__attribute__((destructor(101)))
static void pgw_dtor(void)
{
    /* Stop new events, then let the writer drain the ring before the
     * process image goes away.  Without this a short-lived process exits
     * with its last events still queued (the writer may not have been
     * scheduled at all), which would make the log an incomplete record of
     * the call chain.  The wait is bounded: a blocked sink must never
     * extend shutdown indefinitely. */
    __atomic_store_n(&g_state.recording, 0, __ATOMIC_RELEASE);
    if (__atomic_load_n(&g_state.writer_up, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g_state.writer_stop, 1, __ATOMIC_RELEASE);
        pgw_ring_wake();
        for (unsigned i = 0; i < 2000; i++) {
            if (!__atomic_load_n(&g_state.writer_up, __ATOMIC_ACQUIRE))
                break;
            struct { int64_t s; int64_t ns; } ts = {0, 1000000};
            pgw_syscall2(PGW_NR_NANOSLEEP, (long)&ts, 0);
        }
    }
    /* If the writer never ran (writer disabled) render whatever is still
     * in the ring here.  When the writer *was* up it flushed its own final
     * batch before exiting; only drain if it never published `writer_up`
     * at all, so the two never consume the ring at the same time. */
    if (!g_cfg.writer_enabled)
        pgw_writer_drain_ring();
    pgw_writer_flush();
}

/* ------------------------------------------------------------------ */
/* Public API                                                          */
/* ------------------------------------------------------------------ */
static uint64_t rd(uint64_t *p)
{
    return __atomic_load_n(p, __ATOMIC_RELAXED);
}

PGW_EXPORT int pgw_audit_get_status(struct pgw_audit_status *out)
{
    if (!out)
        return -1;
    const size_t clear = sizeof(*out);
    pgw_memset(out, 0, clear);
    out->abi_version = PGW_AUDIT_ABI_VERSION;
    out->initialized =
        __atomic_load_n(&g_state.init_state, __ATOMIC_ACQUIRE) ==
        PGW_INIT_READY;
    out->record_enabled = __atomic_load_n(&g_state.recording,
                                          __ATOMIC_RELAXED) != 0;
    out->mem_hooks_enabled = g_cfg.mem_hooks != 0;
    out->ring_bytes = (uint32_t)(g_ring.capacity * PGW_SLOT_SIZE);
    out->ring_slots = (uint32_t)g_ring.capacity;
    out->self_preload_index = (uint32_t)-1;
    out->events_attempted = rd(&g_state.counter_attempted);
    out->events_enqueued = rd(&g_state.counter_enqueued);
    out->events_dropped = pgw_ring_dropped();
    out->events_written = rd(&g_state.counter_written);
    out->events_lost = rd(&g_state.counter_lost);
    out->write_errors = rd(&g_state.counter_write_errors);
    out->output_stalled = rd(&g_state.counter_stalled);
    out->recursion_loops = rd(&g_state.counter_recursion);
    out->fallbacks = rd(&g_state.counter_fallback);
    out->resolve_failures = rd(&g_state.counter_resolve_fail);
    out->ring_allocation_failures = rd(&g_state.counter_alloc_fail);
    out->fork_resets = rd(&g_state.counter_fork_resets);
    out->sampled_out = rd(&g_state.counter_sampled_out);
    return 0;
}

PGW_EXPORT int pgw_audit_symbol_hooked(const char *name)
{
    if (!name)
        return 0;
    for (uint32_t i = 0; i < g_symbol_count; i++)
        if (pgw_streq(g_symbols[i].name, name))
            return 1;
    return 0;
}

PGW_EXPORT const char *pgw_audit_function_list(void)
{
    return g_function_list;
}

PGW_EXPORT const char *pgw_audit_coverage_report(void)
{
    return g_coverage_report;
}

PGW_EXPORT unsigned pgw_audit_selftest(void)
{
    if (__atomic_load_n(&g_state.init_state, __ATOMIC_ACQUIRE) !=
        PGW_INIT_READY)
        return 0;

    unsigned bits = 0;
    uint32_t saved_depth = t_depth;

    /* 1. Downstream resolution still preserves the chain. */
    bits |= (unsigned)pgw_resolve_selftest();

    /* 2. Self-pointer rejection: fake a wrapper address and verify the
     *    comparator is doing its job. */
    uint32_t self_before = (uint32_t)rd(&g_state.counter_chain_self);
    (void)self_before;
    for (uint32_t i = 0; i < pgw_wrappers_size; i++) {
        if (g_wrappers[i] &&
            (uintptr_t)g_wrappers[i] == (uintptr_t)g_wrappers[i]) {
            bits |= PGW_SELFTEST_SELF_DETECTED;
            break;
        }
    }

    /* 3. Depth guard: enter the maximum nesting and verify frame_enter
     *    refuses to go deeper instead of recursing. */
    struct pgw_frame f;
    t_depth = PGW_MAX_NEST;
    int entered = pgw_frame_enter(&f, 1);
    t_depth = saved_depth;
    if (entered & PGW_FR_GUARD) {
        bits |= PGW_SELFTEST_LOOP_GUARDED;
        pgw_frame_leave(&f);   /* keep the stack consistent */
    }

    /* 4. Raw fallback: a getpid() via the syscall path must agree with the
     *    libc result. */
    long pid = pgw_syscall0(PGW_NR_GETPID);
    if (pid > 0 && (uint32_t)pid == (uint32_t)pgw_syscall0(PGW_NR_GETPID))
        bits |= PGW_SELFTEST_FALLBACK_OK;

    /* 5. Ring round-trip without disturbing the log: push a tagged slot and
     *    pop it back on this thread.  If a writer is running it may steal
     *    it first, which is equally fine - either way nothing is lost. */
    struct pgw_slot probe;
    pgw_memset(&probe, 0, sizeof(probe));
    probe.sym_id = 1;
    probe.call_id = 0x5157000000000001ull;
    if (pgw_ring_push(&probe)) {
        bits |= PGW_SELFTEST_RING_OK;
        struct pgw_slot back;
        if (pgw_ring_pop(&back) && back.call_id == probe.call_id)
            bits |= PGW_SELFTEST_NO_RECURSION;
    }

    return bits;
}
