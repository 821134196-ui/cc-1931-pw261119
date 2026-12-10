/*
 * pgw_internal.h - shared internals of the payment-gateway libc audit
 * interposer.  Nothing in this header is exported from the shared object.
 *
 * Invariants enforced by every translation unit:
 *  - async-signal-safe capture: no malloc, no locks, no dlsym, no libc
 *    string/memory calls on the audited path (core TUs build with
 *    -fno-builtin and use pgw_copy_* / raw syscalls);
 *  - bounded, preallocated ring (<= 128 MiB), drop-newest when full;
 *  - every hook unconditionally forwards to the real implementation,
 *    even when auditing is off, the ring is full, or resolution failed.
 */
#ifndef PGW_INTERNAL_H
#define PGW_INTERNAL_H

#ifndef _GNU_SOURCE
#define _GNU_SOURCE 1
#endif

#include <stddef.h>
#include <stdint.h>
#include <errno.h>

#include "pgw_audit.h"
#include "sysnums.h"

#if defined(__x86_64__)
#define PGW_ARCH_X86_64 1
#elif defined(__aarch64__)
#define PGW_ARCH_AARCH64 1
#else
#error "pgw-audit supports x86_64 and aarch64 only"
#endif

#define PGW_EXPORT __attribute__((visibility("default")))
#define PGW_HIDDEN __attribute__((visibility("hidden")))
#define PGW_INLINE static inline __attribute__((always_inline))
#define PGW_UNUSED __attribute__((unused))
#define PGW_LIKELY(x) __builtin_expect(!!(x), 1)
#define PGW_UNLIKELY(x) __builtin_expect(!!(x), 0)

#define PGW_CACHELINE 64u
#define PGW_SLOT_SIZE 256u
#define PGW_SLOT_EXTRA 136u
#define PGW_MAX_RING_MB 128u
#define PGW_MIN_RING_MB 1u
#define PGW_MAX_PATH 136u
#define PGW_PATH2_HALF 67u
#define PGW_MAX_SOCKADDR 136u
#define PGW_MAX_CAPTURE 64u
#define PGW_MAX_NEST 8u
#define PGW_MAX_SYMBOLS 160u

/* ------------------------------------------------------------------ */
/* Init / recording states                                             */
/* ------------------------------------------------------------------ */
#define PGW_INIT_UNINIT   0u
#define PGW_INIT_RUNNING  1u
#define PGW_INIT_READY    2u
#define PGW_INIT_FAILED   3u

/* ------------------------------------------------------------------ */
/* Event payload tags and slot flags                                   */
/* ------------------------------------------------------------------ */
enum pgw_extra_kind {
    PGW_X_NONE = 0,
    PGW_X_PATH = 1,      /* NUL-terminated path (may be truncated)        */
    PGW_X_PATH2 = 2,     /* two paths: [0,76) old, [76,152) new            */
    PGW_X_SOCKADDR = 3,  /* raw sockaddr bytes (108 max)                  */
    PGW_X_CAPTURE = 4,   /* opt-in payload prefix capture (64 max)        */
    PGW_X_PATH_CAP = 5,  /* u16 cap_len | path | payload prefix           */
    PGW_X_TEXT = 6,      /* pre-rendered free text                        */
};

/* Slot flags. */
#define PGW_SF_TRUNCATED 0x0001u /* path/sockaddr/capture truncated          */
#define PGW_SF_FALLBACK  0x0002u /* downstream is our raw-syscall fallback   */
#define PGW_SF_SAMPLED   0x0004u /* mem* event kept by the sampler           */
#define PGW_SF_MEM       0x0008u /* data-touching symbol                     */
#define PGW_SF_GUARD     0x0010u /* chain re-entry: audited but not forwarded
                                  * by the normal resolver path              */

/* Rendering class, drives the writer's argument formatter.  Convention:
 * args[] carries the renderer inputs in a fixed order documented per class
 * in writer.c; pointers are validated against "kernel-space" (>= 0x10000)
 * before any dereference so a bogus argument can never crash the writer. */
enum pgw_render {
    PGW_R_NONE = 0,     /* no args                                        */
    PGW_R_FD,           /* a0 = fd                                        */
    PGW_R_FD_LEN,       /* a0 = fd, a1 = len                              */
    PGW_R_FD_OFF,       /* a0 = fd, a1 = offset, a2 = len/whence          */
    PGW_R_FD_FLAGS,     /* a0 = fd, a1 = flags/cmd                        */
    PGW_R_FD2,          /* a0 = fd, a1 = fd2                              */
    PGW_R_FD_ID,        /* a0 = fd, a1 = uid, a2 = gid                    */
    PGW_R_PATH,         /* a0 = path                                      */
    PGW_R_PATH_FLAGS,   /* a0 = path, a1 = flags, a2 = mode               */
    PGW_R_PATH_ID,      /* a0 = path, a1 = uid, a2 = gid                  */
    PGW_R_DIRFD_PATH,   /* a0 = dirfd, a1 = path, a2 = flags, a3 = mode   */
    PGW_R_DIRFD_PATH2,  /* a0 = dirfd, a1 = dirfd2, path2 in extra        */
    PGW_R_PATH2,        /* both paths in extra                            */
    PGW_R_PATH_BUF,     /* a0 = path, a1 = bufsiz                         */
    PGW_R_STAT_PATH,    /* a0 = path                                      */
    PGW_R_STAT_FD,      /* a0 = fd                                        */
    PGW_R_SOCK2,        /* a0 = domain, a1 = type, a2 = proto             */
    PGW_R_SOCKADDR,     /* a0 = fd, a1 = len, sockaddr in extra           */
    PGW_R_SOCK_OPT,     /* a0 = fd, a1 = level, a2 = optname              */
    PGW_R_IOV,          /* a0 = fd, a1 = iovcnt                           */
    PGW_R_PREADV,       /* a0 = fd, a1 = offset, a2 = iovcnt              */
    PGW_R_MEM,          /* a0 = dst, a1 = src, a2 = n                     */
    PGW_R_PROC,         /* a0 = pid, a1 = sig                             */
    PGW_R_MISC,         /* a0 = flags/small integer                       */
};

struct pgw_sym {
    const char *name;       /* exported name, e.g. "openat"             */
    const char *alias;      /* wrapper alias used by the generated code */
    const char *version;    /* GLIBC version we export                  */
    uint8_t  is_default;    /* 1 => @@, 0 => @ (compat alias)           */
    uint8_t  render;
    uint8_t  flags;         /* PGW_SYM_F_*                              */
    uint8_t  nargs;         /* meaningful args for the formatter        */
    uint8_t  call;          /* 0 plain, 1 variadic (fcntl), 2 fd-pair   */
};

enum {
    PGW_SYM_F_MEM   = 0x01,  /* data-touching; sampled separately       */
    PGW_SYM_F_RAW   = 0x02,  /* has a raw-syscall fallback              */
    PGW_SYM_F_DANGER= 0x04,  /* payload capture only when opted in      */
    PGW_SYM_F_CMD   = 0x08,  /* ioctl/fcntl style cmd-carrying          */
    PGW_SYM_F_FIXED = 0x10,  /* libc-ABI shim (e.g. __xstat)            */
};

/* Number of entries in the generated manifest. */
extern const uint32_t g_symbol_count;
extern const struct pgw_sym g_symbols[];

/* ------------------------------------------------------------------ */
/* Ring slot                                                           */
/* ------------------------------------------------------------------ */
struct pgw_slot {
    uint64_t seq;           /* Vyukov publication sequence              */
    uint64_t tsc;           /* entry timestamp, raw TSC ticks           */
    int64_t  ret;           /* downstream return value                  */
    uint64_t caller;        /* return address of the application caller */
    uint64_t args[4];       /* arguments for the renderer               */
    uint64_t seq_no;        /* enqueue sequence number (gap detection)  */
    uint64_t call_id;       /* per-thread monotonic audited-call id     */
    uint64_t parent_id;     /* enclosing audited call id on this thread */
    uint32_t latency;       /* downstream duration, raw TSC ticks       */
    int32_t  err;           /* captured errno                           */
    uint16_t sym_id;        /* 1-based index into g_symbols             */
    uint16_t extra_len;
    uint16_t nargs;
    uint16_t flags;         /* PGW_SF_*                                 */
    uint32_t tid;
    uint32_t pid;
    uint8_t  extra_kind;
    uint8_t  depth;
    uint8_t  reserved8[2];
    uint32_t reserved32;
    uint8_t  extra[136];
};
_Static_assert(sizeof(struct pgw_slot) == PGW_SLOT_SIZE, "slot size");

/* ------------------------------------------------------------------ */
/* Global state                                                        */
/* ------------------------------------------------------------------ */
struct pgw_ring {
    struct pgw_slot *slots;
    uint64_t mask;
    uint64_t capacity;
    uint32_t wake;              /* futex word                              */
    uint32_t writer_sleeping;
    _Alignas(PGW_CACHELINE) uint64_t enqueue_pos;
    _Alignas(PGW_CACHELINE) uint64_t dequeue_pos;
    _Alignas(PGW_CACHELINE) uint64_t dropped;
    _Alignas(PGW_CACHELINE) uint64_t enqueued;
};

struct pgw_config {
    uint32_t ring_mb;
    uint32_t record_enabled;      /* sink present / master switch           */
    uint32_t mem_hooks;           /* 0 = leave mem* untouched (default)      */
    uint32_t mem_sample;          /* 1 in N mem* calls (0/1 = all)          */
    uint32_t event_sample;        /* 1 in N events; 0/1 = all (hot path)    */
    uint32_t sample_shift;        /* log2(event_sample), 0 = no sampling    */
    uint32_t capture_payloads;    /* DANGER: log payload prefixes           */
    uint32_t writer_enabled;      /* test knob: 0 => no writer thread       */
    uint32_t reserved;
    int      sink_fd;             /* -1 when no sink                        */
    uint32_t sink_owned;          /* 1 if fd opened by us                   */
    uint32_t sink_o_nonblock;     /* 1 if we put the fd in O_NONBLOCK       */
    uint32_t sink_o_append;       /* 1 if pre-existing fd already O_APPEND  */
    uint32_t writer_batch;
    int      writer_prio;
    int      self_index;          /* our load-map index, -1 if unknown      */
    uint32_t sink_is_stdout;
};

struct pgw_state {
    uint32_t init_state;
    uint32_t recording;
    uint32_t fork_disabled;
    uint32_t writer_up;
    uint32_t sink_broken;
    uint32_t writer_stop;   /* set at destructor: writer drains then exits */
    _Alignas(PGW_CACHELINE) uint64_t counter_attempted;
    _Alignas(PGW_CACHELINE) uint64_t counter_enqueued;
    _Alignas(PGW_CACHELINE) uint64_t counter_written;
    _Alignas(PGW_CACHELINE) uint64_t counter_lost;
    _Alignas(PGW_CACHELINE) uint64_t counter_write_errors;
    _Alignas(PGW_CACHELINE) uint64_t counter_stalled;
    _Alignas(PGW_CACHELINE) uint64_t counter_recursion;
    _Alignas(PGW_CACHELINE) uint64_t counter_fallback;
    _Alignas(PGW_CACHELINE) uint64_t counter_resolve_fail;
    _Alignas(PGW_CACHELINE) uint64_t counter_alloc_fail;
    _Alignas(PGW_CACHELINE) uint64_t counter_fork_resets;
    _Alignas(PGW_CACHELINE) uint64_t counter_sampled_out;
    _Alignas(PGW_CACHELINE) uint64_t counter_chain_self;
    uint64_t tsc_base;
    uint64_t mono_base_ns;
    double   ns_per_tick;
};

extern struct pgw_config g_cfg;
extern struct pgw_state g_state;
extern struct pgw_ring g_ring;

/* Resolved downstream targets, indexed by symbol id - 1.  Published once
 * during init, re-probed by selftest, read lock-free afterwards. */
extern uintptr_t g_next[];
extern uint8_t g_next_kind[];     /* 0 unresolved, 1 real, 2 self */

/* ------------------------------------------------------------------ */
/* TLS                                                                 */
/* ------------------------------------------------------------------ */
extern __thread uint32_t t_depth;    /* capture re-entry guard            */
extern __thread uint32_t t_pid;      /* pid that owns this TLS block      */
extern __thread uint64_t t_mem_ctr;  /* mem* sampling counter             */

static inline int pgw_mem_enabled(void)
{
    return g_cfg.mem_hooks != 0;
}

/* ------------------------------------------------------------------ */
/* Raw syscalls (never route through libc or our own hooks)            */
/* ------------------------------------------------------------------ */
static inline long pgw_syscall0(long n)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    __asm__ volatile("syscall" : "=a"(r) : "a"(n) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8) : "memory");
#endif
    return r;
}

static inline long pgw_syscall1(long n, long a1)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8), "r"(x0) : "memory");
#endif
    return r;
}

static inline long pgw_syscall2(long n, long a1, long a2)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8), "r"(x0), "r"(x1) : "memory");
#endif
    return r;
}

static inline long pgw_syscall3(long n, long a1, long a2, long a3)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8), "r"(x0), "r"(x1), "r"(x2) : "memory");
#endif
    return r;
}

static inline long pgw_syscall4(long n, long a1, long a2, long a3, long a4)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    register long r10 __asm__("r10") = a4;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3) : "memory");
#endif
    return r;
}

static inline long pgw_syscall5(long n, long a1, long a2, long a3, long a4, long a5)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4) : "memory");
#endif
    return r;
}

static inline long pgw_syscall6(long n, long a1, long a2, long a3, long a4, long a5, long a6)
{
    long r;
#if defined(PGW_ARCH_X86_64)
    register long r10 __asm__("r10") = a4;
    register long r8 __asm__("r8") = a5;
    register long r9 __asm__("r9") = a6;
    __asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
#else
    register long x8 __asm__("x8") = n;
    register long x0 __asm__("x0") = a1;
    register long x1 __asm__("x1") = a2;
    register long x2 __asm__("x2") = a3;
    register long x3 __asm__("x3") = a4;
    register long x4 __asm__("x4") = a5;
    register long x5 __asm__("x5") = a6;
    __asm__ volatile("svc 0" : "=r"(r) : "r"(x8), "r"(x0), "r"(x1), "r"(x2), "r"(x3), "r"(x4), "r"(x5) : "memory");
#endif
    return r;
}

/* ------------------------------------------------------------------ */
/* Hooks used across TUs, all async-signal-safe                        */
/* ------------------------------------------------------------------ */
void  *pgw_memcpy(void *d, const void *s, size_t n);
void  *pgw_memset(void *d, int c, size_t n);
size_t pgw_strlen(const char *s);
void   pgw_copy_str(char *dst, const char *src, size_t cap);
size_t pgw_copy_raw(void *dst, const void *src, size_t n);
int    pgw_streq(const char *a, const char *b);
unsigned pgw_parse_u32(const char *s, unsigned dflt, int *ok);
long long pgw_parse_i64(const char *s, long long dflt, int *ok);
int    pgw_valid_ptr(const void *p);

/* ------------------------------------------------------------------ */
/* Time: TSC-scaled ticks, no libc calls                               */
/* ------------------------------------------------------------------ */
static inline uint64_t pgw_ticks(void)
{
#if defined(PGW_ARCH_X86_64)
    uint32_t lo, hi;
    __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
#else
    uint64_t v;
    __asm__ volatile("isb; mrs %0, cntvct_el0" : "=r"(v));
    return v;
#endif
}

static inline uint64_t pgw_ticks_to_ns(uint64_t t)
{
    return (uint64_t)((double)t * g_state.ns_per_tick);
}

/* ------------------------------------------------------------------ */
/* Fast-path frame: inlined into every generated wrapper               */
/* ------------------------------------------------------------------ */
struct pgw_frame {
    uint64_t t0;
    uint64_t call_id;
    uint64_t parent_id;
    uint32_t tid;
    uint32_t pid;
    uint32_t depth;
    uint32_t guard;   /* PGW_SF_GUARD for this call */
};

extern __thread uint64_t t_call_id;
extern __thread uint64_t t_open_id;
/* Per-thread stack of audited symbol ids, used to detect a downstream hook
 * that re-enters the same interposer through its own PLT. */
extern __thread uint16_t t_sym_stack[PGW_MAX_NEST];

/* Result bits for pgw_frame_enter(). */
#define PGW_FR_AUDIT 1u   /* record this call                            */
#define PGW_FR_GUARD 2u   /* same symbol already active: bounded re-entry */
#define PGW_FR_LIMIT 4u   /* nesting limit: fall back instead of forwarding */

/* Read by every wrapper right after frame_enter(). */
static inline int pgw_guard_now(const struct pgw_frame *f)
{
    return f->guard;
}

static inline uint32_t pgw_gettid(void)
{
    return (uint32_t)pgw_syscall0(PGW_NR_GETTID);
}

/* Deterministic per-thread 1-in-2^shift event sampling.  Returns 1 when
 * this call should be recorded.  Sampling never drops an event silently
 * that the operator asked for: the status API exposes the counter. */
static inline int pgw_event_sampled(void)
{
    uint32_t shift = g_cfg.sample_shift;
    if (!shift)
        return 1;
    extern __thread uint64_t t_sample_ctr;
    return ((++t_sample_ctr) & ((1ull << shift) - 1)) == 0;
}

static inline int pgw_frame_enter(struct pgw_frame *f, uint16_t sym_id)
{
    uint32_t d = t_depth;

    /* Always initialise the frame: the caller calls frame_leave()
     * unconditionally, including on the guard path. */
    f->depth = d;
    f->call_id = 0;
    f->parent_id = t_open_id;
    f->t0 = 0;
    f->tid = 0;
    f->pid = 0;

    f->guard = 0;
    if (PGW_UNLIKELY(d >= PGW_MAX_NEST)) {
        /* Deepest allowed nesting exceeded: do not forward at all (a
         * downstream resolver may itself re-enter), use the raw fallback. */
        __atomic_add_fetch(&g_state.counter_recursion, 1, __ATOMIC_RELAXED);
        f->guard = 1;
        return PGW_FR_GUARD | PGW_FR_AUDIT | PGW_FR_LIMIT;
    }
    /* A downstream interposer that forwards by calling the libc symbol *by
     * name* re-enters us through its PLT forever.  Detect the same symbol
     * already active on this thread: the call itself proceeds (its `next`
     * is the downstream hook, so the chain is not truncated), but it is
     * not audited and is marked guarded, so the writer can say the chain
     * looped.  Distinct symbols in a legitimate nested call (openat ->
     * malloc -> write) are unaffected. */
    for (uint32_t i = 0; i < d; i++) {
        if (PGW_UNLIKELY(t_sym_stack[i] == sym_id)) {
            __atomic_add_fetch(&g_state.counter_recursion, 1,
                               __ATOMIC_RELAXED);
            f->guard = 1;
            f->t0 = pgw_ticks();
            f->tid = pgw_gettid();
            f->pid = (uint32_t)pgw_syscall0(PGW_NR_GETPID);
            f->call_id = ++t_call_id;
            t_sym_stack[d] = sym_id;
            t_depth = d + 1;
            /* Audit the observation (guarded=true) but do not forward: the
             * next hop in the chain is the caller itself.  PGW_FR_LIMIT
             * makes the wrapper take the bounded raw-syscall path. */
            return PGW_FR_GUARD | PGW_FR_AUDIT | PGW_FR_LIMIT;
        }
    }
    f->t0 = pgw_ticks();
    f->tid = pgw_gettid();
    f->pid = (uint32_t)pgw_syscall0(PGW_NR_GETPID);
    f->call_id = ++t_call_id;
    f->parent_id = t_open_id;
    t_sym_stack[d] = sym_id;
    t_depth = d + 1;
    t_open_id = f->call_id;
    if (!__atomic_load_n(&g_state.recording, __ATOMIC_RELAXED))
        return 0;
    if (!pgw_event_sampled()) {
        __atomic_add_fetch(&g_state.counter_sampled_out, 1, __ATOMIC_RELAXED);
        return 0;
    }
    return PGW_FR_AUDIT;
}

static inline void pgw_frame_leave(struct pgw_frame *f)
{
    t_depth = f->depth;
    t_open_id = f->parent_id;
}

void pgw_capture(struct pgw_slot *s, uint16_t sym_id, long ret, int err,
                 const uint64_t args[4], const void *cap_p, size_t cap_n,
                 int sep);
void pgw_emit(const struct pgw_frame *f, struct pgw_slot *s);
int  pgw_mem_sample(void);
void *pgw_next_load(uint16_t sym_id);
void  pgw_resolver_bind(void *dlsym_p, void *dlvsym_p);
void  pgw_refresh_tls(void);
int   pgw_writer_pending_init(void);
long pgw_no_fallback(uint16_t sym_id);
long pgw_fb_dispatch(uint16_t sym_id, long a1, long a2, long a3, long a4,
                     long a5, long a6);

/* Fork handling called from the fork/vfork wrappers and atfork handler. */
void pgw_child_after_fork(void);

/* ------------------------------------------------------------------ */
/* Ring                                                                */
/* ------------------------------------------------------------------ */
int  pgw_ring_init(uint32_t mb);
void pgw_ring_destroy(void);
int  pgw_ring_push(const struct pgw_slot *in);
int  pgw_ring_pop(struct pgw_slot *out);
void pgw_ring_wake(void);
void pgw_ring_wait(uint32_t ms);
void pgw_ring_reset_after_fork(void);
uint64_t pgw_ring_dropped(void);

/* ------------------------------------------------------------------ */
/* Init / writer / lifecycle                                           */
/* ------------------------------------------------------------------ */
int  pgw_init(void);                       /* 1 = ready, 0 = pass-through */
void pgw_writer_main(void);
void pgw_writer_flush(void);
void pgw_writer_drain_ring(void);
void pgw_writer_forget_pending(void);
void pgw_atfork_prepare(void);
void pgw_atfork_parent(void);
void pgw_atfork_child(void);
void pgw_refresh_timebase(void);

/* Resolver (resolve.c). */
void pgw_resolve_all(void);
int  pgw_resolve_selftest(void);
const char *pgw_loader_chain(void);

#endif /* PGW_INTERNAL_H */
