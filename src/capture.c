/*
 * capture.c - producer side of the audit path.
 *
 * Called from generated wrappers after the downstream call returned.  Must
 * be async-signal-safe and allocation-free: it only fills a stack slot and
 * pushes it into the ring.  All pointer arguments come from the application
 * and are treated as hostile: they are checked with pgw_valid_ptr() before
 * the first byte is read, and every read is bounded by the slot payload.
 */
#include "pgw_internal.h"

__thread uint32_t t_depth;
__thread uint32_t t_pid;
__thread uint64_t t_mem_ctr;
__thread uint64_t t_call_id;
__thread uint64_t t_open_id;
__thread uint16_t t_sym_stack[PGW_MAX_NEST];
__thread uint64_t t_sample_ctr;

int pgw_valid_ptr(const void *p)
{
    uintptr_t v = (uintptr_t)p;
    return v >= 0x10000u;
}

/* mem* hooks are opt-in and can be sampled (PGW_AUDIT_MEM_SAMPLE). */
int pgw_mem_sample(void)
{
    if (!PGW_LIKELY(g_cfg.mem_hooks))
        return 0;
    uint32_t n = g_cfg.mem_sample;
    if (n <= 1)
        return 1;
    uint64_t c = ++t_mem_ctr;
    return (c % n) == 0;
}

long pgw_no_fallback(uint16_t id)
{
    (void)id;
    __atomic_add_fetch(&g_state.counter_fallback, 1, __ATOMIC_RELAXED);
    return -ENOSYS;
}

/* Copy a NUL-terminated path into dst[0..cap), always terminated.  Returns
 * the length, or cap-1 and sets *trunc when the source was longer. */
static unsigned copy_path(char *dst, const void *src, unsigned cap, int *trunc)
{
    if (cap == 0)
        return 0;
    if (!pgw_valid_ptr(src)) {
        pgw_copy_str(dst, "<invalid>", cap);
        *trunc = 1;
        return (unsigned)pgw_strlen(dst);
    }
    const char *s = (const char *)src;
    unsigned i = 0;
    for (; i + 1 < cap; i++) {
        char c = s[i];
        dst[i] = c;
        if (c == '\0')
            return i;
    }
    dst[cap - 1] = '\0';
    *trunc = 1;
    return cap - 1;
}

/* Which argument slot holds the primary path for a given renderer. */
static int path_arg(uint8_t render)
{
    switch (render) {
    case PGW_R_DIRFD_PATH:
    case PGW_R_DIRFD_PATH2:
        return 1;
    case PGW_R_PATH2:
        return 0;
    default:
        return 0;
    }
}

static unsigned capture_extra(uint8_t render, const uint64_t args[4],
                              const void *cap_p, size_t cap_n, int sep,
                              uint8_t *kind, void *extra, uint32_t *sflags)
{
    char *e = (char *)extra;
    int trunc = 0;
    unsigned n;

    switch (render) {
    case PGW_R_PATH:
    case PGW_R_PATH_FLAGS:
    case PGW_R_PATH_ID:
    case PGW_R_STAT_PATH:
    case PGW_R_PATH_BUF:
    case PGW_R_DIRFD_PATH:
    case PGW_R_DIRFD_PATH2: {
        int ai = (render == PGW_R_DIRFD_PATH2) ? (sep ? 3 : 2)
                                              : path_arg(render);
        n = copy_path(e, (const void *)(uintptr_t)args[ai], PGW_MAX_PATH,
                      &trunc);
        if (trunc)
            *sflags |= PGW_SF_TRUNCATED;
        if (render == PGW_R_DIRFD_PATH2) {
            /* renderer only reads the path; the second path is appended. */
            unsigned m = copy_path(e + n + 1,
                                   (const void *)(uintptr_t)args[sep ? 2 : 3],
                                   PGW_MAX_PATH - (n + 1), &trunc);
            if (trunc)
                *sflags |= PGW_SF_TRUNCATED;
            (void)m;
            *kind = PGW_X_PATH2;
            return n + 1 + (unsigned)pgw_strlen(e + n + 1) + 1;
        }
        if (cap_p && g_cfg.capture_payloads) {
            /* layout: u8 plen | path | u8 clen | payload */
            size_t take = cap_n < PGW_MAX_CAPTURE ? cap_n : PGW_MAX_CAPTURE;
            if (!pgw_valid_ptr(cap_p))
                take = 0;
            if (1 + (size_t)n + 1 + take > PGW_SLOT_EXTRA) {
                take = PGW_SLOT_EXTRA > (1 + (size_t)n + 1)
                     ? PGW_SLOT_EXTRA - 1 - (size_t)n - 1 : 0;
            }
            char *tmp = e; /* shift path right by one byte for the length */
            if (n + 2u > PGW_SLOT_EXTRA) {
                n = PGW_SLOT_EXTRA - 2u;
                *sflags |= PGW_SF_TRUNCATED;
            }
            for (unsigned i = n + 1; i-- > 0;)
                tmp[i + 1] = tmp[i];
            tmp[0] = (char)n;
            tmp[1 + n] = (char)take;
            if (take)
                pgw_copy_raw(tmp + 1 + n + 1, cap_p, take);
            *kind = PGW_X_PATH_CAP;
            return 1 + (unsigned)n + 1 + (unsigned)take;
        }
        *kind = PGW_X_PATH;
        return n + 1;
    }
    case PGW_R_PATH2: {
        unsigned n1 = copy_path(e, (const void *)(uintptr_t)args[0],
                                PGW_PATH2_HALF, &trunc);
        if (trunc)
            *sflags |= PGW_SF_TRUNCATED;
        trunc = 0;
        unsigned n2 = copy_path(e + PGW_PATH2_HALF,
                                (const void *)(uintptr_t)args[1],
                                PGW_PATH2_HALF, &trunc);
        if (trunc)
            *sflags |= PGW_SF_TRUNCATED;
        *kind = PGW_X_PATH2;
        return PGW_PATH2_HALF + n2 + 1;
        (void)n1;
    }
    case PGW_R_SOCKADDR: {
        const void *sa = (const void *)(uintptr_t)args[2];
        size_t len = (size_t)args[1];
        if (len > PGW_MAX_SOCKADDR) {
            len = PGW_MAX_SOCKADDR;
            *sflags |= PGW_SF_TRUNCATED;
        }
        if (!pgw_valid_ptr(sa) || len == 0)
            return 0;
        pgw_copy_raw(e, sa, len);
        *kind = PGW_X_SOCKADDR;
        return (unsigned)len;
    }
    case PGW_R_MEM:
    default:
        if (!cap_p || !g_cfg.capture_payloads || !pgw_valid_ptr(cap_p))
            return 0;
        {
            size_t take = cap_n < PGW_MAX_CAPTURE ? cap_n : PGW_MAX_CAPTURE;
            if (take < PGW_MAX_CAPTURE)
                *sflags |= PGW_SF_TRUNCATED;
            *kind = PGW_X_CAPTURE;
            pgw_copy_raw(e, cap_p, take);
            return (unsigned)take;
        }
    }
}

/* First half: copy paths/payloads into the stack slot and tag it.  Split
 * from pgw_emit so the completion timestamp is taken after the copy, not
 * before it. */
void pgw_capture(struct pgw_slot *s, uint16_t sym_id, long ret, int err,
                 const uint64_t args[4], const void *cap_p, size_t cap_n,
                 int sep)
{
    const struct pgw_sym *sym = &g_symbols[sym_id - 1];
    uint32_t flags = 0;

    __atomic_add_fetch(&g_state.counter_attempted, 1, __ATOMIC_RELAXED);

    s->seq = 0;
    s->tsc = 0;
    s->ret = ret;
    s->caller = 0;
    s->args[0] = args[0];
    s->args[1] = args[1];
    s->args[2] = args[2];
    s->args[3] = args[3];
    s->seq_no = 0;
    s->call_id = 0;
    s->parent_id = 0;
    s->latency = 0;
    s->err = err;
    s->sym_id = sym_id;
    s->tid = 0;
    s->pid = 0;
    s->extra_kind = PGW_X_NONE;
    s->depth = 0;
    s->nargs = sym->nargs;
    s->flags = 0;
    s->extra_len = 0;
    s->reserved32 = 0;
    s->reserved8[0] = 0;
    s->reserved8[1] = 0;

    if (sym->flags & PGW_SYM_F_MEM)
        flags |= PGW_SF_MEM;
    if (__atomic_load_n(&g_next_kind[sym_id], __ATOMIC_RELAXED) == 0)
        flags |= PGW_SF_FALLBACK;

    uint8_t kind = PGW_X_NONE;
    unsigned elen = capture_extra(sym->render, args, cap_p, cap_n, sep, &kind,
                                  s->extra, &flags);
    if (elen > PGW_SLOT_EXTRA)
        elen = PGW_SLOT_EXTRA;
    s->extra_kind = kind;
    s->extra_len = (uint16_t)elen;
    s->flags = (uint16_t)flags;
}

/* Second half: stamp completion metadata and publish. */
void pgw_emit(const struct pgw_frame *f, struct pgw_slot *s)
{
    uint64_t now = pgw_ticks();
    s->tsc = f->t0;
    s->call_id = f->call_id;
    s->parent_id = f->parent_id;
    s->tid = f->tid;
    s->pid = f->pid;
    s->depth = (uint8_t)f->depth;
    /* Carry the chain-reentry marker into the slot flags so the writer can
     * annotate the event (the flag is not known until emit time). */
    if (f->guard)
        s->flags |= PGW_SF_GUARD;
    s->latency = (uint32_t)(now >= f->t0 ? now - f->t0 : 0);

    if (pgw_ring_push(s))
        __atomic_add_fetch(&g_state.counter_enqueued, 1, __ATOMIC_RELAXED);

    /* Wake the writer at most every 32 events; it also has a timeout. */
    static __thread uint32_t wake_tick;
    if (((++wake_tick) & 31u) == 0)
        pgw_ring_wake();
}
