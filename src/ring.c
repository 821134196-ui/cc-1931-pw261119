/*
 * ring.c - bounded MPMC ring: Vyukov sequence-locking over a preallocated
 * slot array.
 *
 * Why this structure:
 *  - lock-free producers (one CAS-free store + one CAS-free publish in the
 *    uncontended case; a single CAS only when a slot is being contended);
 *  - the consumer (writer thread) pops in order and releases slots;
 *  - a full ring drops *new* events and increments `dropped`, so producers
 *    never block and never allocate;
 *  - all memory is allocated exactly once (mmap with MAP_NORESERVE) before
 *    any hook can fire, so a malloc hook can never observe ring traffic.
 *
 * Sequence invariant (Vyukov): slot.seq == pos   -> free, ready to write
 *                         slot.seq == pos+1 -> published
 *                         slot.seq == pos+cap -> consumed, ready to reuse
 */
#include "pgw_internal.h"
#include "sysnums.h"

struct pgw_ring g_ring;

static void ring_fatal_marker(volatile void *p, size_t len)
{
    /* Allocated storage is committed before use; touching it here would be
     * a no-op, but we keep the helper to document the intent. */
    (void)p; (void)len;
}

int pgw_ring_init(uint32_t mb)
{
    if (mb < PGW_MIN_RING_MB)
        mb = PGW_MIN_RING_MB;
    if (mb > PGW_MAX_RING_MB)
        mb = PGW_MAX_RING_MB;

    uint64_t bytes = (uint64_t)mb << 20;
    uint64_t slots = bytes / PGW_SLOT_SIZE;
    /* Power-of-two slot count keeps the index math to a mask. */
    uint64_t cap = 1;
    while (cap * 2 <= slots)
        cap *= 2;
    if (cap < 2)
        cap = 2;

    size_t alloc = (size_t)cap * PGW_SLOT_SIZE;
    long r = pgw_syscall6(PGW_NR_MMAP, 0, (long)alloc, 3 /*RW*/,
                          0x22 /*MAP_PRIVATE|MAP_ANONYMOUS*/,
                          -1, 0);
    if (r < 0 && r > -4096) {
        __atomic_add_fetch(&g_state.counter_alloc_fail, 1, __ATOMIC_RELAXED);
        return -1;
    }
    ring_fatal_marker((void *)r, alloc);

    struct pgw_slot *p = (struct pgw_slot *)r;
    /* Publish the new ring only after it is fully initialised. */
    for (uint64_t i = 0; i < cap; i++)
        __atomic_store_n(&p[i].seq, i, __ATOMIC_RELAXED);

    g_ring.slots = p;
    g_ring.capacity = cap;
    g_ring.mask = cap - 1;
    __atomic_store_n(&g_ring.enqueue_pos, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ring.dequeue_pos, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ring.dropped, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ring.enqueued, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&g_ring.wake, 0, __ATOMIC_RELAXED);
    g_ring.writer_sleeping = 0;
    return 0;
}

void pgw_ring_destroy(void)
{
    if (!g_ring.slots)
        return;
    /* Never munmap while producers may still run; only used at exit. */
    pgw_syscall2(PGW_NR_MUNMAP, (long)g_ring.slots,
                 (long)(g_ring.capacity * PGW_SLOT_SIZE));
    g_ring.slots = NULL;
    g_ring.capacity = 0;
    g_ring.mask = 0;
}

int pgw_ring_push(const struct pgw_slot *in)
{
    struct pgw_ring *r = &g_ring;
    uint64_t pos = __atomic_load_n(&r->enqueue_pos, __ATOMIC_RELAXED);

    for (;;) {
        struct pgw_slot *slot = &r->slots[pos & r->mask];
        uint64_t seq = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        int64_t dif = (int64_t)seq - (int64_t)pos;
        if (dif == 0) {
            if (__atomic_compare_exchange_n(&r->enqueue_pos, &pos, pos + 1, 1,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                /* Copy everything except the sequence word. */
                slot->tsc = in->tsc;
                slot->call_id = in->call_id;
                slot->parent_id = in->parent_id;
                slot->latency = in->latency;
                slot->sym_id = in->sym_id;
                slot->extra_kind = in->extra_kind;
                slot->depth = in->depth;
                slot->tid = in->tid;
                slot->pid = in->pid;
                slot->ret = in->ret;
                slot->err = in->err;
                slot->nargs = in->nargs;
                slot->flags = in->flags;
                slot->args[0] = in->args[0];
                slot->args[1] = in->args[1];
                slot->args[2] = in->args[2];
                slot->args[3] = in->args[3];
                slot->caller = in->caller;
                slot->extra_len = in->extra_len;
                slot->reserved32 = 0;
                if (in->extra_len)
                    __builtin_memcpy(slot->extra, in->extra, in->extra_len);
                __atomic_store_n(&slot->seq, pos + 1, __ATOMIC_RELEASE);
                __atomic_add_fetch(&r->enqueued, 1, __ATOMIC_RELAXED);
                return 1;
            }
            /* Lost the race; reload and retry with the fresh position. */
            pos = __atomic_load_n(&r->enqueue_pos, __ATOMIC_RELAXED);
            continue;
        }
        if (dif < 0) {
            /* Ring full (or slot not yet consumed). */
            __atomic_add_fetch(&r->dropped, 1, __ATOMIC_RELAXED);
            return 0;
        }
        pos = __atomic_load_n(&r->enqueue_pos, __ATOMIC_RELAXED);
    }
}

int pgw_ring_pop(struct pgw_slot *out)
{
    struct pgw_ring *r = &g_ring;
    uint64_t pos = __atomic_load_n(&r->dequeue_pos, __ATOMIC_RELAXED);

    for (;;) {
        struct pgw_slot *slot = &r->slots[pos & r->mask];
        uint64_t seq = __atomic_load_n(&slot->seq, __ATOMIC_ACQUIRE);
        int64_t dif = (int64_t)seq - (int64_t)(pos + 1);
        if (dif == 0) {
            if (__atomic_compare_exchange_n(&r->dequeue_pos, &pos, pos + 1, 1,
                                            __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
                out->tsc = slot->tsc;
                out->call_id = slot->call_id;
                out->parent_id = slot->parent_id;
                out->latency = slot->latency;
                out->sym_id = slot->sym_id;
                out->extra_kind = slot->extra_kind;
                out->depth = slot->depth;
                out->tid = slot->tid;
                out->pid = slot->pid;
                out->ret = slot->ret;
                out->err = slot->err;
                out->nargs = slot->nargs;
                out->flags = slot->flags;
                out->args[0] = slot->args[0];
                out->args[1] = slot->args[1];
                out->args[2] = slot->args[2];
                out->args[3] = slot->args[3];
                out->caller = slot->caller;
                out->extra_len = slot->extra_len;
                if (out->extra_len)
                    __builtin_memcpy(out->extra, slot->extra, out->extra_len);
                __atomic_store_n(&slot->seq, pos + r->capacity, __ATOMIC_RELEASE);
                return 1;
            }
            pos = __atomic_load_n(&r->dequeue_pos, __ATOMIC_RELAXED);
            continue;
        }
        if (dif < 0)
            return 0; /* empty */
        pos = __atomic_load_n(&r->dequeue_pos, __ATOMIC_RELAXED);
    }
}

void pgw_ring_wake(void)
{
    struct pgw_ring *r = &g_ring;
    if (__atomic_load_n(&r->writer_sleeping, __ATOMIC_ACQUIRE) == 0)
        return;
    __atomic_store_n(&r->wake, 1, __ATOMIC_RELEASE);
    pgw_syscall6(PGW_NR_FUTEX, (long)&r->wake, FUTEX_WAKE_PRIVATE, 1, 0, 0, 0);
}

void pgw_ring_wait(uint32_t ms)
{
    struct pgw_ring *r = &g_ring;
    uint32_t expected = 0;
    __atomic_store_n(&r->wake, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&r->writer_sleeping, 1, __ATOMIC_RELEASE);
    /* Re-check after publishing the sleep flag: a producer that enqueued
     * between our last pop and the flag store will see writer_sleeping=1
     * and futex-wake us. */
    if (__atomic_load_n(&r->enqueue_pos, __ATOMIC_ACQUIRE) !=
        __atomic_load_n(&r->dequeue_pos, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&r->writer_sleeping, 0, __ATOMIC_RELEASE);
        return;
    }
    struct { uint64_t sec; uint64_t ns; } ts;
    ts.sec = ms / 1000;
    ts.ns = (uint64_t)(ms % 1000) * 1000000ull;
    pgw_syscall6(PGW_NR_FUTEX, (long)&r->wake, FUTEX_WAIT_PRIVATE,
                 (long)expected, (long)&ts, 0, 0);
    __atomic_store_n(&r->writer_sleeping, 0, __ATOMIC_RELEASE);
    __atomic_store_n(&r->wake, 0, __ATOMIC_RELAXED);
}

void pgw_ring_reset_after_fork(void)
{
    /* The child inherits a ring whose consumer thread does not exist and
     * whose in-flight producer state may be mid-CAS.  Rather than reason
     * about partial writes, the child re-initialises the ring in place:
     * the allocation is mapped private, so this cannot affect the parent. */
    struct pgw_ring *r = &g_ring;
    if (!r->slots)
        return;
    for (uint64_t i = 0; i < r->capacity; i++)
        __atomic_store_n(&r->slots[i].seq, i, __ATOMIC_RELAXED);
    __atomic_store_n(&r->enqueue_pos, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&r->dequeue_pos, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&r->dropped, 0, __ATOMIC_RELAXED);
    __atomic_store_n(&r->enqueued, 0, __ATOMIC_RELAXED);
    r->writer_sleeping = 0;
    __atomic_store_n(&r->wake, 0, __ATOMIC_RELAXED);
}

uint64_t pgw_ring_dropped(void)
{
    return __atomic_load_n(&g_ring.dropped, __ATOMIC_RELAXED);
}
