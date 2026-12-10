/*
 * writer.c - the single consumer of the ring.
 *
 * Runs on a dedicated thread.  Renders one JSON object per event plus a
 * "gap" object whenever it detects that events were lost (ring full, or a
 * producer thread's call-id sequence skipped).  Never allocates after
 * startup and never calls an interposed function:
 *   - number/string formatting is local (ob_putu & friends);
 *   - the sink is written with pgw_syscall2(SYS_write, ...);
 *   - time comes from clock_gettime(CLOCK_REALTIME) via raw syscall, and
 *     monotonic ordering from the producer-side TSC captured at entry.
 *
 * Backpressure: if the sink is a pipe/socket (EAGAIN) the current batch is
 * kept and retried; if the sink stays blocked for more than
 * PGW_AUDIT_STALL_MS, the writer drops *its own pending* batch (never the
 * application's ring) and records "output_stalled".  The application's
 * request path is therefore never blocked by a slow log consumer.
 */
#include "pgw_internal.h"

#define WRITER_BUF 65536u
#define WRITER_PENDING_MAX (1u << 20)
#define THREAD_TRACK 128u

struct tid_seq {
    uint32_t tid;
    uint64_t last_id;
};

static struct tid_seq g_tids[THREAD_TRACK];
static uint32_t g_tid_count;

static const char *render_name(uint8_t r)
{
    switch (r) {
    case PGW_R_NONE: return "none";
    case PGW_R_FD: return "fd";
    case PGW_R_FD_LEN: return "fd_len";
    case PGW_R_FD_OFF: return "fd_off";
    case PGW_R_FD_FLAGS: return "fd_flags";
    case PGW_R_FD2: return "fd2";
    case PGW_R_FD_ID: return "fd_id";
    case PGW_R_PATH: return "path";
    case PGW_R_PATH_FLAGS: return "path_flags";
    case PGW_R_PATH_ID: return "path_id";
    case PGW_R_DIRFD_PATH: return "dirfd_path";
    case PGW_R_DIRFD_PATH2: return "dirfd_path2";
    case PGW_R_PATH2: return "path2";
    case PGW_R_PATH_BUF: return "path_buf";
    case PGW_R_STAT_PATH: return "stat_path";
    case PGW_R_STAT_FD: return "stat_fd";
    case PGW_R_SOCK2: return "sock2";
    case PGW_R_SOCKADDR: return "sockaddr";
    case PGW_R_SOCK_OPT: return "sock_opt";
    case PGW_R_IOV: return "iov";
    case PGW_R_PREADV: return "preadv";
    case PGW_R_MEM: return "mem";
    case PGW_R_PROC: return "proc";
    case PGW_R_MISC: return "misc";
    default: return "?";
    }
}

/* ---- tiny formatter ---------------------------------------------------- */
struct obuf {
    char *p;
    size_t len;
    size_t cap;
};

static void ob_putc(struct obuf *b, char c)
{
    if (b->len < b->cap)
        b->p[b->len++] = c;
}

static void ob_puts(struct obuf *b, const char *s)
{
    while (*s)
        ob_putc(b, *s++);
}

static void ob_putu(struct obuf *b, uint64_t v)
{
    char tmp[24];
    int i = 0;
    if (v == 0) {
        ob_putc(b, '0');
        return;
    }
    while (v && i < (int)sizeof(tmp)) {
        tmp[i++] = (char)('0' + (v % 10));
        v /= 10;
    }
    while (i-- > 0)
        ob_putc(b, tmp[i]);
}

static void ob_puti(struct obuf *b, int64_t v)
{
    if (v < 0) {
        ob_putc(b, '-');
        ob_putu(b, (uint64_t)(-(v + 1)) + 1);
    } else {
        ob_putu(b, (uint64_t)v);
    }
}

static void ob_puthex(struct obuf *b, uint64_t v, int min_digits)
{
    static const char hx[] = "0123456789abcdef";
    char tmp[16];
    int i = 0;
    do {
        tmp[i++] = hx[v & 0xf];
        v >>= 4;
    } while (v);
    while (i < min_digits)
        tmp[i++] = '0';
    while (i-- > 0)
        ob_putc(b, tmp[i]);
}

static void ob_put_json_str(struct obuf *b, const char *s, size_t max)
{
    ob_putc(b, '"');
    for (size_t i = 0; i < max && s[i]; i++) {
        unsigned char c = (unsigned char)s[i];
        switch (c) {
        case '"': ob_puts(b, "\\\""); break;
        case '\\': ob_puts(b, "\\\\"); break;
        case '\n': ob_puts(b, "\\n"); break;
        case '\r': ob_puts(b, "\\r"); break;
        case '\t': ob_puts(b, "\\t"); break;
        default:
            if (c < 0x20) {
                ob_puts(b, "\\u00");
                ob_puthex(b, c, 2);
            } else {
                ob_putc(b, (char)c);
            }
        }
    }
    ob_putc(b, '"');
}

static void ob_put_uuidish(struct obuf *b, uint64_t id)
{
    /* Compact deterministic id: 16 hex digits. */
    ob_putc(b, '"');
    ob_puthex(b, id, 16);
    ob_putc(b, '"');
}

/* ---- timestamp --------------------------------------------------------- */
static uint64_t realtime_ns(void)
{
#if defined(PGW_ARCH_X86_64)
    struct { int64_t s; int64_t ns; } ts;
    pgw_syscall2(PGW_NR_CLOCK_GETTIME, 0 /*CLOCK_REALTIME*/, (long)&ts);
    uint64_t v = (uint64_t)ts.s * 1000000000ull + (uint64_t)ts.ns;
    return v;
#else
    struct { int64_t s; int64_t ns; } ts;
    pgw_syscall2(PGW_NR_CLOCK_GETTIME, 0, (long)&ts);
    return (uint64_t)ts.s * 1000000000ull + (uint64_t)ts.ns;
#endif
}

static void ob_put_ts(struct obuf *b, uint64_t rt_ns)
{
    uint64_t sec = rt_ns / 1000000000ull;
    uint64_t ns = rt_ns % 1000000000ull;
    ob_putu(b, sec);
    ob_putc(b, '.');
    /* 9-digit zero-padded fraction */
    char f[9];
    for (int i = 8; i >= 0; i--) {
        f[i] = (char)('0' + ns % 10);
        ns /= 10;
    }
    for (int i = 0; i < 9; i++)
        ob_putc(b, f[i]);
}

/* ---- sockaddr rendering ------------------------------------------------ */
static void ob_put_sockaddr(struct obuf *b, const unsigned char *sa,
                            unsigned len)
{
    if (len < 2) {
        ob_puts(b, "null");
        return;
    }
    unsigned family = sa[0] | (unsigned)sa[1] << 8;
    ob_puts(b, "{\"family\":");
    ob_putu(b, family);
    if (family == 2 /*AF_INET*/ && len >= 8) {
        ob_puts(b, ",\"port\":");
        ob_putu(b, ((unsigned)sa[2] << 8) | sa[3]);
        ob_puts(b, ",\"ip\":\"");
        for (int i = 4; i < 8; i++) {
            ob_putu(b, sa[i]);
            if (i != 7)
                ob_putc(b, '.');
        }
        ob_putc(b, '"');
    } else if (family == 10 /*AF_INET6*/ && len >= 24) {
        ob_puts(b, ",\"port\":");
        ob_putu(b, ((unsigned)sa[2] << 8) | sa[3]);
        ob_puts(b, ",\"ip6\":\"");
        for (int i = 0; i < 16; i += 2) {
            ob_puthex(b, (unsigned)(sa[8 + i] << 8 | sa[8 + i + 1]), 4);
            if (i != 14)
                ob_putc(b, ':');
        }
        ob_puts(b, "\"");
    } else if (family == 1 /*AF_UNIX*/ && len > 2) {
        ob_puts(b, ",\"path\":");
        ob_put_json_str(b, (const char *)(sa + 2), len - 2);
    }
    ob_putc(b, '}');
}

/* ---- rendering one event ---------------------------------------------- */
static void render_args(struct obuf *b, const struct pgw_slot *s,
                        const struct pgw_sym *sym)
{
    const uint64_t *a = s->args;
    const char *path = (const char *)s->extra;
    const unsigned char *sa = (const unsigned char *)s->extra;

    ob_puts(b, "\"args\":{");
    switch (sym->render) {
    case PGW_R_NONE:
        break;
    case PGW_R_FD:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        break;
    case PGW_R_FD_LEN:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"len\":"); ob_putu(b, a[1]);
        break;
    case PGW_R_FD_OFF:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"offset\":"); ob_puti(b, (int64_t)a[1]);
        ob_puts(b, ",\"arg2\":"); ob_puti(b, (int64_t)a[2]);
        break;
    case PGW_R_FD_FLAGS:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"arg\":"); ob_puti(b, (int64_t)a[1]);
        break;
    case PGW_R_FD2:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"fd2\":"); ob_puti(b, (int64_t)(int32_t)a[1]);
        break;
    case PGW_R_FD_ID:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"uid\":"); ob_putu(b, a[1]);
        ob_puts(b, ",\"gid\":"); ob_putu(b, a[2]);
        break;
    case PGW_R_PATH:
    case PGW_R_PATH_FLAGS:
    case PGW_R_PATH_ID:
    case PGW_R_STAT_PATH:
    case PGW_R_PATH_BUF:
    case PGW_R_DIRFD_PATH:
        if (sym->render == PGW_R_DIRFD_PATH) {
            ob_puts(b, "\"dirfd\":");
            ob_puti(b, (int64_t)(int32_t)a[0]);
            ob_puts(b, ",\"path\":");
        } else {
            ob_puts(b, "\"path\":");
        }
        if (s->extra_kind == PGW_X_PATH_CAP)
            ob_put_json_str(b, path + 1, PGW_MAX_PATH);
        else
            ob_put_json_str(b, path, PGW_MAX_PATH);
        if (sym->render == PGW_R_PATH_FLAGS) {
            ob_puts(b, ",\"flags\":"); ob_puthex(b, a[1], 1);
            ob_puts(b, ",\"mode\":"); ob_puthex(b, a[2], 1);
        } else if (sym->render == PGW_R_PATH_ID) {
            ob_puts(b, ",\"uid\":"); ob_putu(b, a[1]);
            ob_puts(b, ",\"gid\":"); ob_putu(b, a[2]);
        } else if (sym->render == PGW_R_PATH_BUF) {
            ob_puts(b, ",\"bufsiz\":"); ob_putu(b, a[1]);
        }
        break;
    case PGW_R_DIRFD_PATH2:
        ob_puts(b, "\"dirfd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"dirfd2\":"); ob_puti(b, (int64_t)(int32_t)a[1]);
        ob_puts(b, ",\"path\":");
        ob_put_json_str(b, path, PGW_MAX_PATH);
        ob_puts(b, ",\"path2\":");
        ob_put_json_str(b, path + (pgw_strlen(path) + 1), PGW_MAX_PATH);
        break;
    case PGW_R_PATH2:
        ob_puts(b, "\"path\":");
        ob_put_json_str(b, path, PGW_PATH2_HALF);
        ob_puts(b, ",\"path2\":");
        ob_put_json_str(b, path + PGW_PATH2_HALF, PGW_PATH2_HALF);
        break;
    case PGW_R_STAT_FD:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        break;
    case PGW_R_SOCK2:
        ob_puts(b, "\"domain\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"type\":"); ob_puti(b, (int64_t)(int32_t)a[1]);
        ob_puts(b, ",\"protocol\":"); ob_puti(b, (int64_t)(int32_t)a[2]);
        break;
    case PGW_R_SOCKADDR:
        if (s->extra_kind == PGW_X_SOCKADDR) {
            ob_puts(b, "\"fd\":");
            ob_puti(b, (int64_t)(int32_t)a[0]);
            ob_puts(b, ",\"sockaddr\":");
            ob_put_sockaddr(b, sa, s->extra_len);
        } else {
            ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        }
        break;
    case PGW_R_SOCK_OPT:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"level\":"); ob_puti(b, (int64_t)(int32_t)a[1]);
        ob_puts(b, ",\"optname\":"); ob_puti(b, (int64_t)(int32_t)a[2]);
        break;
    case PGW_R_IOV:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"iovcnt\":"); ob_putu(b, a[1]);
        break;
    case PGW_R_PREADV:
        ob_puts(b, "\"fd\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"offset\":"); ob_puti(b, (int64_t)a[1]);
        ob_puts(b, ",\"iovcnt\":"); ob_putu(b, a[2]);
        break;
    case PGW_R_MEM:
        ob_puts(b, "\"dst\":");
        ob_putc(b, '"'); ob_puthex(b, a[0], 1); ob_putc(b, '"');
        ob_puts(b, ",\"src\":");
        ob_putc(b, '"'); ob_puthex(b, a[1], 1); ob_putc(b, '"');
        ob_puts(b, ",\"n\":"); ob_putu(b, a[2]);
        break;
    case PGW_R_PROC:
        ob_puts(b, "\"pid\":"); ob_puti(b, (int64_t)(int32_t)a[0]);
        ob_puts(b, ",\"sig\":"); ob_puti(b, (int64_t)(int32_t)a[1]);
        break;
    case PGW_R_MISC:
    default:
        ob_puts(b, "\"a0\":"); ob_puti(b, (int64_t)a[0]);
        break;
    }
    if (s->extra_kind == PGW_X_CAPTURE) {
        ob_puts(b, ",\"capture_hex\":\"");
        for (unsigned i = 0; i < s->extra_len; i++)
            ob_puthex(b, s->extra[i], 2);
        ob_putc(b, '"');
    } else if (s->extra_kind == PGW_X_PATH_CAP) {
        /* layout (capture.c): u8 plen | path | u8 clen | payload */
        unsigned plen = s->extra[0];
        const char *pathp = (const char *)(s->extra + 1);
        unsigned clen = 0;
        size_t start = 1 + plen;
        if (start < s->extra_len)
            clen = s->extra[start];
        start++;
        if (start + clen > s->extra_len)
            clen = 0;
        ob_puts(b, ",\"path_copy\":");
        ob_put_json_str(b, pathp, plen);
        ob_puts(b, ",\"capture_hex\":\"");
        for (unsigned i = 0; i < clen; i++)
            ob_puthex(b, s->extra[start + i], 2);
        ob_putc(b, '"');
    }
    ob_putc(b, '}');
}

/* ---- per-thread gap tracking ------------------------------------------ */
static void track_seq(struct obuf *b, const struct pgw_slot *s,
                      uint64_t now_ns)
{
    if (s->call_id == 0)
        return;
    for (uint32_t i = 0; i < g_tid_count; i++) {
        if (g_tids[i].tid != s->tid)
            continue;
        uint64_t last = g_tids[i].last_id;
        if (s->call_id > last + 1) {
            uint64_t lost = s->call_id - last - 1;
            __atomic_add_fetch(&g_state.counter_lost, lost, __ATOMIC_RELAXED);
            ob_puts(b, "{\"ts\":");
            ob_put_ts(b, now_ns);
            ob_puts(b, ",\"event\":\"gap\",\"thread\":");
            ob_putu(b, s->tid);
            ob_puts(b, ",\"lost\":");
            ob_putu(b, lost);
            ob_puts(b, ",\"reason\":\"ring_full\"}\n");
        }
        g_tids[i].last_id = s->call_id;
        return;
    }
    if (g_tid_count < THREAD_TRACK) {
        g_tids[g_tid_count].tid = s->tid;
        g_tids[g_tid_count].last_id = s->call_id;
        g_tid_count++;
    }
}

static void render_event(struct obuf *b, const struct pgw_slot *s,
                         uint64_t now_ns)
{
    const struct pgw_sym *sym = &g_symbols[s->sym_id - 1];

    ob_putc(b, '{');
    ob_puts(b, "\"ts\":"); ob_put_ts(b, now_ns);
    ob_puts(b, ",\"event\":\"libc\"");
    ob_puts(b, ",\"fn\":\""); ob_puts(b, sym->name); ob_putc(b, '"');
    ob_puts(b, ",\"ver\":\""); ob_puts(b, sym->version); ob_putc(b, '"');
    ob_puts(b, ",\"render\":\""); ob_puts(b, render_name(sym->render));
    ob_putc(b, '"');
    ob_puts(b, ",\"pid\":"); ob_putu(b, s->pid);
    ob_puts(b, ",\"tid\":"); ob_putu(b, s->tid);
    ob_puts(b, ",\"call_id\":"); ob_put_uuidish(b, s->call_id);
    ob_puts(b, ",\"parent_id\":");
    if (s->parent_id)
        ob_put_uuidish(b, s->parent_id);
    else
        ob_puts(b, "null");
    ob_puts(b, ",\"depth\":"); ob_putu(b, s->depth);
    ob_puts(b, ",\"ret\":"); ob_puti(b, s->ret);
    ob_puts(b, ",\"errno\":"); ob_puti(b, s->err);
    ob_puts(b, ",\"lat_ns\":");
    ob_putu(b, pgw_ticks_to_ns(s->latency));
    if (s->flags & PGW_SF_FALLBACK)
        ob_puts(b, ",\"fallback\":true");
    if (s->flags & PGW_SF_TRUNCATED)
        ob_puts(b, ",\"truncated\":true");
    if (s->flags & PGW_SF_MEM)
        ob_puts(b, ",\"mem\":true");
    if (s->flags & PGW_SF_GUARD)
        ob_puts(b, ",\"guarded\":true");
    ob_putc(b, ',');
    render_args(b, s, sym);
    ob_puts(b, "}\n");
}

/* ---- main loop --------------------------------------------------------- */
static int g_sink_fd = -1;
static uint64_t g_batch_events;
static struct {
    char *buf;
    size_t len;
    size_t cap;
    uint64_t events;
} g_pending;

static uint64_t mono_ms(void)
{
    struct { int64_t s; int64_t ns; } ts;
#if defined(PGW_ARCH_X86_64)
    pgw_syscall2(PGW_NR_CLOCK_GETTIME, 1 /*CLOCK_MONOTONIC*/, (long)&ts);
#else
    pgw_syscall2(PGW_NR_CLOCK_GETTIME, 1, (long)&ts);
#endif
    return (uint64_t)ts.s * 1000ull + (uint64_t)ts.ns / 1000000ull;
}

static int sink_write_all(const char *p, size_t len)
{
    size_t off = 0;
    uint64_t start = 0;
    while (off < len) {
        long r = pgw_syscall3(PGW_NR_WRITE, g_sink_fd, (long)(p + off),
                              (long)(len - off));
        if (r > 0) {
            off += (size_t)r;
            continue;
        }
        if (r == -EINTR)
            continue;
        if (r == -EAGAIN || r == -EWOULDBLOCK) {
            if (start == 0)
                start = mono_ms();
            uint64_t now = mono_ms();
            if (now - start > 250 /*PGW_AUDIT_STALL_MS*/) {
                __atomic_add_fetch(&g_state.counter_stalled, 1,
                                   __ATOMIC_RELAXED);
                return 0;
            }
            /* Brief pause: futex wait on our own wake word with 2 ms cap. */
            pgw_ring_wait(2);
            continue;
        }
        __atomic_add_fetch(&g_state.counter_write_errors, 1,
                           __ATOMIC_RELAXED);
        return -1;
    }
    return 1;
}

/* Drain the ring synchronously (destructor path / writer-disabled mode).
 * Same renderer as the writer thread; only called once the writer is down
 * so neither touches g_pending concurrently. */
void pgw_writer_drain_ring(void)
{
    struct pgw_slot ev;
    char scratch[WRITER_BUF];
    struct obuf b = {scratch, 0, sizeof(scratch)};
    uint64_t now_open = 0;

    if (g_sink_fd < 0 && g_cfg.sink_fd < 0)
        return;
    if (g_pending.buf == 0)
        return;
    g_sink_fd = g_cfg.sink_fd > 0 ? g_cfg.sink_fd : g_sink_fd;

    while (pgw_ring_pop(&ev)) {
        uint64_t now = realtime_ns();
        track_seq(&b, &ev, now);
        render_event(&b, &ev, now);
        if (b.len > WRITER_BUF - 1024) {
            if (b.len + g_pending.len <= WRITER_PENDING_MAX) {
                pgw_copy_raw(g_pending.buf + g_pending.len, b.p, b.len);
                g_pending.len += b.len;
                g_pending.events += 1;
            }
            b.len = 0;
            pgw_writer_flush();
        } else {
            b.len = b.len; /* keep accumulating */
        }
    }
    if (b.len && b.len + g_pending.len <= WRITER_PENDING_MAX) {
        pgw_copy_raw(g_pending.buf + g_pending.len, b.p, b.len);
        g_pending.len += b.len;
        g_pending.events += 1;
    }
    (void)now_open;
}

/* A batch is only written when it ends on a complete line.  Rendering a
 * batch is interrupted by nothing on one thread, but a fork snapshot taken
 * mid-render (atfork prepare runs first and flushes, so this is a belt-and-
 * braces check) must never publish half a JSON object. */
/* Fork-child path: the pending bytes were rendered by the parent's writer
 * and belong to the parent's log.  They are dropped in the child so a line
 * cannot be emitted twice (once by the parent's writer, once by the child's
 * destructor drain) or half from each.  Safe to call in the atfork handler:
 * it only resets two plain integers, no allocation, no syscall. */
void pgw_writer_forget_pending(void)
{
    g_pending.len = 0;
    g_pending.events = 0;
    g_batch_events = 0;
}

void pgw_writer_flush(void)
{
    if (g_pending.len == 0)
        return;
    if (g_sink_fd < 0) {
        g_pending.len = 0;
        g_pending.events = 0;
        return;
    }
    if (g_pending.buf[g_pending.len - 1] != '\n') {
        g_pending.len = 0;
        g_pending.events = 0;
        return;
    }
    int r = sink_write_all(g_pending.buf, g_pending.len);
    if (r >= 0) {
        __atomic_add_fetch(&g_state.counter_written, g_pending.events,
                           __ATOMIC_RELAXED);
        g_pending.len = 0;
    } else {
        /* Hard sink error: disable recording so producers stop paying for
         * a ring nobody drains, but leave the process running. */
        __atomic_store_n(&g_state.sink_broken, 1, __ATOMIC_RELEASE);
        __atomic_store_n(&g_state.recording, 0, __ATOMIC_RELEASE);
        g_pending.len = 0;
    }
}

void pgw_writer_main(void)
{
    struct pgw_slot ev;
    char scratch[WRITER_BUF];
    struct obuf b = {scratch, 0, sizeof(scratch)};
    uint64_t last_dropped = 0;
    uint64_t batch_events = 0;

    g_sink_fd = g_cfg.sink_fd;
    __atomic_store_n(&g_state.writer_up, 1, __ATOMIC_RELEASE);

    for (;;) {
        if (__atomic_load_n(&g_state.sink_broken, __ATOMIC_ACQUIRE))
            break;

        int got = pgw_ring_pop(&ev);
        int stopping = __atomic_load_n(&g_state.writer_stop, __ATOMIC_ACQUIRE);
        if (!got) {
            /* Drain what we rendered, then sleep a little. */
            if (b.len) {
                if (b.len + g_pending.len > WRITER_PENDING_MAX)
                    b.len = 0; /* discard rather than grow unbounded */
                else {
                    pgw_copy_raw(g_pending.buf + g_pending.len, b.p, b.len);
                    g_pending.len += b.len;
                    g_pending.events += g_batch_events;
                    g_batch_events = 0;
                    b.len = 0;
                }
                pgw_writer_flush();
            }
            /* Report ring-full drops even if no event followed them. */
            uint64_t d = pgw_ring_dropped();
            if (d != last_dropped) {
                uint64_t now = realtime_ns();
                char gb[160];
                struct obuf g = {gb, 0, sizeof(gb)};
                ob_puts(&g, "{\"ts\":");
                ob_put_ts(&g, now);
                ob_puts(&g, ",\"event\":\"gap\",\"reason\":\"ring_full\","
                            "\"dropped\":");
                ob_putu(&g, d - last_dropped);
                ob_puts(&g, "}\n");
                if (g_pending.len + g.len <= WRITER_PENDING_MAX) {
                    pgw_copy_raw(g_pending.buf + g_pending.len, g.p, g.len);
                    g_pending.len += g.len;
                }
                last_dropped = d;
                pgw_writer_flush();
            }
            if (stopping)
                break;      /* ring drained; exit path flushes below */
            pgw_ring_wait(20);
            batch_events = 0;
            continue;
        }

        uint64_t now = realtime_ns();
        track_seq(&b, &ev, now);
        render_event(&b, &ev, now);
        batch_events++;
        g_batch_events++;

        if (b.len > WRITER_BUF - 1024 || batch_events >= 512) {
            if (b.len + g_pending.len > WRITER_PENDING_MAX) {
                __atomic_add_fetch(&g_state.counter_stalled, 1,
                                   __ATOMIC_RELAXED);
            } else {
                pgw_copy_raw(g_pending.buf + g_pending.len, b.p, b.len);
                g_pending.len += b.len;
                g_pending.events += g_batch_events;
                g_batch_events = 0;
            }
            b.len = 0;
            pgw_writer_flush();
            batch_events = 0;
        }
    }

    /* Final drain on a clean stop (sink error path skips it). */
    if (b.len) {
        if (b.len + g_pending.len <= WRITER_PENDING_MAX) {
            pgw_copy_raw(g_pending.buf + g_pending.len, b.p, b.len);
            g_pending.len += b.len;
        }
        b.len = 0;
    }
    pgw_writer_flush();
    __atomic_store_n(&g_state.writer_up, 0, __ATOMIC_RELEASE);
}

/* Used by init: allocate the pending buffer with mmap, never malloc. */
int pgw_writer_pending_init(void)
{
    long r = pgw_syscall6(PGW_NR_MMAP, 0, WRITER_PENDING_MAX, 3,
                          0x22, -1, 0);
    if (r < 0 && r > -4096)
        return -1;
    g_pending.buf = (char *)r;
    g_pending.len = 0;
    g_pending.cap = WRITER_PENDING_MAX;
    return 0;
}
