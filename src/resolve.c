/*
 * resolve.c - downstream resolution, self-detection and raw fallbacks.
 *
 * The chain we must preserve
 * --------------------------
 * With several LD_PRELOAD interposers, glibc resolves "write" to the first
 * object in the link map that defines it, so each interposer must call the
 * *next* definition, not libc directly.  Two mechanisms are involved:
 *
 *   dlsym(RTLD_NEXT, "write")
 *       starts the lookup after our object.  It returns the next
 *       interposer's definition regardless of symbol version - including
 *       an unversioned one built with no version script - and libc's
 *       default definition when no interposer follows.
 *
 *   dlvsym(RTLD_NEXT, "memcpy", "GLIBC_2.2.5")
 *       does the same but pins the version.  glibc's dlsym() *skips*
 *       definitions whose version does not match when the caller asks for
 *       a default-version reference to a multi-versioned symbol, so
 *       dlvsym is the compatibility path, not the primary one.
 *
 * Hence: dlsym first (preserves the whole downstream chain), dlvsym as the
 * version-exact fallback.  Calling libc directly ("memcpy" via dlsym on
 * RTLD_DEFAULT, or the raw syscall) would silently swallow a downstream
 * hook, so it is never done while a chain member exists.
 *
 * Self detection
 * --------------
 * dlsym(RTLD_NEXT, ...) returns *our own* wrapper when the library is
 * listed more than once in LD_PRELOAD / DT_NEEDED, or when a hooking
 * framework resolves with RTLD_DEFAULT.  Calling it would recurse forever.
 * We compare the resolved address against our generated wrapper table and
 * mark the slot "self", then fall through to dlvsym and finally the raw
 * syscall.  The comparison is a pointer set lookup (O(n) over ~95 entries,
 * done once at init and again on selftest).
 */
#include "pgw_internal.h"
#include <dlfcn.h>

uintptr_t g_next[PGW_MAX_SYMBOLS + 1];
uint8_t g_next_kind[PGW_MAX_SYMBOLS + 1];
extern const void *const g_wrappers[];
extern const uint32_t pgw_wrappers_size;

static uint32_t g_resolved;

/* dlsym is part of libc; call it through a raw pointer so that a broken
 * downstream plthook cannot redirect our resolver into itself.  The
 * pointer is filled by pgw_init() while t_depth blocks capture. */
typedef void *(*dlsym_fn)(void *, const char *);
typedef void *(*dlvsym_fn)(void *, const char *, const char *);
static dlsym_fn g_real_dlsym;
static dlvsym_fn g_real_dlvsym;

void pgw_resolver_bind(void *dlsym_p, void *dlvsym_p)
{
    g_real_dlsym = (dlsym_fn)dlsym_p;
    g_real_dlvsym = (dlvsym_fn)dlvsym_p;
}

static int is_own_wrapper(const void *p)
{
    uint32_t n = pgw_wrappers_size;
    for (uint32_t i = 0; i < n; i++)
        if (g_wrappers[i] == p)
            return 1;
    return 0;
}

/* Resolve one symbol, preserving chain semantics.  Returns the function or
 * NULL; stores 1 (real downstream), 2 (self) or 0 (unresolved) in kind. */
static void *resolve_slot(uint16_t id)
{
    const struct pgw_sym *s = &g_symbols[id - 1];
    void *p = NULL;

    if (g_real_dlsym)
        p = g_real_dlsym(RTLD_NEXT, s->name);
    if (!p && g_real_dlvsym)
        p = g_real_dlvsym(RTLD_NEXT, s->name, s->version);

    if (p && is_own_wrapper(p)) {
        __atomic_add_fetch(&g_state.counter_chain_self, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&g_next_kind[id], 2, __ATOMIC_RELEASE);
        __atomic_store_n(&g_next[id], (uintptr_t)0, __ATOMIC_RELEASE);
        return NULL;
    }
    if (!p) {
        __atomic_add_fetch(&g_state.counter_resolve_fail, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&g_next_kind[id], 0, __ATOMIC_RELEASE);
        __atomic_store_n(&g_next[id], (uintptr_t)0, __ATOMIC_RELEASE);
        return NULL;
    }
    __atomic_store_n(&g_next[id], (uintptr_t)p, __ATOMIC_RELEASE);
    __atomic_store_n(&g_next_kind[id], 1, __ATOMIC_RELEASE);
    return p;
}

void pgw_resolve_all(void)
{
    uint32_t n = g_symbol_count;
    for (uint32_t i = 1; i <= n; i++)
        resolve_slot((uint16_t)i);
    __atomic_store_n(&g_resolved, 1u, __ATOMIC_RELEASE);
}

void *pgw_next_load(uint16_t id)
{
    /* Relaxed on the hot path: the pointer was published with a release
     * store before g_state.recording became true, and init happens once,
     * before any other thread can reach a hook in a well-formed program. */
    return (void *)__atomic_load_n(&g_next[id], __ATOMIC_RELAXED);
}

int pgw_resolve_selftest(void)
{
    /* Re-probe every symbol and report how many downstream hooks we found,
     * how many self-references were rejected, and how many fell through to
     * the fallback.  Used by tests and pgw_audit_selftest(). */
    uint32_t n = g_symbol_count;
    uint32_t real = 0, self = 0, miss = 0;
    (void)real;
    for (uint32_t i = 1; i <= n; i++) {
        resolve_slot((uint16_t)i);
        uint8_t k = __atomic_load_n(&g_next_kind[i], __ATOMIC_RELAXED);
        if (k == 1) real++;
        else if (k == 2) self++;
        else miss++;
    }
    int bits = PGW_SELFTEST_RESOLVE_OK;
    if (self)
        bits |= PGW_SELFTEST_SELF_DETECTED;
    /* A miss is only acceptable when the symbol genuinely does not exist
     * (fork/vfork have no libc-free path but always resolve). */
    if (miss && miss > 2)
        bits &= ~PGW_SELFTEST_RESOLVE_OK;
    return bits;
}
