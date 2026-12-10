/*
 * vendor_b.c - a downstream interposer that is itself versioned, used to
 * prove our resolver reaches a *version-qualified* downstream hook
 * (dlvsym-compatible) and does not shortcut to libc.
 *
 * Only memcpy/memset are wrapped so the marker log stays readable.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <string.h>

static void *(*real_memcpy)(void *, const void *, size_t);
static void *(*real_memset)(void *, int, size_t);
static unsigned long g_ticks;

static void bump(void) { __atomic_add_fetch(&g_ticks, 1, __ATOMIC_RELAXED); }

__attribute__((visibility("default")))
void *vendor_b_memcpy(void *d, const void *s, size_t n)
{
    if (!real_memcpy) real_memcpy = dlsym(RTLD_NEXT, "memcpy");
    bump();
    return real_memcpy(d, s, n);
}
__asm__(".symver vendor_b_memcpy,memcpy@@GLIBC_2.14");

__attribute__((visibility("default")))
void *vendor_b_memset(void *d, int c, size_t n)
{
    if (!real_memset) real_memset = dlsym(RTLD_NEXT, "memset");
    bump();
    return real_memset(d, c, n);
}
__asm__(".symver vendor_b_memset,memset@@GLIBC_2.2.5");

unsigned long vendor_b_ticks(void) { return __atomic_load_n(&g_ticks, __ATOMIC_RELAXED); }
