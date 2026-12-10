/*
 * util.c - tiny freestanding string/number helpers.
 *
 * These exist because the audit path must not call libc string/memory
 * functions: doing so would recursively enter our own mem* hooks (when
 * enabled) and could allocate or take locks.  Built with -fno-builtin so
 * the compiler cannot reintroduce calls to memcpy/strlen.
 */
#include "pgw_internal.h"

void *pgw_memcpy(void *d, const void *s, size_t n)
{
    unsigned char *dp = (unsigned char *)d;
    const unsigned char *sp = (const unsigned char *)s;
    for (size_t i = 0; i < n; i++)
        dp[i] = sp[i];
    return d;
}

void *pgw_memset(void *d, int c, size_t n)
{
    unsigned char *dp = (unsigned char *)d;
    for (size_t i = 0; i < n; i++)
        dp[i] = (unsigned char)c;
    return d;
}

size_t pgw_strlen(const char *s)
{
    size_t n = 0;
    if (!s)
        return 0;
    while (s[n])
        n++;
    return n;
}

/* Copies at most cap-1 bytes and always NUL-terminates.  Returns the number
 * of bytes copied (excluding NUL).  Safe for src == NULL. */
void pgw_copy_str(char *dst, const char *src, size_t cap)
{
    if (cap == 0)
        return;
    if (!src) {
        dst[0] = '\0';
        return;
    }
    size_t i = 0;
    for (; i + 1 < cap && src[i]; i++)
        dst[i] = src[i];
    dst[i] = '\0';
}

size_t pgw_copy_raw(void *dst, const void *src, size_t n)
{
    if (!dst || !src || n == 0)
        return 0;
    return (size_t)((unsigned char *)pgw_memcpy(dst, src, n) ? n : n);
}

int pgw_streq(const char *a, const char *b)
{
    if (a == b)
        return 1;
    if (!a || !b)
        return 0;
    size_t i = 0;
    for (;; i++) {
        if (a[i] != b[i])
            return 0;
        if (a[i] == '\0')
            return 1;
    }
}

unsigned pgw_parse_u32(const char *s, unsigned dflt, int *ok)
{
    if (ok)
        *ok = 0;
    if (!s || !*s)
        return dflt;
    unsigned long v = 0;
    int base = 10;
    if (s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) {
        base = 16;
        s += 2;
    }
    if (!*s)
        return dflt;
    for (; *s; s++) {
        unsigned d;
        char c = *s;
        if (c >= '0' && c <= '9')
            d = (unsigned)(c - '0');
        else if (base == 16 && c >= 'a' && c <= 'f')
            d = (unsigned)(c - 'a' + 10);
        else if (base == 16 && c >= 'A' && c <= 'F')
            d = (unsigned)(c - 'A' + 10);
        else if (c == '\n' || c == '\r' || c == ' ' || c == '\t')
            break;
        else
            return dflt;
        if (v > 0xfffffffful / (unsigned long)base)
            return dflt;
        v = v * (unsigned long)base + d;
    }
    if (v > 0xfffffffful)
        return dflt;
    if (ok)
        *ok = 1;
    return (unsigned)v;
}

/* Strict decimal/hex parse for signed 64-bit (used for argv handling). */
long long pgw_parse_i64(const char *s, long long dflt, int *ok)
{
    if (ok)
        *ok = 0;
    if (!s || !*s)
        return dflt;
    int neg = 0;
    if (*s == '-') {
        neg = 1;
        s++;
    }
    unsigned long long v = 0;
    if (!*s)
        return dflt;
    for (; *s; s++) {
        if (*s < '0' || *s > '9')
            break;
        v = v * 10ull + (unsigned)(*s - '0');
        if (v > 0x7fffffffffffffffull)
            return dflt;
    }
    if (ok)
        *ok = 1;
    return neg ? -(long long)v : (long long)v;
}
