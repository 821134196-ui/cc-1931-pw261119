/*
 * vendor_a.c - a second, independently written LD_PRELOAD interposer used
 * to prove chain preservation in both directions.
 *
 * Two variants share one source:
 *   VENDOR_NAIVE_RECURSE 1  - resolves "write" with dlsym(RTLD_DEFAULT),
 *                             which returns the *first* definition in the
 *                             global scope (our interposer when we are in
 *                             front) and calls it: the classic self-reference
 *                             bug that turns a chain into infinite recursion.
 *                             Used only to prove our re-entry guard cuts it.
 *   0 (default)             - forwards with dlsym(RTLD_NEXT), the correct
 *                             way, so the audit log and the vendor both see
 *                             every call.
 *
 * Hooks are unversioned on purpose; that is what makes them invisible to
 * dlsym(RTLD_NEXT) but visible to plain PLT binding when this object comes
 * first in LD_PRELOAD.
 */
#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <unistd.h>
#include <fcntl.h>
#include <stdarg.h>
#include <sys/syscall.h>
#include <string.h>

static long (*real_write)(int, const void *, size_t);
static long (*real_open)(const char *, int, ...);
static unsigned long g_ticks;

static void note(const char *what)
{
    int fd = (int)syscall(SYS_openat, AT_FDCWD, "/tmp/pgw_vendor_a.log",
                          O_WRONLY | O_CREAT | O_APPEND, 0644);
    if (fd >= 0) { syscall(SYS_write, fd, what, strlen(what));
                   syscall(SYS_write, fd, "\n", 1); syscall(SYS_close, fd); }
    __atomic_add_fetch(&g_ticks, 1, __ATOMIC_RELAXED);
}

ssize_t write(int fd, const void *buf, size_t n)
{
    note("write");
#if VENDOR_NAIVE_RECURSE
    /* Resolve against the global scope, then call.  In a chain that is the
     * interposer in front of us, which re-enters its wrapper.  Without a
     * self/depth guard this is an unbounded cycle; with it the cycle is cut
     * and the request still completes. */
    /* Resolve against the global scope: the first definition in scope is
     * the interposer in front of us, so the forwarding call re-enters its
     * wrapper.  That self-reference is the cycle under test. */
    static ssize_t (*self_ref)(int, const void *, size_t);
    if (!self_ref)
        self_ref = (ssize_t (*)(int, const void *, size_t))
                   dlsym(RTLD_DEFAULT, "write");
    return self_ref(fd, buf, n);
#else
    if (!real_write)
        real_write = (long (*)(int, const void *, size_t))dlsym(RTLD_NEXT, "write");
    if (!real_write)
        return (ssize_t)syscall(SYS_write, fd, buf, n);
    return (ssize_t)real_write(fd, buf, n);
#endif
}

int open(const char *path, int flags, ...)
{
    mode_t mode = 0;
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags); mode = va_arg(ap, int); va_end(ap);
    }
    note("open");
#if VENDOR_NAIVE_RECURSE
    static int (*self_open)(const char *, int, ...);
    if (!self_open)
        self_open = (int (*)(const char *, int, ...))
                    dlsym(RTLD_DEFAULT, "open");
    if (!self_open)
        return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    if (flags & O_CREAT)
        return self_open(path, flags, mode);
    return self_open(path, flags);
#else
    if (!real_open)
        real_open = (long (*)(const char *, int, ...))dlsym(RTLD_NEXT, "open");
    if (!real_open)
        return (int)syscall(SYS_openat, AT_FDCWD, path, flags, mode);
    if (flags & O_CREAT)
        return (int)real_open(path, flags, mode);
    return (int)real_open(path, flags);
#endif
}

unsigned long vendor_a_ticks(void) { return __atomic_load_n(&g_ticks, __ATOMIC_RELAXED); }
