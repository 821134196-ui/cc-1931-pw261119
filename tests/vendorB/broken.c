/*
 * broken.c - a downstream interposer that is present but does not work.
 *
 * It exports a versioned "open" wrapper whose body returns ENOSYS without
 * touching the kernel, while all its other symbols resolve through to
 * libc.  An interposer like this keeps its slot in the chain (our resolver
 * forwards to it, as required) but its implementation is dead.
 *
 * The audit library's contract is that a request path keeps working when a
 * *hook fails*: it must not crash, corrupt state, or take the process down.
 * It cannot make a dead downstream function succeed, and by design it does
 * not route around a live chain member.  This object therefore demonstrates
 * two things:
 *   - the failure is observed, attributed and faithfully logged
 *     (fn=open, ret=-1, errno=ENOSYS);
 *   - the process keeps running and every other call still completes.
 */
#define _GNU_SOURCE 1
#include <unistd.h>
#include <fcntl.h>
#include <stdarg.h>
#include <errno.h>

#ifndef BROKEN_MISSING
int open(const char *path, int flags, ...)
{
    (void)path; (void)flags;
    errno = ENOSYS;
    return -1;
}

int openat(int dirfd, const char *path, int flags, ...)
{
    (void)dirfd; (void)path; (void)flags;
    errno = ENOSYS;
    return -1;
}
#else
/* BROKEN_MISSING=1: the interposer claims to implement open/openat but its
 * definitions are hidden/absent, so dlsym(RTLD_NEXT) finds nothing for those
 * names.  This models a downstream hook whose symbol never made it into the
 * dynamic table (bad version script, hidden visibility, stale build).  The
 * audit wrapper must fall back to libc's implementation and the request must
 * complete normally. */
__attribute__((visibility("hidden"))) int open(const char *path, int flags,
                                              ...)
{
    (void)path; (void)flags;
    errno = ENOSYS;
    return -1;
}
#endif
