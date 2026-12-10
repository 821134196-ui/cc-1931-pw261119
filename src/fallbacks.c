/*
 * fallbacks.c - exact raw-syscall fallbacks per symbol.
 *
 * When and why these run
 * ----------------------
 * A fallback runs only if RTLD_NEXT/dlvsym could not provide a downstream
 * implementation for that symbol (broken interposer, symbol hidden, or the
 * resolved pointer was our own wrapper).  It exists so a request path keeps
 * working when a *downstream hook* fails - not as an alternative to the
 * chain.  Because it is a syscall-level emulation, it intentionally does not
 * call the downstream interposer (there is none) and cannot reproduce libc
 * cancellation semantics; the emitter records flag PGW_SF_FALLBACK.
 *
 * Architecture notes
 * ------------------
 * x86_64 coverage is 1:1 for every entry.  aarch64 emulates the legacy
 * wrappers with their *at / modern counterparts when the kernel has no such
 * syscall (open->openat, access->faccessat, rename->renameat, ...).  fork and
 * vfork are deliberately not emulated (clone needs full TLS/stack setup);
 * those two symbols return ENOSYS from the fallback and are marked
 * PGW_SYM_F_* accordingly in the coverage report.
 */
#include "pgw_internal.h"

#define FB(name) long pgw_fb_##name(long a1, long a2, long a3, long a4, \
                                    long a5, long a6)
/* Translate a raw syscall result into the libc ABI. */
#define SYS_LIBC(expr) ({ long _v = (expr);                                  \
                          if (_v < 0 && _v > -4096) { errno = (int)-_v;       \
                                                      _v = -1; }             \
                          _v; })
#define SYS_CALL_1(nr) pgw_syscall1(nr, a1)
#define SYS_CALL_2(nr) pgw_syscall2(nr, a1, a2)
#define SYS_CALL_3(nr) pgw_syscall3(nr, a1, a2, a3)
#define SYS_CALL_4(nr) pgw_syscall4(nr, a1, a2, a3, a4)
#define SYS_CALL_5(nr) pgw_syscall5(nr, a1, a2, a3, a4, a5)
#define SYS_CALL_6(nr) pgw_syscall6(nr, a1, a2, a3, a4, a5, a6)
/* Call SYS_CALL_<n> and, if the kernel returned -errno, translate it to
 * the libc convention (return -1 with errno set) exactly as libc would.
 * Returning the raw negative value from a libc-ABI wrapper would be
 * indistinguishable from a successful small result (e.g. read() == -1). */
#define SYS_OR_ENOSYS(nr, n) do { if ((nr) < 0) { errno = ENOSYS;           \
                                                    return -1; }             \
                                  long _r = SYS_CALL_##n(nr);                \
                                  if (_r < 0 && _r > -4096) {                \
                                      errno = (int)-_r;                      \
                                      return -1;                             \
                                  }                                          \
                                  return _r; } while (0)

FB(close)   { SYS_OR_ENOSYS(PGW_NR_CLOSE, 1); }
FB(dup)     { SYS_OR_ENOSYS(PGW_NR_DUP, 1); }
FB(dup2)    { SYS_OR_ENOSYS(PGW_NR_DUP2, 2); }
FB(dup3)
{
#if PGW_NR_DUP3 > 0
    return SYS_LIBC(pgw_syscall3(PGW_NR_DUP3, a1, a2, a3));
#else
    errno = ENOSYS; /* dup3 is not available before Linux 2.6.27 */
    return -1;
#endif
}
FB(fcntl)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(PGW_NR_FCNTL, a1, a2, a3));
#else
    /* aarch64 has no fcntl; fcntl64 is the same number, and the command
     * word is already in the caller's ABI. */
    return SYS_LIBC(pgw_syscall3(PGW_NR_FCNTL, a1, a2, a3));
#endif
}
FB(fcntl64) { return SYS_LIBC(pgw_syscall3(PGW_NR_FCNTL, a1, a2, a3)); }
FB(ioctl)   { return SYS_LIBC(pgw_syscall3(PGW_NR_IOCTL, a1, a2, a3)); }

FB(read)    { return SYS_LIBC(pgw_syscall3(PGW_NR_READ, a1, a2, a3)); }
FB(write)   { return SYS_LIBC(pgw_syscall3(PGW_NR_WRITE, a1, a2, a3)); }
FB(pread)   { return SYS_LIBC(pgw_syscall5(PGW_NR_PREAD64, a1, a2, a3, a4, 0)); }
FB(pread64) { return SYS_LIBC(pgw_syscall5(PGW_NR_PREAD64, a1, a2, a3, a4, 0)); }
FB(pwrite)  { return SYS_LIBC(pgw_syscall5(PGW_NR_PWRITE64, a1, a2, a3, a4, 0)); }
FB(pwrite64){ return SYS_LIBC(pgw_syscall5(PGW_NR_PWRITE64, a1, a2, a3, a4, 0)); }
FB(readv)   { return SYS_LIBC(pgw_syscall3(PGW_NR_READV, a1, a2, a3)); }
FB(writev)  { return SYS_LIBC(pgw_syscall3(PGW_NR_WRITEV, a1, a2, a3)); }
FB(preadv)
{
    /* (fd, iov, cnt, off_lo, off_hi): off_t is 64-bit on both targets. */
    return SYS_LIBC(pgw_syscall5(PGW_NR_PREADV, a1, a2, a3, a4, 0));
}
FB(pwritev)
{
    /* glibc pwritev is deprecated and defined over pwritev2; on x86_64 the
     * v1 syscall takes (fd, iov, cnt, off_lo, off_hi). */
    return SYS_LIBC(pgw_syscall5(PGW_NR_PWRITEV, a1, a2, a3, a4, 0));
}
FB(lseek)
{
    return SYS_LIBC(pgw_syscall3(PGW_NR_LSEEK, a1, a2, a3));
}
FB(lseek64)
{
    return SYS_LIBC(pgw_syscall3(PGW_NR_LSEEK, a1, a2, a3));
}
FB(fsync)     { return SYS_LIBC(pgw_syscall1(PGW_NR_FSYNC, a1)); }
FB(fdatasync) { return SYS_LIBC(pgw_syscall1(PGW_NR_FDATASYNC, a1)); }
FB(ftruncate) { return SYS_LIBC(pgw_syscall2(77 /*ftruncate*/, a1, a2)); }
FB(truncate)  { return SYS_LIBC(pgw_syscall2(76 /*truncate*/, a1, a2)); }

/* --- open family -------------------------------------------------------- */
FB(open)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(2 /*open*/, a1, a2, a3));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, a1, a2, a3));
#endif
}
FB(open64)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(2 /*open*/, a1, a2, a3));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, a1, a2, a3));
#endif
}
FB(creat)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(2 /*open*/, a1, 0x41 /*O_WRONLY|O_CREAT|O_TRUNC*/, a2));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, a1, 0x241, a2));
#endif
}
FB(creat64)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(2 /*open*/, a1, 0x41, a2));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, a1, 0x241, a2));
#endif
}
FB(openat)
{
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, a1, a2, a3, a4));
}
FB(openat64)
{
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, a1, a2, a3, a4));
}
FB(open_2)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(2 /*open*/, a1, a2, 0));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, a1, a2, 0));
#endif
}
FB(open64_2)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(2 /*open*/, a1, a2, 0));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, AT_FDCWD, a1, a2, 0));
#endif
}
FB(openat_2)   { return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, a1, a2, a3, 0)); }
FB(openat64_2) { return SYS_LIBC(pgw_syscall4(PGW_NR_OPENAT, a1, a2, a3, 0)); }

/* --- path metadata ------------------------------------------------------ */
FB(unlink)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall1(PGW_NR_UNLINK, a1));
#else
    return SYS_LIBC(pgw_syscall3(PGW_NR_UNLINKAT, AT_FDCWD, a1, 0));
#endif
}
FB(unlinkat)  { return SYS_LIBC(pgw_syscall3(PGW_NR_UNLINKAT, a1, a2, a3)); }
FB(rename)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall2(PGW_NR_RENAME, a1, a2));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_RENAMEAT, AT_FDCWD, a1, AT_FDCWD, a2));
#endif
}
FB(renameat)  { return SYS_LIBC(pgw_syscall4(PGW_NR_RENAMEAT, a1, a2, a3, a4)); }
FB(renameat2)
{
#if defined(PGW_NR_RENAMEAT2) && PGW_NR_RENAMEAT2 != PGW_NR_RENAMEAT
    return SYS_LIBC(pgw_syscall5(PGW_NR_RENAMEAT2, a1, a2, a3, a4, a5));
#else
    if (a5) { errno = EINVAL; return -1; } /* flags unsupported by the
                                             * old syscall */
    return SYS_LIBC(pgw_syscall4(PGW_NR_RENAMEAT, a1, a2, a3, a4));
#endif
}
FB(mkdir)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall2(PGW_NR_MKDIR, a1, a2));
#else
    return SYS_LIBC(pgw_syscall3(PGW_NR_MKDIRAT, AT_FDCWD, a1, a2));
#endif
}
FB(mkdirat)  { return SYS_LIBC(pgw_syscall3(PGW_NR_MKDIRAT, a1, a2, a3)); }
FB(rmdir)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall1(84 /*rmdir*/, a1));
#else
    return SYS_LIBC(pgw_syscall3(PGW_NR_UNLINKAT, AT_FDCWD, a1, 0x200 /*AT_REMOVEDIR*/));
#endif
}
FB(chmod)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall2(PGW_NR_CHMOD, a1, a2));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_FCHMODAT, AT_FDCWD, a1, a2, 0));
#endif
}
FB(fchmod)   { return SYS_LIBC(pgw_syscall2(PGW_NR_FCHMOD, a1, a2)); }
FB(chown)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(PGW_NR_CHOWN, a1, a2, a3));
#else
    return SYS_LIBC(pgw_syscall5(PGW_NR_FCHOWNAT, AT_FDCWD, a1, a2, a3, 0));
#endif
}
FB(fchown)   { return SYS_LIBC(pgw_syscall3(PGW_NR_FCHOWN, a1, a2, a3)); }
FB(access)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall2(PGW_NR_ACCESS, a1, a2));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_FACCESSAT, AT_FDCWD, a1, a2, 0));
#endif
}
FB(faccessat) { return SYS_LIBC(pgw_syscall4(PGW_NR_FACCESSAT, a1, a2, a3, a4)); }
FB(readlink)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall3(PGW_NR_READLINK, a1, a2, a3));
#else
    return SYS_LIBC(pgw_syscall4(PGW_NR_READLINKAT, AT_FDCWD, a1, a2, a3));
#endif
}
FB(readlinkat) { return SYS_LIBC(pgw_syscall4(PGW_NR_READLINKAT, a1, a2, a3, a4)); }

/* stat: glibc 2.33+ exports stat/fstat/... as plain syscall wrappers over
 * newfstatat, so a direct newfstatat preserves the observable behaviour. */
FB(stat)
{
    return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, AT_FDCWD, a1, a2, 0));
}
FB(stat64)   { return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, AT_FDCWD, a1, a2, 0)); }
FB(lstat)
{
    return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, AT_FDCWD, a1, a2,
                        0x100 /*AT_SYMLINK_NOFOLLOW*/));
}
FB(lstat64)
{
    return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, AT_FDCWD, a1, a2, 0x100));
}
FB(fstat)    { return SYS_LIBC(pgw_syscall2(PGW_NR_FSTAT, a1, a2)); }
FB(fstat64)  { return SYS_LIBC(pgw_syscall2(PGW_NR_FSTAT, a1, a2)); }
FB(fstatat)  { return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, a1, a2, a3, a4)); }
FB(fstatat64){ return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, a1, a2, a3, a4)); }
FB(statx)    { return SYS_LIBC(pgw_syscall5(PGW_NR_STATX, a1, a2, a3, a4, a5)); }
/* __xstat(ver, path, buf): ver selects the attempted struct layout; the
 * glibc 2.33+ ABI only ever passes _STAT_VER == 1, which is the kstat we
 * fill below.  Old (pre-2.33) callers are handled by the resolution layer
 * (the libc implementation is present), so this path is a safety net. */
FB(xstat)    { return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, AT_FDCWD, a2, a3, 0)); }
FB(lxstat)
{
    return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, AT_FDCWD, a2, a3, 0x100));
}
FB(fxstat)   { return SYS_LIBC(pgw_syscall2(PGW_NR_FSTAT, a2, a3)); }
FB(fxstatat) { return SYS_LIBC(pgw_syscall4(PGW_NR_NEWFSTATAT, a2, a3, a4, a5)); }

/* --- sockets ------------------------------------------------------------ */
FB(socket)     { return SYS_LIBC(pgw_syscall3(PGW_NR_SOCKET, a1, a2, a3)); }
FB(socketpair) { return SYS_LIBC(pgw_syscall4(53 /*socketpair*/, a1, a2, a3, a4)); }
FB(connect)    { return SYS_LIBC(pgw_syscall3(PGW_NR_CONNECT, a1, a2, a3)); }
FB(bind)       { return SYS_LIBC(pgw_syscall3(PGW_NR_BIND, a1, a2, a3)); }
FB(listen)     { return SYS_LIBC(pgw_syscall2(PGW_NR_LISTEN, a1, a2)); }
FB(accept)     { return SYS_LIBC(pgw_syscall3(PGW_NR_ACCEPT, a1, a2, a3)); }
FB(accept4)    { return SYS_LIBC(pgw_syscall4(PGW_NR_ACCEPT4, a1, a2, a3, a4)); }
FB(send)       { return SYS_LIBC(pgw_syscall4(PGW_NR_SENDTO, a1, a2, a3, a4)); }
FB(sendto)     { return SYS_LIBC(pgw_syscall6(PGW_NR_SENDTO, a1, a2, a3, a4, a5, a6)); }
FB(sendmsg)    { return SYS_LIBC(pgw_syscall3(PGW_NR_SENDMSG, a1, a2, a3)); }
FB(recv)       { return SYS_LIBC(pgw_syscall4(PGW_NR_RECVFROM, a1, a2, a3, a4)); }
FB(recvfrom)   { return SYS_LIBC(pgw_syscall6(PGW_NR_RECVFROM, a1, a2, a3, a4, a5, a6)); }
FB(recvmsg)    { return SYS_LIBC(pgw_syscall3(PGW_NR_RECVMSG, a1, a2, a3)); }
FB(shutdown)   { return SYS_LIBC(pgw_syscall2(PGW_NR_SHUTDOWN, a1, a2)); }
FB(setsockopt) { return SYS_LIBC(pgw_syscall5(PGW_NR_SETSOCKOPT, a1, a2, a3, a4, a5)); }
FB(getsockopt) { return SYS_LIBC(pgw_syscall5(PGW_NR_GETSOCKOPT, a1, a2, a3, a4, a5)); }
FB(getsockname){ return SYS_LIBC(pgw_syscall3(PGW_NR_GETSOCKNAME, a1, a2, a3)); }
FB(getpeername){ return SYS_LIBC(pgw_syscall3(PGW_NR_GETPEERNAME, a1, a2, a3)); }

/* --- pipe / process ----------------------------------------------------- */
FB(pipe)
{
#if defined(PGW_ARCH_X86_64)
    return SYS_LIBC(pgw_syscall1(PGW_NR_PIPE, a1));
#else
    return SYS_LIBC(pgw_syscall2(PGW_NR_PIPE2, a1, 0));
#endif
}
FB(pipe2)      { return SYS_LIBC(pgw_syscall2(PGW_NR_PIPE2, a1, a2)); }
FB(execve)     { return SYS_LIBC(pgw_syscall3(PGW_NR_EXECVE, a1, a2, a3)); }
FB(execveat)   { return SYS_LIBC(pgw_syscall5(PGW_NR_EXECVEAT, a1, a2, a3, a4, a5)); }
FB(kill)       { return SYS_LIBC(pgw_syscall2(PGW_NR_KILL, a1, a2)); }

/* fork/vfork have no callable libc-free equivalent here (a raw clone needs
 * TLS and stack setup the child would not survive), so the fallback refuses
 * with ENOSYS.  The wrapper records PGW_SF_FALLBACK and the process is
 * expected to treat the failure as it would any other fork error; the
 * request path itself is unaffected. */
FB(fork)       { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
                 (void)a6; errno = ENOSYS; return -1; }
FB(vfork)      { (void)a1; (void)a2; (void)a3; (void)a4; (void)a5;
                 (void)a6; errno = ENOSYS; return -1; }

/* --- memory: no syscall equivalent; the fallback is unreachable because
 * the symbol always resolves inside libc.  Kept to satisfy the linker. */
FB(memcpy)     { errno = ENOSYS; return -1; }
FB(memcpy_214) { errno = ENOSYS; return -1; }
FB(memcpy_225) { errno = ENOSYS; return -1; }
FB(memmove)    { errno = ENOSYS; return -1; }
FB(memset)     { errno = ENOSYS; return -1; }
FB(memcmp)     { errno = ENOSYS; return -1; }
FB(memcpy_chk) { errno = ENOSYS; return -1; }
FB(memmove_chk){ errno = ENOSYS; return -1; }
FB(memset_chk) { errno = ENOSYS; return -1; }
