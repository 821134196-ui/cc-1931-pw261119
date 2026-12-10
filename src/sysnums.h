/*
 * sysnums.h - direct syscall numbers used by the audit fallback paths and
 * by the writer.  Nothing here goes through libc, so no hook is re-entered.
 *
 * The fallback paths exist only for the case where RTLD_NEXT resolution
 * failed (broken downstream interposer, symbol removed at runtime, ...).
 * On x86_64 every fallback is exact.  On aarch64 functions that have no
 * 1:1 syscall are emulated with the closest kernel primitive (openat,
 * faccessat, clone, ...); a handful of "process" hooks with no safe emulation
 * deliberately return -1/ENOSYS on that platform, which is documented in
 * docs/design.md and surfaced by pgw_audit_coverage_report().
 */
#ifndef PGW_SYSNUMS_H
#define PGW_SYSNUMS_H

#if defined(__x86_64__)
#define PGW_NR_READ            0
#define PGW_NR_WRITE           1
#define PGW_NR_CLOSE           3
#define PGW_NR_LSEEK           8
#define PGW_NR_MMAP            9
#define PGW_NR_MUNMAP          11
#define PGW_NR_IOCTL           16
#define PGW_NR_PREAD64         17
#define PGW_NR_PWRITE64        18
#define PGW_NR_READV           19
#define PGW_NR_WRITEV          20
#define PGW_NR_PREADV          295
#define PGW_NR_PWRITEV         296
#define PGW_NR_ACCESS          21
#define PGW_NR_PIPE            22
#define PGW_NR_MINCORE         27
#define PGW_NR_DUP             32
#define PGW_NR_DUP2            33
#define PGW_NR_NANOSLEEP       35
#define PGW_NR_GETPID          39
#define PGW_NR_SOCKET          41
#define PGW_NR_CONNECT         42
#define PGW_NR_ACCEPT          43
#define PGW_NR_SENDTO          44
#define PGW_NR_RECVFROM        45
#define PGW_NR_SENDMSG         46
#define PGW_NR_RECVMSG         47
#define PGW_NR_SHUTDOWN        48
#define PGW_NR_BIND            49
#define PGW_NR_LISTEN          50
#define PGW_NR_GETSOCKNAME     51
#define PGW_NR_GETPEERNAME     52
#define PGW_NR_SETSOCKOPT      54
#define PGW_NR_GETSOCKOPT      55
#define PGW_NR_CLONE           56
#define PGW_NR_FORK            57
#define PGW_NR_EXECVE          59
#define PGW_NR_EXIT_GROUP      231
#define PGW_NR_KILL            62
#define PGW_NR_FCNTL           72
#define PGW_NR_FSYNC           74
#define PGW_NR_FDATASYNC       75
#define PGW_NR_RENAME          82
#define PGW_NR_MKDIR           83
#define PGW_NR_UNLINK          87
#define PGW_NR_READLINK        89
#define PGW_NR_CHMOD           90
#define PGW_NR_FCHMOD          91
#define PGW_NR_CHOWN           92
#define PGW_NR_FCHOWN          93
#define PGW_NR_GETTIMEOFDAY    96
#define PGW_NR_GETTID          186
#define PGW_NR_FUTEX           202
#define PGW_NR_GETDENTS64      217
#define PGW_NR_CLOCK_GETTIME   228
#define PGW_NR_OPENAT          257
#define PGW_NR_MKDIRAT         258
#define PGW_NR_FCHOWNAT        260
#define PGW_NR_NEWFSTATAT      262
#define PGW_NR_UNLINKAT        263
#define PGW_NR_RENAMEAT        264
#define PGW_NR_READLINKAT      267
#define PGW_NR_FCHMODAT        268
#define PGW_NR_FACCESSAT       269
#define PGW_NR_RENAMEAT2       316
#define PGW_NR_ACCEPT4         288
#define PGW_NR_DUP3            292
#define PGW_NR_PIPE2           293
#define PGW_NR_GETRANDOM       318
#define PGW_NR_EXECVEAT        322
#define PGW_NR_STATX           332
#define PGW_NR_FSTAT           5
#define PGW_NR_FACCESSAT2      439

#elif defined(__aarch64__)
#define PGW_NR_READ            63
#define PGW_NR_WRITE           64
#define PGW_NR_CLOSE           57
#define PGW_NR_LSEEK           62
#define PGW_NR_MMAP            222
#define PGW_NR_MUNMAP          215
#define PGW_NR_IOCTL           29
#define PGW_NR_PREAD64         67
#define PGW_NR_PWRITE64        68
#define PGW_NR_READV           65
#define PGW_NR_WRITEV          66
#define PGW_NR_PREADV          69
#define PGW_NR_PWRITEV         70
#define PGW_NR_PIPE2           59
#define PGW_NR_MINCORE         232
#define PGW_NR_DUP             23
#define PGW_NR_NANOSLEEP       101
#define PGW_NR_GETPID          172
#define PGW_NR_GETTID          178
#define PGW_NR_SOCKET          198
#define PGW_NR_BIND            200
#define PGW_NR_LISTEN          201
#define PGW_NR_ACCEPT          202
#define PGW_NR_CONNECT         203
#define PGW_NR_GETSOCKNAME     204
#define PGW_NR_GETPEERNAME     205
#define PGW_NR_SENDTO          206
#define PGW_NR_RECVFROM        207
#define PGW_NR_SETSOCKOPT      208
#define PGW_NR_GETSOCKOPT      209
#define PGW_NR_SHUTDOWN        210
#define PGW_NR_SENDMSG         211
#define PGW_NR_RECVMSG         212
#define PGW_NR_CLONE           220
#define PGW_NR_EXECVE          221
#define PGW_NR_EXIT_GROUP      94
#define PGW_NR_KILL            129
#define PGW_NR_FCNTL           25
#define PGW_NR_FSYNC           82
#define PGW_NR_FDATASYNC       83
#define PGW_NR_FCHMOD          52
#define PGW_NR_FCHMODAT        53
#define PGW_NR_FCHOWN          55
#define PGW_NR_GETTIMEOFDAY    169
#define PGW_NR_FUTEX           98
#define PGW_NR_GETDENTS64      61
#define PGW_NR_CLOCK_GETTIME   113
#define PGW_NR_OPENAT          56
#define PGW_NR_MKDIRAT         34
#define PGW_NR_FCHOWNAT        54
#define PGW_NR_UNLINKAT        35
#define PGW_NR_NEWFSTATAT      79
#define PGW_NR_RENAMEAT        276
#define PGW_NR_READLINKAT      78
#define PGW_NR_FACCESSAT       48
#define PGW_NR_RENAMEAT2       276
#define PGW_NR_ACCEPT4         242
#define PGW_NR_DUP3            24
#define PGW_NR_GETRANDOM       278
#define PGW_NR_EXECVEAT        281
#define PGW_NR_STATX           291
#define PGW_NR_FSTAT           80
#define PGW_NR_FACCESSAT2      439
/* aarch64 has no 1:1 counterparts; emulated in resolve.c.              */
#define PGW_NR_ACCESS          (-1)
#define PGW_NR_FORK            (-1)
#define PGW_NR_PIPE            (-1)
#define PGW_NR_RENAME          (-1)
#define PGW_NR_MKDIR           (-1)
#define PGW_NR_UNLINK          (-1)
#define PGW_NR_READLINK        (-1)
#define PGW_NR_CHMOD           (-1)
#define PGW_NR_CHOWN           (-1)
#define PGW_NR_DUP2            (-1)
#define PGW_NR_EXECVEAT_SYS    281
#else
#error "unsupported architecture"
#endif

/* futex(2) operations used by the writer wake-up. */
#ifndef FUTEX_WAIT_PRIVATE
#define FUTEX_WAIT_PRIVATE 128
#endif
#ifndef FUTEX_WAKE_PRIVATE
#define FUTEX_WAKE_PRIVATE 129
#endif

#ifndef AT_FDCWD
#define AT_FDCWD (-100)
#endif
#ifndef AT_SYMLINK_NOFOLLOW
#define AT_SYMLINK_NOFOLLOW 0x100
#endif
#ifndef AT_EACCESS
#define AT_EACCESS 0x200
#endif

#endif /* PGW_SYSNUMS_H */
