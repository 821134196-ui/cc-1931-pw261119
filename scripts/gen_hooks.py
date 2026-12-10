#!/usr/bin/env python3
"""Generate the interposition wrappers, version script and coverage data.

The table below is the single source of truth for the hooked surface:
name, glibc symbol version, signature template, renderer class and flags.
Everything else (C wrappers, .symver aliases, ld version script and the
runtime coverage report) is derived from it, so the ABI surface can never
drift from the manifest.

Run:  python3 scripts/gen_hooks.py --out generated/
"""
import argparse
import os
import sys

# ---------------------------------------------------------------------------
# Signature templates.  Each entry describes the exact glibc ABI we found in
# libc.so.6's dynamic symbol table (see docs/namespaces.md).  `args` is the
# initializer for the 4 renderer slots, `extra` names the capture source.
# ---------------------------------------------------------------------------
SIGS = {}


def sig(name, ret, params, ntype, call, args, render, nargs,
        extra=None, cap=None, note="", sep=None):
    SIGS[name] = dict(ret=ret, params=params, ntype=ntype, call=call,
                      args=args, render=render, nargs=nargs, extra=extra,
                      cap=cap, note=note, sep=sep)


# --- fd core ---------------------------------------------------------------
sig("i_fd", "int", "int fd", "int (*)(int)", "next(fd)",
    "{(uint64_t)(int64_t)fd}", "PGW_R_FD", 1)
sig("i_fd2", "int", "int oldfd_, int newfd_", "int (*)(int, int)",
    "next(oldfd_, newfd_)",
    "{(uint64_t)(int64_t)oldfd_, (uint64_t)(int64_t)newfd_}",
    "PGW_R_FD2", 2)
sig("i_fd3", "int", "int oldfd_, int newfd_, int flags_",
    "int (*)(int, int, int)", "next(oldfd_, newfd_, flags_)",
    "{(uint64_t)(int64_t)oldfd_, (uint64_t)(int64_t)newfd_}",
    "PGW_R_FD2", 2)
sig("i_fd_cmd_v", "int", "int fd, int cmd, ...", "int (*)(int, int, ...)",
    "next(fd, cmd, arg)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)cmd}", "PGW_R_FD_FLAGS", 2,
    note="variadic; third arg fetched with va_arg")
sig("i_fd_req_v", "int", "int fd, unsigned long req, ...",
    "int (*)(int, unsigned long, ...)", "next(fd, req, arg)",
    "{(uint64_t)(int64_t)fd, (uint64_t)req}", "PGW_R_FD_FLAGS", 2,
    note="variadic ioctl; third arg fetched with va_arg")
sig("i_fd_i", "int", "int fd, int x", "int (*)(int, int)", "next(fd, x)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)x}", "PGW_R_FD_FLAGS", 2)

# --- basic I/O -------------------------------------------------------------
sig("ss_fd_buf_n", "ssize_t", "int fd, void *buf, size_t n",
    "ssize_t (*)(int, void *, size_t)", "next(fd, buf, n)",
    "{(uint64_t)(int64_t)fd, (uint64_t)n}", "PGW_R_FD_LEN", 2,
    cap=("buf", "n"))
sig("ss_fd_cbuf_n", "ssize_t", "int fd, const void *buf, size_t n",
    "ssize_t (*)(int, const void *, size_t)", "next(fd, buf, n)",
    "{(uint64_t)(int64_t)fd, (uint64_t)n}", "PGW_R_FD_LEN", 2,
    cap=("buf", "n"))
sig("ss_fd_buf_n_off", "ssize_t", "int fd, void *buf, size_t n, off_t off",
    "ssize_t (*)(int, void *, size_t, off_t)", "next(fd, buf, n, off)",
    "{(uint64_t)(int64_t)fd, (uint64_t)off, (uint64_t)n}", "PGW_R_FD_OFF", 3,
    cap=("buf", "n"))
sig("ss_fd_cbuf_n_off", "ssize_t",
    "int fd, const void *buf, size_t n, off_t off",
    "ssize_t (*)(int, const void *, size_t, off_t)", "next(fd, buf, n, off)",
    "{(uint64_t)(int64_t)fd, (uint64_t)off, (uint64_t)n}", "PGW_R_FD_OFF", 3,
    cap=("buf", "n"))
sig("ss_iov", "ssize_t", "int fd, const struct iovec *iov, int cnt",
    "ssize_t (*)(int, const struct iovec *, int)", "next(fd, iov, cnt)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)cnt}", "PGW_R_IOV", 2)
sig("ss_iov_off", "ssize_t",
    "int fd, const struct iovec *iov, int cnt, off_t off",
    "ssize_t (*)(int, const struct iovec *, int, off_t)",
    "next(fd, iov, cnt, off)",
    "{(uint64_t)(int64_t)fd, (uint64_t)off, (uint64_t)(int64_t)cnt}",
    "PGW_R_PREADV", 3)
sig("off_fd_off_whence", "off_t", "int fd, off_t off, int whence",
    "off_t (*)(int, off_t, int)", "next(fd, off, whence)",
    "{(uint64_t)(int64_t)fd, (uint64_t)off, (uint64_t)(int64_t)whence}",
    "PGW_R_FD_OFF", 3)
sig("i_fd_off", "int", "int fd, off_t len", "int (*)(int, off_t)",
    "next(fd, len)",
    "{(uint64_t)(int64_t)fd, (uint64_t)len}", "PGW_R_FD_LEN", 2)
sig("i_path_off", "int", "const char *path, off_t len",
    "int (*)(const char *, off_t)", "next(path, len)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)len}", "PGW_R_PATH", 1,
    extra=("path",))

# --- open family -----------------------------------------------------------
sig("i_path_flags_v", "int", "const char *path, int flags, ...",
    "int (*)(const char *, int, ...)", "next(path, flags, mode)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)(int64_t)flags, (uint64_t)mode}",
    "PGW_R_PATH_FLAGS", 3, extra=("path",),
    note="variadic; mode read only when O_CREAT/O_TMPFILE")
sig("i_path_mode", "int", "const char *path, mode_t mode",
    "int (*)(const char *, mode_t)", "next(path, mode)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)0, (uint64_t)mode}",
    "PGW_R_PATH_FLAGS", 3, extra=("path",))
sig("i_dirfd_path_flags_v", "int",
    "int dirfd, const char *path, int flags, ...",
    "int (*)(int, const char *, int, ...)",
    "next(dirfd, path, flags, mode)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, "
    "(uint64_t)(int64_t)flags, (uint64_t)mode}",
    "PGW_R_DIRFD_PATH", 4, extra=("path",),
    note="variadic; mode read only when O_CREAT/O_TMPFILE")
sig("i_path_flags", "int", "const char *path, int flags",
    "int (*)(const char *, int)", "next(path, flags)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)(int64_t)flags}",
    "PGW_R_PATH_FLAGS", 2, extra=("path",))
sig("i_dirfd_path_flags", "int", "int dirfd, const char *path, int flags",
    "int (*)(int, const char *, int)", "next(dirfd, path, flags)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, "
    "(uint64_t)(int64_t)flags}", "PGW_R_DIRFD_PATH", 3, extra=("path",))

# --- path metadata / mutation ---------------------------------------------
sig("i_path", "int", "const char *path", "int (*)(const char *)", "next(path)",
    "{(uint64_t)(uintptr_t)path}", "PGW_R_PATH", 1, extra=("path",))
sig("i_path_path", "int", "const char *old, const char *new_",
    "int (*)(const char *, const char *)", "next(old, new_)",
    "{(uint64_t)(uintptr_t)old, (uint64_t)(uintptr_t)new_}", "PGW_R_PATH2", 2,
    extra=("path2",))
sig("i_dirfd_path_dirfd_path", "int",
    "int od_, const char *old, int nd_, const char *new_",
    "int (*)(int, const char *, int, const char *)",
    "next(od_, old, nd_, new_)",
    "{(uint64_t)(int64_t)od_, (uint64_t)(int64_t)nd_, "
    "(uint64_t)(uintptr_t)old, (uint64_t)(uintptr_t)new_}",
    "PGW_R_DIRFD_PATH2", 4, extra=("path2",),
    sep=", 0")
sig("i_dirfd_path_dirfd_path_flags", "int",
    "int od_, const char *old, int nd_, const char *new_, unsigned flags",
    "int (*)(int, const char *, int, const char *, unsigned)",
    "next(od_, old, nd_, new_, flags)",
    "{(uint64_t)(int64_t)od_, (uint64_t)(int64_t)nd_, "
    "(uint64_t)(uintptr_t)old, (uint64_t)(uintptr_t)new_}",
    "PGW_R_DIRFD_PATH2", 4, extra=("path2",),
    sep=", 0")
sig("i_path_mode", "int", "const char *path, mode_t mode",
    "int (*)(const char *, mode_t)", "next(path, mode)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)mode}", "PGW_R_PATH_FLAGS", 2,
    extra=("path",))
sig("i_fd_mode", "int", "int fd, mode_t mode", "int (*)(int, mode_t)",
    "next(fd, mode)",
    "{(uint64_t)(int64_t)fd, (uint64_t)mode}", "PGW_R_FD_FLAGS", 2)
sig("i_dirfd_path_mode", "int", "int dirfd, const char *path, mode_t mode",
    "int (*)(int, const char *, mode_t)", "next(dirfd, path, mode)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, (uint64_t)mode}",
    "PGW_R_DIRFD_PATH", 3, extra=("path",))
sig("i_dirfd_path_mode_flags", "int",
    "int dirfd, const char *path, mode_t mode, int flags",
    "int (*)(int, const char *, mode_t, int)", "next(dirfd, path, mode, flags)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, (uint64_t)mode, "
    "(uint64_t)(int64_t)flags}", "PGW_R_DIRFD_PATH", 4, extra=("path",))
sig("i_path_uid_gid", "int", "const char *path, uid_t uid, gid_t gid",
    "int (*)(const char *, uid_t, gid_t)", "next(path, uid, gid)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)uid, (uint64_t)gid}",
    "PGW_R_PATH_ID", 3, extra=("path",))
sig("i_fd_uid_gid", "int", "int fd, uid_t uid, gid_t gid",
    "int (*)(int, uid_t, gid_t)", "next(fd, uid, gid)",
    "{(uint64_t)(int64_t)fd, (uint64_t)uid, (uint64_t)gid}",
    "PGW_R_FD_ID", 3)
sig("i_path_flags2", "int", "const char *path, int flags",
    "int (*)(const char *, int)", "next(path, flags)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)(int64_t)flags}",
    "PGW_R_PATH_FLAGS", 2, extra=("path",))
sig("ss_path_buf_n", "ssize_t", "const char *path, char *buf, size_t n",
    "ssize_t (*)(const char *, char *, size_t)", "next(path, buf, n)",
    "{(uint64_t)(uintptr_t)path, (uint64_t)n}", "PGW_R_PATH_BUF", 2,
    extra=("path",))
sig("ss_dirfd_path_buf_n", "ssize_t",
    "int dirfd, const char *path, char *buf, size_t n",
    "ssize_t (*)(int, const char *, char *, size_t)",
    "next(dirfd, path, buf, n)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, (uint64_t)n}",
    "PGW_R_PATH_BUF", 3, extra=("path",))

# --- stat ------------------------------------------------------------------
sig("i_path_stat", "int", "const char *path, struct stat *st",
    "int (*)(const char *, struct stat *)", "next(path, st)",
    "{(uint64_t)(uintptr_t)path}", "PGW_R_STAT_PATH", 1, extra=("path",))
sig("i_fd_stat", "int", "int fd, struct stat *st",
    "int (*)(int, struct stat *)", "next(fd, st)",
    "{(uint64_t)(int64_t)fd}", "PGW_R_STAT_FD", 1)
sig("i_dirfd_path_stat_flags", "int",
    "int dirfd, const char *path, struct stat *st, int flags",
    "int (*)(int, const char *, struct stat *, int)",
    "next(dirfd, path, st, flags)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, "
    "(uint64_t)(int64_t)flags}", "PGW_R_DIRFD_PATH", 3, extra=("path",))
sig("i_dirfd_path_mask_statx", "int",
    "int dirfd, const char *path, int flags, unsigned mask, struct statx *st",
    "int (*)(int, const char *, int, unsigned, struct statx *)",
    "next(dirfd, path, flags, mask, st)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, "
    "(uint64_t)(int64_t)flags}", "PGW_R_DIRFD_PATH", 3, extra=("path",))
sig("i_ver_path_stat", "int", "int ver, const char *path, struct stat *st",
    "int (*)(int, const char *, struct stat *)", "next(ver, path, st)",
    "{(uint64_t)(uintptr_t)path}", "PGW_R_STAT_PATH", 1, extra=("path",))
sig("i_ver_fd_stat", "int", "int ver, int fd, struct stat *st",
    "int (*)(int, int, struct stat *)", "next(ver, fd, st)",
    "{(uint64_t)(int64_t)fd}", "PGW_R_STAT_FD", 1)
sig("i_ver_dirfd_path_stat_flags", "int",
    "int ver, int dirfd, const char *path, struct stat *st, int flags",
    "int (*)(int, int, const char *, struct stat *, int)",
    "next(ver, dirfd, path, st, flags)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, "
    "(uint64_t)(int64_t)flags}", "PGW_R_DIRFD_PATH", 3, extra=("path",))

# --- sockets ---------------------------------------------------------------
sig("i_sock3", "int", "int domain, int type, int proto",
    "int (*)(int, int, int)", "next(domain, type, proto)",
    "{(uint64_t)(int64_t)domain, (uint64_t)(int64_t)type, "
    "(uint64_t)(int64_t)proto}", "PGW_R_SOCK2", 3)
sig("i_sock_pair", "int", "int domain, int type, int proto, int *sv",
    "int (*)(int, int, int, int *)", "next(domain, type, proto, sv)",
    "{(uint64_t)(int64_t)domain, (uint64_t)(int64_t)type, "
    "(uint64_t)(int64_t)proto}", "PGW_R_SOCK2", 3)
sig("i_fd_sa_len", "int", "int fd, const struct sockaddr *sa, socklen_t len",
    "int (*)(int, const struct sockaddr *, socklen_t)", "next(fd, sa, len)",
    "{(uint64_t)(int64_t)fd, (uint64_t)len, (uint64_t)(uintptr_t)sa}",
    "PGW_R_SOCKADDR", 3, extra=("sockaddr", "sa", "len"))
sig("i_fd_sa_lenptr", "int", "int fd, struct sockaddr *sa, socklen_t *len",
    "int (*)(int, struct sockaddr *, socklen_t *)",
    "next(fd, sa, len)", "{(uint64_t)(int64_t)fd, (uint64_t)(len ? *len : 0), "
    "(uint64_t)(uintptr_t)sa}", "PGW_R_SOCKADDR", 3,
    extra=("sockaddr_ptr", "sa", "len"))
sig("i_fd_sa_lenptr_flags", "int",
    "int fd, struct sockaddr *sa, socklen_t *len, int flags",
    "int (*)(int, struct sockaddr *, socklen_t *, int)",
    "next(fd, sa, len, flags)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(len ? *len : 0), "
    "(uint64_t)(uintptr_t)sa}", "PGW_R_SOCKADDR", 3,
    extra=("sockaddr_ptr", "sa", "len"))
sig("ss_fd_cbuf_n_flags", "ssize_t",
    "int fd, const void *buf, size_t n, int flags",
    "ssize_t (*)(int, const void *, size_t, int)", "next(fd, buf, n, flags)",
    "{(uint64_t)(int64_t)fd, (uint64_t)n}",
    "PGW_R_FD_LEN", 2, cap=("buf", "n"))
sig("ss_fd_buf_n_flags", "ssize_t",
    "int fd, void *buf, size_t n, int flags",
    "ssize_t (*)(int, void *, size_t, int)", "next(fd, buf, n, flags)",
    "{(uint64_t)(int64_t)fd, (uint64_t)n}",
    "PGW_R_FD_LEN", 2, cap=("buf", "n"))
sig("ss_fd_cbuf_n_flags_sa", "ssize_t",
    "int fd, const void *buf, size_t n, int flags,"
    " const struct sockaddr *sa, socklen_t len",
    "ssize_t (*)(int, const void *, size_t, int,"
    " const struct sockaddr *, socklen_t)",
    "next(fd, buf, n, flags, sa, len)",
    "{(uint64_t)(int64_t)fd, (uint64_t)n, (uint64_t)(uintptr_t)sa}",
    "PGW_R_SOCKADDR", 3, extra=("sockaddr", "sa", "len"), cap=("buf", "n"))
sig("ss_fd_buf_n_flags_sa", "ssize_t",
    "int fd, void *buf, size_t n, int flags, struct sockaddr *sa,"
    " socklen_t *len",
    "ssize_t (*)(int, void *, size_t, int, struct sockaddr *, socklen_t *)",
    "next(fd, buf, n, flags, sa, len)",
    "{(uint64_t)(int64_t)fd, (uint64_t)n, (uint64_t)(uintptr_t)sa}",
    "PGW_R_SOCKADDR", 3,
    extra=("sockaddr_ptr", "sa", "len"), cap=("buf", "n"))
sig("ss_fd_msghdr_flags", "ssize_t",
    "int fd, const struct msghdr *msg, int flags",
    "ssize_t (*)(int, const struct msghdr *, int)", "next(fd, msg, flags)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)flags}",
    "PGW_R_FD_FLAGS", 2)
sig("ss_fd_msghdr_flags_rw", "ssize_t",
    "int fd, struct msghdr *msg, int flags",
    "ssize_t (*)(int, struct msghdr *, int)", "next(fd, msg, flags)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)flags}",
    "PGW_R_FD_FLAGS", 2)
sig("i_sockopt", "int",
    "int fd, int level, int optname, const void *optval, socklen_t optlen",
    "int (*)(int, int, int, const void *, socklen_t)",
    "next(fd, level, optname, optval, optlen)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)level, "
    "(uint64_t)(int64_t)optname}", "PGW_R_SOCK_OPT", 3)
sig("i_sockopt_get", "int",
    "int fd, int level, int optname, void *optval, socklen_t *optlen",
    "int (*)(int, int, int, void *, socklen_t *)",
    "next(fd, level, optname, optval, optlen)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)level, "
    "(uint64_t)(int64_t)optname}", "PGW_R_SOCK_OPT", 3)
sig("i_fd_int", "int", "int fd, int how", "int (*)(int, int)",
    "next(fd, how)",
    "{(uint64_t)(int64_t)fd, (uint64_t)(int64_t)how}", "PGW_R_FD_FLAGS", 2)

# --- pipe / process --------------------------------------------------------
sig("i_fdarr", "int", "int *fds", "int (*)(int *)", "next(fds)",
    "{0}", "PGW_R_NONE", 0)
sig("i_fdarr_flags", "int", "int *fds, int flags", "int (*)(int *, int)",
    "next(fds, flags)", "{(uint64_t)(int64_t)flags}", "PGW_R_MISC", 1)
sig("pid_void", "pid_t", "void", "pid_t (*)(void)", "next()", "{0}",
    "PGW_R_NONE", 0, note="no raw fallback: clone() needs full thread setup")
sig("i_path_argv", "int",
    "const char *path, char *const argv[], char *const envp[]",
    "int (*)(const char *, char *const[], char *const[])",
    "next(path, argv, envp)", "{(uint64_t)(uintptr_t)path}", "PGW_R_PATH", 1,
    extra=("path",))
sig("i_dirfd_path_argv_flags", "int",
    "int dirfd, const char *path, char *const argv[], char *const envp[],"
    " int flags",
    "int (*)(int, const char *, char *const[], char *const[], int)",
    "next(dirfd, path, argv, envp, flags)",
    "{(uint64_t)(int64_t)dirfd, (uint64_t)(uintptr_t)path, "
    "(uint64_t)(int64_t)flags}", "PGW_R_DIRFD_PATH", 3, extra=("path",))
sig("i_pid_int", "int", "pid_t pid, int sig", "int (*)(pid_t, int)",
    "next(pid, sig)",
    "{(uint64_t)(int64_t)pid, (uint64_t)(int64_t)sig}", "PGW_R_PROC", 2)

# --- memory ----------------------------------------------------------------
sig("p_p_p_n", "void *", "void *d, const void *s, size_t n",
    "void *(*)(void *, const void *, size_t)", "next(d, s, n)",
    "{(uint64_t)(uintptr_t)d, (uint64_t)(uintptr_t)s, (uint64_t)n}",
    "PGW_R_MEM", 3, cap=("s", "n"))
sig("p_p_int_n", "void *", "void *d, int c, size_t n",
    "void *(*)(void *, int, size_t)", "next(d, c, n)",
    "{(uint64_t)(uintptr_t)d, (uint64_t)(int64_t)c, (uint64_t)n}",
    "PGW_R_MEM", 3, cap=("d", "n"))
sig("i_p_p_n", "int", "const void *a, const void *b, size_t n",
    "int (*)(const void *, const void *, size_t)", "next(a, b, n)",
    "{(uint64_t)(uintptr_t)a, (uint64_t)(uintptr_t)b, (uint64_t)n}",
    "PGW_R_MEM", 3)
sig("p_p_p_n_n", "void *", "void *d, const void *s, size_t n, size_t dn",
    "void *(*)(void *, const void *, size_t, size_t)", "next(d, s, n, dn)",
    "{(uint64_t)(uintptr_t)d, (uint64_t)(uintptr_t)s, (uint64_t)n}",
    "PGW_R_MEM", 3)
sig("p_p_int_n_n", "void *", "void *d, int c, size_t n, size_t dn",
    "void *(*)(void *, int, size_t, size_t)", "next(d, c, n, dn)",
    "{(uint64_t)(uintptr_t)d, (uint64_t)(int64_t)c, (uint64_t)n}",
    "PGW_R_MEM", 3)


# ---------------------------------------------------------------------------
# The hooked surface.  (name, version, alias, sig, flags, default)
# A name listed twice gets one wrapper per version; the higher version is the
# default (@@) export, the lower one the GLIBC compat (@) alias.
# Flags: M mem*, R raw fallback, D danger capture, C cmd-style, F fixed shim.
# ---------------------------------------------------------------------------
S = [
    # fd core
    ("close", "GLIBC_2.2.5", "close", "i_fd", "R"),
    ("dup", "GLIBC_2.2.5", "dup", "i_fd", "R"),
    ("dup2", "GLIBC_2.2.5", "dup2", "i_fd2", "R"),
    ("dup3", "GLIBC_2.9", "dup3", "i_fd3", "R"),
    ("fcntl", "GLIBC_2.2.5", "fcntl", "i_fd_cmd_v", "RC"),
    ("fcntl64", "GLIBC_2.28", "fcntl64", "i_fd_cmd_v", "RC"),
    ("ioctl", "GLIBC_2.2.5", "ioctl", "i_fd_req_v", "RC"),
    # basic I/O
    ("read", "GLIBC_2.2.5", "read", "ss_fd_buf_n", "R"),
    ("write", "GLIBC_2.2.5", "write", "ss_fd_cbuf_n", "RD"),
    ("pread", "GLIBC_2.2.5", "pread", "ss_fd_buf_n_off", "R"),
    ("pread64", "GLIBC_2.2.5", "pread64", "ss_fd_buf_n_off", "R"),
    ("pwrite", "GLIBC_2.2.5", "pwrite", "ss_fd_cbuf_n_off", "RD"),
    ("pwrite64", "GLIBC_2.2.5", "pwrite64", "ss_fd_cbuf_n_off", "RD"),
    ("readv", "GLIBC_2.2.5", "readv", "ss_iov", "R"),
    ("writev", "GLIBC_2.2.5", "writev", "ss_iov", "RD"),
    ("preadv", "GLIBC_2.10", "preadv", "ss_iov_off", "R"),
    ("pwritev", "GLIBC_2.10", "pwritev", "ss_iov_off", "RD"),
    ("lseek", "GLIBC_2.2.5", "lseek", "off_fd_off_whence", "R"),
    ("lseek64", "GLIBC_2.2.5", "lseek64", "off_fd_off_whence", "R"),
    ("fsync", "GLIBC_2.2.5", "fsync", "i_fd", "R"),
    ("fdatasync", "GLIBC_2.2.5", "fdatasync", "i_fd", "R"),
    ("ftruncate", "GLIBC_2.2.5", "ftruncate", "i_fd_off", "R"),
    ("truncate", "GLIBC_2.2.5", "truncate", "i_path_off", "R"),
    # open family
    ("open", "GLIBC_2.2.5", "open", "i_path_flags_v", "R"),
    ("open64", "GLIBC_2.2.5", "open64", "i_path_flags_v", "R"),
    ("creat", "GLIBC_2.2.5", "creat", "i_path_mode", "R"),
    ("creat64", "GLIBC_2.2.5", "creat64", "i_path_mode", "R"),
    ("openat", "GLIBC_2.4", "openat", "i_dirfd_path_flags_v", "R"),
    ("openat64", "GLIBC_2.4", "openat64", "i_dirfd_path_flags_v", "R"),
    ("__open_2", "GLIBC_2.7", "open_2", "i_path_flags", "RF"),
    ("__open64_2", "GLIBC_2.7", "open64_2", "i_path_flags", "RF"),
    ("__openat_2", "GLIBC_2.7", "openat_2", "i_dirfd_path_flags", "RF"),
    ("__openat64_2", "GLIBC_2.7", "openat64_2", "i_dirfd_path_flags", "RF"),
    # path metadata / mutation
    ("unlink", "GLIBC_2.2.5", "unlink", "i_path", "R"),
    ("unlinkat", "GLIBC_2.4", "unlinkat", "i_dirfd_path_flags", "R"),
    ("rename", "GLIBC_2.2.5", "rename", "i_path_path", "R"),
    ("renameat", "GLIBC_2.4", "renameat", "i_dirfd_path_dirfd_path", "R"),
    ("renameat2", "GLIBC_2.28", "renameat2",
     "i_dirfd_path_dirfd_path_flags", "R"),
    ("mkdir", "GLIBC_2.2.5", "mkdir", "i_path_mode", "R"),
    ("mkdirat", "GLIBC_2.4", "mkdirat", "i_dirfd_path_mode", "R"),
    ("rmdir", "GLIBC_2.2.5", "rmdir", "i_path", "R"),
    ("chmod", "GLIBC_2.2.5", "chmod", "i_path_mode", "R"),
    ("fchmod", "GLIBC_2.2.5", "fchmod", "i_fd_mode", "R"),
    ("chown", "GLIBC_2.2.5", "chown", "i_path_uid_gid", "R"),
    ("fchown", "GLIBC_2.2.5", "fchown", "i_fd_uid_gid", "R"),
    ("access", "GLIBC_2.2.5", "access", "i_path_flags2", "R"),
    ("faccessat", "GLIBC_2.4", "faccessat", "i_dirfd_path_mode_flags", "R"),
    ("readlink", "GLIBC_2.2.5", "readlink", "ss_path_buf_n", "R"),
    ("readlinkat", "GLIBC_2.4", "readlinkat", "ss_dirfd_path_buf_n", "R"),
    ("stat", "GLIBC_2.33", "stat", "i_path_stat", "R"),
    ("stat64", "GLIBC_2.33", "stat64", "i_path_stat", "R"),
    ("lstat", "GLIBC_2.33", "lstat", "i_path_stat", "R"),
    ("lstat64", "GLIBC_2.33", "lstat64", "i_path_stat", "R"),
    ("fstat", "GLIBC_2.33", "fstat", "i_fd_stat", "R"),
    ("fstat64", "GLIBC_2.33", "fstat64", "i_fd_stat", "R"),
    ("fstatat", "GLIBC_2.33", "fstatat", "i_dirfd_path_stat_flags", "R"),
    ("fstatat64", "GLIBC_2.33", "fstatat64", "i_dirfd_path_stat_flags", "R"),
    ("statx", "GLIBC_2.28", "statx", "i_dirfd_path_mask_statx", "R"),
    ("__xstat", "GLIBC_2.2.5", "xstat", "i_ver_path_stat", "RF"),
    ("__lxstat", "GLIBC_2.2.5", "lxstat", "i_ver_path_stat", "RF"),
    ("__fxstat", "GLIBC_2.2.5", "fxstat", "i_ver_fd_stat", "RF"),
    ("__fxstatat", "GLIBC_2.4", "fxstatat",
     "i_ver_dirfd_path_stat_flags", "RF"),
    # sockets
    ("socket", "GLIBC_2.2.5", "socket", "i_sock3", "R"),
    ("socketpair", "GLIBC_2.2.5", "socketpair", "i_sock_pair", "R"),
    ("connect", "GLIBC_2.2.5", "connect", "i_fd_sa_len", "R"),
    ("bind", "GLIBC_2.2.5", "bind", "i_fd_sa_len", "R"),
    ("listen", "GLIBC_2.2.5", "listen", "i_fd_i", "R"),
    ("accept", "GLIBC_2.2.5", "accept", "i_fd_sa_lenptr", "R"),
    ("accept4", "GLIBC_2.10", "accept4", "i_fd_sa_lenptr_flags", "R"),
    ("send", "GLIBC_2.2.5", "send", "ss_fd_cbuf_n_flags", "RD"),
    ("sendto", "GLIBC_2.2.5", "sendto", "ss_fd_cbuf_n_flags_sa", "RD"),
    ("sendmsg", "GLIBC_2.2.5", "sendmsg", "ss_fd_msghdr_flags", "RD"),
    ("recv", "GLIBC_2.2.5", "recv", "ss_fd_buf_n_flags", "R"),
    ("recvfrom", "GLIBC_2.2.5", "recvfrom", "ss_fd_buf_n_flags_sa", "R"),
    ("recvmsg", "GLIBC_2.2.5", "recvmsg", "ss_fd_msghdr_flags_rw", "R"),
    ("shutdown", "GLIBC_2.2.5", "shutdown", "i_fd_int", "R"),
    ("setsockopt", "GLIBC_2.2.5", "setsockopt", "i_sockopt", "R"),
    ("getsockopt", "GLIBC_2.2.5", "getsockopt", "i_sockopt_get", "R"),
    ("getsockname", "GLIBC_2.2.5", "getsockname", "i_fd_sa_lenptr", "R"),
    ("getpeername", "GLIBC_2.2.5", "getpeername", "i_fd_sa_lenptr", "R"),
    # pipe / process
    ("pipe", "GLIBC_2.2.5", "pipe", "i_fdarr", "R"),
    ("pipe2", "GLIBC_2.9", "pipe2", "i_fdarr_flags", "R"),
    ("fork", "GLIBC_2.2.5", "fork", "pid_void", ""),
    ("vfork", "GLIBC_2.2.5", "vfork", "pid_void", ""),
    ("execve", "GLIBC_2.2.5", "execve", "i_path_argv", "R"),
    ("execveat", "GLIBC_2.34", "execveat", "i_dirfd_path_argv_flags", "R"),
    ("kill", "GLIBC_2.2.5", "kill", "i_pid_int", "R"),
    # memory (opt-in)
    ("memcpy", "GLIBC_2.14", "memcpy_214", "p_p_p_n", "M"),
    ("memcpy", "GLIBC_2.2.5", "memcpy_225", "p_p_p_n", "M"),
    ("memmove", "GLIBC_2.2.5", "memmove", "p_p_p_n", "M"),
    ("memset", "GLIBC_2.2.5", "memset", "p_p_int_n", "M"),
    ("memcmp", "GLIBC_2.2.5", "memcmp", "i_p_p_n", "M"),
    ("__memcpy_chk", "GLIBC_2.3.4", "memcpy_chk", "p_p_p_n_n", "MF"),
    ("__memmove_chk", "GLIBC_2.3.4", "memmove_chk", "p_p_p_n_n", "MF"),
    ("__memset_chk", "GLIBC_2.3.4", "memset_chk", "p_p_int_n_n", "MF"),
]

# Functions deliberately not intercepted, with the reason.  Reported by
# pgw_audit_coverage_report() so operators know what a clean log cannot show.
NOT_HOOKED = [
    ("syscall", "generic varargs entry; hooking it double-counts every "
                "other call and cannot know the target ABI"),
    ("openat2/clone3/close_range", "present only on newer glibc than the "
     "build host; absent symbols cannot be interposed portably"),
    ("stdio (fopen/fread/fwrite/printf/...)", "buffered; the underlying "
     "read/write syscalls are audited instead, not per stdio call"),
    ("*_nocancel internals", "private GLIBC_PRIVATE ABI, not part of the "
     "public interposition contract"),
    ("pthread_create/mutex/cond", "synchronisation primitives; not request "
     "I/O. Thread creation is still observable via clone(2) in strace"),
    ("clock_gettime/gettimeofday", "extremely hot; would dominate the ring "
     "and add latency. Timestamps come from rdtsc"),
    ("dlopen/dlsym", "loader API; audited only indirectly (file opens)"),
    ("io_uring_*", "not a libc symbol; requires syscall-level tracing"),
    ("__libc_start_main", "process bootstrap, not request-path I/O"),
    ("mmap/munmap/mprotect", "memory management; not payment request I/O "
     "and very hot"),
    ("sendmmsg/recvmmsg", "batched socket calls; individual sendmsg/recvmsg "
     "inside the batch are not re-entered by libc"),
    ("memchr/strlen/str*", "pure computation with no side effects; auditing "
     "them adds cost without security value"),
    ("mem* events when PGW_AUDIT_MEM=0", "data hooks are opt-in: the "
     "memcpy/memmove/memset wrappers stay in the chain (forwarding always "
     "works) but emit no events unless PGW_AUDIT_MEM=1 at run time"),
]


def c_escape(s):
    """Escape for a C string literal: backslash first, then quote, then the
    newline/tab characters the coverage text contains."""
    return (s.replace("\\", "\\\\").replace('"', '\\"')
             .replace("\n", "\\n").replace("\t", "\\t"))


def gen(args):
    out = args.out
    os.makedirs(out, exist_ok=True)

    # ---- validate & compute default markers ------------------------------
    seen = {}
    for name, ver, alias, sg, flags in S:
        if sg not in SIGS:
            sys.exit("unknown signature %s for %s" % (sg, name))
        seen.setdefault(name, []).append(ver)
    versions = {}
    for name, vers in seen.items():
        for v in vers:
            versions.setdefault(v, []).append(name)

    def vkey(v):
        parts = v.replace("GLIBC_", "").split(".")
        return tuple(int(x) for x in parts)

    # ---- version script --------------------------------------------------
    # Nodes inherit in ascending order, mirroring glibc's ladder so that a
    # reference to GLIBC_2.14 can also bind a write@GLIBC_2.2.5 export.
    vs = []
    vs.append("PGW_AUDIT_1.0 {")
    vs.append("  global: pgw_audit_get_status; pgw_audit_symbol_hooked;")
    vs.append("          pgw_audit_function_list; pgw_audit_coverage_report;")
    vs.append("          pgw_audit_selftest; g_wrappers; pgw_wrappers_size;")
    vs.append("  local: *;")
    vs.append("};")
    prev = None
    for v in sorted(versions, key=vkey):
        names = sorted(set(versions[v]))
        body = " ".join(n + ";" for n in names)
        if prev is None:
            vs.append("%s { global: %s };" % (v, body))
        else:
            vs.append("%s { global: %s } %s;" % (v, body, prev))
        prev = v
    with open(os.path.join(out, "exports.map"), "w") as f:
        f.write("/* generated by scripts/gen_hooks.py - do not edit */\n")
        f.write("\n".join(vs) + "\n")

    # ---- manifest / wrappers --------------------------------------------
    hdr = []
    hdr.append("/* generated by scripts/gen_hooks.py - do not edit */")
    hdr.append("#define _GNU_SOURCE 1")
    hdr.append("#define _LARGEFILE64_SOURCE 1")
    hdr.append("#include <stddef.h>")
    hdr.append("#include <stdint.h>")
    hdr.append("#include <stdarg.h>")
    hdr.append("#include <sys/types.h>")
    hdr.append("#include <sys/stat.h>")
    hdr.append("#include <sys/socket.h>")
    hdr.append("#include <sys/uio.h>")
    hdr.append("#include <fcntl.h>")
    hdr.append('#include "pgw_internal.h"')
    hdr.append("")
    hdr.append("/* libc-internal entry points without public prototypes */")
    hdr.append("extern int __open_2(const char *, int);")
    hdr.append("extern int __open64_2(const char *, int);")
    hdr.append("extern int __openat_2(int, const char *, int);")
    hdr.append("extern int __openat64_2(int, const char *, int);")
    hdr.append("extern int __xstat(int, const char *, struct stat *);")
    hdr.append("extern int __lxstat(int, const char *, struct stat *);")
    hdr.append("extern int __fxstat(int, int, struct stat *);")
    hdr.append("extern int __fxstatat(int, int, const char *,"
               " struct stat *, int);")
    hdr.append("extern void *__memcpy_chk(void *, const void *, size_t,"
               " size_t);")
    hdr.append("extern void *__memmove_chk(void *, const void *, size_t,"
               " size_t);")
    hdr.append("extern void *__memset_chk(void *, int, size_t, size_t);")
    hdr.append("")
    for sg in sorted(set(sg for (_n, _v, _a, sg, _f) in S)):
        named = SIGS[sg]["ntype"].replace("(*)", "(*pgw_ft_%s_t)" % sg)
        hdr.append("typedef %s;" % named)
    hdr.append("")
    hdr.append("/* raw-syscall fallback implementations (fallbacks.c) */")
    for i, (name, ver, alias, sg, flags) in enumerate(S):
        hdr.append("long pgw_fb_%s(long, long, long, long, long, long);"
                   % alias)
    hdr.append("")
    for (name, ver, alias, sg, flags) in S:
        hdr.append("PGW_EXPORT %s pgw_hook_%s(%s);"
                   % (SIGS[sg]["ret"], alias, SIGS[sg]["params"]))
    hdr.append("")
    hdr.append("PGW_EXPORT extern const void *const g_wrappers[];")
    hdr.append("PGW_EXPORT extern const uint32_t pgw_wrappers_size;")
    body = []
    idx = 1
    for name, ver, alias, sg, flags in S:
        spec = SIGS[sg]
        ret = spec["ret"]
        params = spec["params"]
        ftype = "pgw_ft_%s_t" % sg
        call = spec["call"]
        arglist = call[call.index("("):] if "(" in call else "()"
        arginit = spec["args"]
        render = spec["render"]
        nargs = spec["nargs"]
        mem = "M" in flags
        danger = "D" in flags
        rawok = "R" in flags
        body.append("/* %d: %s@%s render=%s%s%s */" % (
            idx, name, ver, render,
            " mem" if mem else "",
            " danger" if danger else ""))
        body.append("PGW_EXPORT %s pgw_hook_%s(%s)" % (ret, alias, params))
        body.append("{")
        if sg in ("i_fd_cmd_v", "i_fd_req_v"):
            body.append("    va_list ap;")
            body.append("    unsigned long arg;")
            body.append("    va_start(ap, %s);" % ("cmd" if sg == "i_fd_cmd_v" else "req"))
            body.append("    arg = va_arg(ap, unsigned long);")
            body.append("    va_end(ap);")
        if sg in ("i_path_flags_v", "i_dirfd_path_flags_v"):
            body.append("    mode_t mode = 0;")
            body.append("    if (flags & (O_CREAT | O_TMPFILE)) {")
            body.append("        va_list ap; va_start(ap, flags);")
            body.append("        mode = (mode_t)va_arg(ap, int);")
            body.append("        va_end(ap);")
            body.append("    }")
        body.append("    struct pgw_frame fr;")
        if mem:
            body.append("    if (!pgw_mem_sample()) {")
            body.append("        %s next0 = (%s)pgw_next_load(%d);"
                        % (ftype, ftype, idx))
            body.append("        int se = errno;")
            body.append("        %s r0 = next0 ? next0%s : (%s)pgw_no_fallback(%d);"
                        % (ret, arglist, ret, idx))
            body.append("        errno = se;")
            body.append("        return r0;")
            body.append("    }")
        # enter frame (timer + depth + call ids); returns 1 if audited
        body.append("    int on = pgw_frame_enter(&fr, %d);" % idx)
        body.append("    %s next = (%s)0;" % (ftype, ftype))
        body.append("    if (PGW_LIKELY(!pgw_guard_now(&fr) ||\n"
                    "                   !(on & PGW_FR_LIMIT)))")
        body.append("        next = (%s)pgw_next_load(%d);" % (ftype, idx))
        body.append("    int saved_errno = errno;")
        body.append("    int rerr = 0;")
        body.append("    %s r;" % ret)
        body.append("    if (PGW_UNLIKELY(!next)) {")
        body.append("        __atomic_add_fetch(&g_state.counter_fallback, 1,"
                     " __ATOMIC_RELAXED);")
        if rawok:
            body.append("        long rr = pgw_fb_%s(%s);" % (alias, fallback_args(sg, call)))
            body.append("        r = (%s)rr;" % ret)
            body.append("        rerr = rr == -1 ? errno : 0;")
        else:
            body.append("        r = (%s)pgw_no_fallback(%d);" % (ret, idx))
            body.append("        rerr = ENOSYS;")
        body.append("    } else {")
        body.append("        errno = 0;")
        body.append("        r = next%s;" % arglist)
        body.append("        rerr = errno;")
        body.append("    }")
        body.append("    pgw_frame_leave(&fr);")
        body.append("    if (PGW_LIKELY(!(on & PGW_FR_AUDIT))) {")
        body.append("        errno = rerr ? rerr : saved_errno;")
        body.append("        return r;")
        body.append("    }")
        body.append("    uint64_t rv[4] = %s;" % arginit)
        if spec["cap"]:
            body.append("    const void *cap_p = (const void *)%s;" % spec["cap"][0])
            body.append("    size_t cap_n = (size_t)%s;" % spec["cap"][1])
        else:
            body.append("    const void *cap_p = 0; size_t cap_n = 0;")
        body.append("    struct pgw_slot ev;")
        body.append("    pgw_capture(&ev, %d, (long)r, rerr, rv, cap_p, cap_n, %d);"
                    % (idx, 1 if spec.get("sep") else 0))
        body.append("    pgw_emit(&fr, &ev);")
        body.append("    /* Preserve errno like libc: a call that failed set it; a")
        body.append("     * successful call leaves the caller's value untouched. */")
        body.append("    errno = rerr ? rerr : saved_errno;")
        body.append("    return r;")
        body.append("}")
        body.append("")
        idx += 1

    body.append("/* The self-detection table is the array itself: every entry is")
    body.append(" * the plain wrapper symbol, not a versioned alias, so its address")
    body.append(" * matches what dlsym(RTLD_NEXT) returns when it resolves back to")
    body.append(" * this object.  Entry 0 is the unused 1-based slot. */")
    body.append("PGW_EXPORT const void *const g_wrappers[] = {")
    body.append("    0,")
    for (name, ver, alias, sg, flags) in S:
        body.append("    (const void *)&pgw_hook_%s," % alias)
    body.append("};")
    body.append("PGW_EXPORT const uint32_t pgw_wrappers_size = %d;" % (len(S) + 1))
    body.append("")
    body.append("const uint32_t g_symbol_count = %d;" % len(S))
    body.append("const struct pgw_sym g_symbols[] = {")
    idx = 1
    for name, ver, alias, sg, flags in S:
        spec = SIGS[sg]
        is_def = 1 if vkey(ver) == max(vkey(v) for v in seen[name]) else 0
        fbits = 0
        if "M" in flags: fbits |= 0x01
        if "R" in flags: fbits |= 0x02
        if "D" in flags: fbits |= 0x04
        if "C" in flags: fbits |= 0x08
        if "F" in flags: fbits |= 0x10
        body.append('    {"%s","%s","%s",%d,%s,0x%02x,%d},'
                    % (name, alias, ver, is_def, spec["render"], fbits,
                       spec["nargs"]))
        idx += 1
    body.append("};")
    body.append("")

    # ---- aliases (one .symver per export) -------------------------------
    for name, ver, alias, sg, flags in S:
        is_def = 1 if vkey(ver) == max(vkey(v) for v in seen[name]) else 0
        body.append('__asm__(".symver pgw_hook_%s,%s%s%s");'
                    % (alias, name, "@@" if is_def else "@", ver))
    body.append("")
    with open(os.path.join(out, "aliases.c"), "w") as f:
        # Kept as a documented placeholder: the .symver directives live in
        # hooks.c so the alias target is defined in the same object file.
        f.write("/* generated by scripts/gen_hooks.py - do not edit */\n"
                "/* .symver aliases are emitted at the end of hooks.c */\n")

    # ---- coverage -------------------------------------------------------
    cv = []
    cv.append("/* generated by scripts/gen_hooks.py - do not edit */")
    cv.append("static const char g_function_list[] =")
    groups = []
    for v in sorted(versions, key=vkey):
        groups.append("%s: %s" % (v, " ".join(sorted(set(versions[v])))))
    line = "\n".join(groups)
    cv.append('    "%s";' % c_escape(line))
    cv.append("")
    cv.append("static const char g_coverage_report[] =")
    covlines = ["hooked %d symbols in %d glibc version nodes:"
                % (len(S), len(versions))]
    for v in sorted(versions, key=vkey):
        covlines.append("  %s: %s" % (v, " ".join(sorted(set(versions[v])))))
    covlines.append("")
    covlines.append("intentionally NOT intercepted (and why):")
    for name, why in NOT_HOOKED:
        covlines.append("  - %s: %s" % (name, why))
    covlines.append("")
    covlines.append("raw-syscall fallback coverage per symbol:")
    for name, ver, alias, sg, flags in S:
        if "R" in flags:
            covlines.append("  %s@%s: fallback present" % (name, ver))
        elif "M" in flags:
            covlines.append("  %s@%s: no fallback (pure memory op; "
                            "downstream libc cannot be skipped)" % (name, ver))
        else:
            covlines.append("  %s@%s: no fallback (documented)" % (name, ver))
    text = "\n".join(covlines)
    # split into chunks of ~900 bytes to stay within string literal limits
    chunks = [text[i:i + 900] for i in range(0, len(text), 900)]
    parts = []
    for ch in chunks:
        esc = ch.replace("\\", "\\\\").replace('"', '\\"')
        esc = esc.replace("\n", "\\n")
        parts.append('    "%s"' % esc)
    cv.append("    " + "\n".join(parts) + ";")
    with open(os.path.join(out, "coverage.h"), "w") as f:
        f.write("\n".join(cv) + "\n")

    with open(os.path.join(out, "hooks.c"), "w") as f:
        f.write("\n".join(hdr) + "\n" + "\n".join(body) + "\n")

    # ---- machine-readable manifest (for tests/docs) ---------------------
    with open(os.path.join(out, "symbols.txt"), "w") as f:
        for name, ver, alias, sg, flags in S:
            f.write("%s %s %s\n" % (name, ver, alias))
    print("generated %d wrappers over %d version nodes into %s"
          % (len(S), len(versions), out))


def fallback_args(sg, call):
    """Cast the forwarded arguments to long for the per-symbol fallback.

    Every fallback implementation takes six long registers and only touches
    the ones its ABI uses; missing arguments are padded with zero."""
    inner = call[call.index("(") + 1:call.rindex(")")]
    parts = [p.strip() for p in inner.split(",")] if inner.strip() else []
    while len(parts) < 6:
        parts.append("0")
    return ", ".join("(long)(%s)" % p for p in parts[:6])


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", default="generated")
    gen(ap.parse_args())
