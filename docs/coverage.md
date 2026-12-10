# Coverage

`pgw_audit_coverage_report()` is produced from `scripts/gen_hooks.py`, the
single source of truth for the hooked surface. Tooling can read the full
text through the exported API:

```c
const char *(*report)(void) = dlsym(RTLD_DEFAULT,
                                    "pgw_audit_coverage_report");
puts(report());
```

## Hooked symbols

```
GLIBC_2.2.5: __fxstat __lxstat __xstat accept access bind chmod chown close connect creat creat64 dup dup2 execve fchmod fchown fcntl fdatasync fork fsync ftruncate getpeername getsockname getsockopt ioctl kill listen lseek lseek64 memcmp memcpy memmove memset mkdir open open64 pipe pread pread64 pwrite pwrite64 read readlink readv recv recvfrom recvmsg rename rmdir send sendmsg sendto setsockopt shutdown socket socketpair truncate unlink vfork write writev
GLIBC_2.3.4: __memcpy_chk __memmove_chk __memset_chk
GLIBC_2.4: __fxstatat faccessat mkdirat openat openat64 readlinkat renameat unlinkat
GLIBC_2.7: __open64_2 __open_2 __openat64_2 __openat_2
GLIBC_2.9: dup3 pipe2
GLIBC_2.10: accept4 preadv pwritev
GLIBC_2.14: memcpy
GLIBC_2.28: fcntl64 renameat2 statx
GLIBC_2.33: fstat fstat64 fstatat fstatat64 lstat lstat64 stat stat64
GLIBC_2.34: execveat
```

## Full coverage report

intentionally NOT intercepted (and why):
  - syscall: generic varargs entry; hooking it double-counts every other call and cannot know the target ABI
  - openat2/clone3/close_range: present only on newer glibc than the build host; absent symbols cannot be interposed portably
  - stdio (fopen/fread/fwrite/printf/...): buffered; the underlying read/write syscalls are audited instead, not per stdio call
  - *_nocancel internals: private GLIBC_PRIVATE ABI, not part of the public interposition contract
  - pthread_create/mutex/cond: synchronisation primitives; not request I/O. Thread creation is still observable via clone(2) in strace
  - clock_gettime/gettimeofday: extremely hot; would dominate the ring and add latency. Timestamps come from rdtsc
  - dlopen/dlsym: loader API; audited only indirectly (file opens)
  - io_uring_*: not a libc symbol; requires syscall-level tracing
  - __libc_start_main: process bootstrap, not request-path I/O
  - mmap/munmap/mprotect: memory management; not payment request I/O and very hot
  - sendmmsg/recvmmsg: batched socket calls; individual sendmsg/recvmsg inside the batch are not re-entered by libc
  - memchr/strlen/str*: pure computation with no side effects; auditing them adds cost without security value
  - mem* events when PGW_AUDIT_MEM=0: data hooks are opt-in: the memcpy/memmove/memset wrappers stay in the chain (forwarding always works) but emit no events unless PGW_AUDIT_MEM=1 at run time


## Raw-syscall fallbacks

Every symbol tagged `R` in the manifest has a syscall-level fallback used
only when the downstream chain cannot be resolved:

```
  close@GLIBC_2.2.5: fallback present
  dup@GLIBC_2.2.5: fallback present
  dup2@GLIBC_2.2.5: fallback present
  dup3@GLIBC_2.9: fallback present
  fcntl@GLIBC_2.2.5: fallback present
  fcntl64@GLIBC_2.28: fallback present
  ioctl@GLIBC_2.2.5: fallback present
  read@GLIBC_2.2.5: fallback present
  write@GLIBC_2.2.5: fallback present
  pread@GLIBC_2.2.5: fallback present
  pread64@GLIBC_2.2.5: fallback present
  pwrite@GLIBC_2.2.5: fallback present
  pwrite64@GLIBC_2.2.5: fallback present
  readv@GLIBC_2.2.5: fallback present
  writev@GLIBC_2.2.5: fallback present
  preadv@GLIBC_2.10: fallback present
  pwritev@GLIBC_2.10: fallback present
  lseek@GLIBC_2.2.5: fallback present
  lseek64@GLIBC_2.2.5: fallback present
  fsync@GLIBC_2.2.5: fallback present
  fdatasync@GLIBC_2.2.5: fallback present
  ftruncate@GLIBC_2.2.5: fallback present
  truncate@GLIBC_2.2.5: fallback present
  open@GLIBC_2.2.5: fallback present
  open64@GLIBC_2.2.5: fallback present
  creat@GLIBC_2.2.5: fallback present
  creat64@GLIBC_2.2.5: fallback present
  openat@GLIBC_2.4: fallback present
  openat64@GLIBC_2.4: fallback present
  __open_2@GLIBC_2.7: fallback present
  __open64_2@GLIBC_2.7: fallback present
  __openat_2@GLIBC_2.7: fallback present
  __openat64_2@GLIBC_2.7: fallback present
  unlink@GLIBC_2.2.5: fallback present
  unlinkat@GLIBC_2.4: fallback present
  rename@GLIBC_2.2.5: fallback present
  renameat@GLIBC_2.4: fallback present
  renameat2@GLIBC_2.28: fallback present
  mkdir@GLIBC_2.2.5: fallback present
  mkdirat@GLIBC_2.4: fallback present
  rmdir@GLIBC_2.2.5: fallback present
  chmod@GLIBC_2.2.5: fallback present
  fchmod@GLIBC_2.2.5: fallback present
  chown@GLIBC_2.2.5: fallback present
  fchown@GLIBC_2.2.5: fallback present
  access@GLIBC_2.2.5: fallback present
  faccessat@GLIBC_2.4: fallback present
  readlink@GLIBC_2.2.5: fallback present
  readlinkat@GLIBC_2.4: fallback present
  stat@GLIBC_2.33: fallback present
  stat64@GLIBC_2.33: fallback present
  lstat@GLIBC_2.33: fallback present
  lstat64@GLIBC_2.33: fallback present
  fstat@GLIBC_2.33: fallback present
  fstat64@GLIBC_2.33: fallback present
  fstatat@GLIBC_2.33: fallback present
  fstatat64@GLIBC_2.33: fallback present
  statx@GLIBC_2.28: fallback present
  __xstat@GLIBC_2.2.5: fallback present
  __lxstat@GLIBC_2.2.5: fallback present
  __fxstat@GLIBC_2.2.5: fallback present
  __fxstatat@GLIBC_2.4: fallback present
  socket@GLIBC_2.2.5: fallback present
  socketpair@GLIBC_2.2.5: fallback present
  connect@GLIBC_2.2.5: fallback present
  bind@GLIBC_2.2.5: fallback present
  listen@GLIBC_2.2.5: fallback present
  accept@GLIBC_2.2.5: fallback present
  accept4@GLIBC_2.10: fallback present
  send@GLIBC_2.2.5: fallback present
  sendto@GLIBC_2.2.5: fallback present
  sendmsg@GLIBC_2.2.5: fallback present
  recv@GLIBC_2.2.5: fallback present
  recvfrom@GLIBC_2.2.5: fallback present
  recvmsg@GLIBC_2.2.5: fallback present
  shutdown@GLIBC_2.2.5: fallback present
  setsockopt@GLIBC_2.2.5: fallback present
  getsockopt@GLIBC_2.2.5: fallback present
  getsockname@GLIBC_2.2.5: fallback present
  getpeername@GLIBC_2.2.5: fallback present
  pipe@GLIBC_2.2.5: fallback present
  pipe2@GLIBC_2.9: fallback present
  fork@GLIBC_2.2.5: no fallback (documented)
  vfork@GLIBC_2.2.5: no fallback (documented)
  execve@GLIBC_2.2.5: fallback present
  execveat@GLIBC_2.34: fallback present
  kill@GLIBC_2.2.5: fallback present
  memcpy@GLIBC_2.14: no fallback (pure memory op; downstream libc cannot be skipped)
  memcpy@GLIBC_2.2.5: no fallback (pure memory op; downstream libc cannot be skipped)
  memmove@GLIBC_2.2.5: no fallback (pure memory op; downstream libc cannot be skipped)
  memset@GLIBC_2.2.5: no fallback (pure memory op; downstream libc cannot be skipped)
  memcmp@GLIBC_2.2.5: no fallback (pure memory op; downstream libc cannot be skipped)
  __memcpy_chk@GLIBC_2.3.4: no fallback (pure memory op; downstream libc cannot be skipped)
  __memmove_chk@GLIBC_2.3.4: no fallback (pure memory op; downstream libc cannot be skipped)
  __memset_chk@GLIBC_2.3.4: no fallback (pure memory op; downstream libc cannot be skipped)
```
