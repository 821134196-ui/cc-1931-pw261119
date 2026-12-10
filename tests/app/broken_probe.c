/* broken_probe.c - drive a dead downstream hook and check that unrelated
 * calls are unaffected, then report what the audit library saw. */
#define _GNU_SOURCE 1
#include <stdio.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <dlfcn.h>
#include "pgw_audit.h"

int main(void)
{
    errno = 0;
    int fd = open("/tmp/pgw_broken_probe", O_CREAT | O_WRONLY, 0600);
    int open_errno = errno;

    /* Unrelated libc paths must still work end to end. */
    int ok = 1;
    int pipefd[2];
    if (pipe(pipefd) != 0) ok = 0;
    else {
        if (write(pipefd[1], "abc", 3) != 3) ok = 0;
        char b[4] = {0};
        if (read(pipefd[0], b, 3) != 3 || strcmp(b, "abc")) ok = 0;
        close(pipefd[0]); close(pipefd[1]);
    }
    struct pgw_audit_status x;
    memset(&x, 0, sizeof x);
    int (*st)(struct pgw_audit_status *) =
        (int (*)(struct pgw_audit_status *))dlsym(RTLD_DEFAULT,
                                                  "pgw_audit_get_status");
    if (st) st(&x);
    printf("open_fd=%d open_errno=%d(untrusted dead hook) other_paths_ok=%d "
           "attempted=%llu enqueued=%llu written=%llu faults=%llu\n",
           fd, open_errno, ok,
           (unsigned long long)x.events_attempted,
           (unsigned long long)x.events_enqueued,
           (unsigned long long)x.events_written,
           (unsigned long long)x.recursion_loops);
    return ok ? 0 : 1;
}
