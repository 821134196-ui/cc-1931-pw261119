/* stall_app.c - audit-buffer-full scenario.
 *
 * The log sink is a FIFO whose reader never drains, so the writer stalls
 * as soon as the pipe buffer is full.  The application keeps issuing
 * audited calls; once the ring is full new events are dropped.  The request
 * path must never block or fail, and the status counters must show the
 * loss.  Pass PGW_AUDIT_LOG=<fifo> PGW_AUDIT_RING_MB=1.
 */
#define _GNU_SOURCE 1
#include <unistd.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <time.h>
#include <dlfcn.h>
#include "pgw_audit.h"

int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 200000;
    struct timespec t0, t1;
    clock_gettime(CLOCK_MONOTONIC, &t0);
    /* Write to an fd that is open but not the terminal: /dev/null keeps
     * the test output readable while still generating audited calls. */
    int nullfd = open("/dev/null", O_WRONLY);
    if (nullfd < 0) return 2;
    for (int i = 0; i < n; i++) {
        ssize_t w = write(nullfd, "x", 1);
        if (w != 1) { printf("write failed at %d\n", i); return 2; }
    }
    close(nullfd);
    clock_gettime(CLOCK_MONOTONIC, &t1);
    printf("stall_app n=%d secs=%.3f\n", n,
           (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);

    int (*s)(struct pgw_audit_status *) =
        (int (*)(struct pgw_audit_status *))dlsym(RTLD_DEFAULT,
                                                  "pgw_audit_get_status");
    if (s) {
        struct pgw_audit_status x;
        memset(&x, 0, sizeof x);
        s(&x);
        printf("attempted=%llu enq=%llu dropped=%llu written=%llu "
               "lost=%llu stalled=%llu werr=%llu rec=%u\n",
               (unsigned long long)x.events_attempted,
               (unsigned long long)x.events_enqueued,
               (unsigned long long)x.events_dropped,
               (unsigned long long)x.events_written,
               (unsigned long long)x.events_lost,
               (unsigned long long)x.output_stalled,
               (unsigned long long)x.write_errors, x.record_enabled);
    }
    return 0;
}
