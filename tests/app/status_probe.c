#define _GNU_SOURCE 1
#include <unistd.h>
#include <dlfcn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "pgw_audit.h"
int main(int argc, char **argv)
{
    int n = argc > 1 ? atoi(argv[1]) : 10;
    for (int i = 0; i < n; i++)
        if (write(-2, "x", 1) != -1) return 2;   /* EBADF, still audited */
    for (int k = 0; k < 20; k++) {
        struct pgw_audit_status x; memset(&x, 0, sizeof x);
        int (*s)(struct pgw_audit_status *) = dlsym(RTLD_DEFAULT, "pgw_audit_get_status");
        if (s) s(&x);
        printf("t=%d attempt=%llu enq=%llu written=%llu lost=%llu werr=%llu stall=%llu rec=%u\n",
            k, (unsigned long long)x.events_attempted,
            (unsigned long long)x.events_enqueued,
            (unsigned long long)x.events_written,
            (unsigned long long)x.events_lost,
            (unsigned long long)x.write_errors,
            (unsigned long long)x.output_stalled, x.record_enabled);
        usleep(10000);
    }
    return 0;
}
