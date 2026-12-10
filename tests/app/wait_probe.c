#define _GNU_SOURCE 1
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <string.h>
#include <dlfcn.h>
#include "pgw_audit.h"
int main(void)
{
    int fd = open("/dev/null", O_WRONLY);
    for (int i = 0; i < 100; i++) write(fd, "x", 1);
    close(fd);
    for (int t = 0; t < 10; t++) {
        usleep(100000);
        int (*s)(struct pgw_audit_status *) = (int (*)(struct pgw_audit_status *))
            dlsym(RTLD_DEFAULT, "pgw_audit_get_status");
        struct pgw_audit_status x; memset(&x, 0, sizeof x);
        if (s) s(&x);
        printf("t=%d enq=%llu written=%llu werr=%llu stall=%llu rec=%u\n", t,
            (unsigned long long)x.events_enqueued, (unsigned long long)x.events_written,
            (unsigned long long)x.write_errors, (unsigned long long)x.output_stalled,
            x.record_enabled);
    }
    return 0;
}
