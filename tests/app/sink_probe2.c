#define _GNU_SOURCE 1
#include <stdio.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <string.h>
#include <dlfcn.h>
#include "pgw_audit.h"
int main(void)
{
    char buf[64]; memset(buf, 0, sizeof buf);
    int fd = open("/tmp/pgw_sink_probe", O_WRONLY|O_CREAT|O_TRUNC, 0600);
    write(fd, "zzz", 3);
    close(fd);
    /* Direct duplicate of the sink fd is not what we want; inspect /proc. */
    int (*s)(struct pgw_audit_status *) =
        (int (*)(struct pgw_audit_status *))dlsym(RTLD_DEFAULT, "pgw_audit_get_status");
    struct pgw_audit_status x; memset(&x,0,sizeof x); if (s) s(&x);
    printf("enq=%llu written=%llu werr=%llu rec=%u\n",
        (unsigned long long)x.events_enqueued, (unsigned long long)x.events_written,
        (unsigned long long)x.write_errors, x.record_enabled);
    return 0;
}
