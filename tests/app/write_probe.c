#define _GNU_SOURCE 1
#include <unistd.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "pgw_audit.h"
int main(void)
{
    for (int i = 0; i < 10; i++)
        if (write(1, "x", 1) != 1) return 2;
    int (*s)(struct pgw_audit_status *) = dlsym(RTLD_DEFAULT, "pgw_audit_get_status");
    struct pgw_audit_status x; memset(&x, 0, sizeof x);
    if (s) s(&x);
    printf("\nattempted=%llu enq=%llu written=%llu rec=%u\n",
           (unsigned long long)x.events_attempted,
           (unsigned long long)x.events_enqueued,
           (unsigned long long)x.events_written, x.record_enabled);
    return 0;
}
