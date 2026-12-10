#define _GNU_SOURCE 1
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include "pgw_audit.h"
int main(void)
{
    const char *names[] = {"pgw_audit_get_status","pgw_audit_selftest","g_wrappers"};
    for (int i=0;i<3;i++) {
        void *p = dlsym(RTLD_DEFAULT, names[i]);
        printf("%s -> %p %s\n", names[i], p, p?"":"not found");
    }
    int (*s)(struct pgw_audit_status *) = dlsym(RTLD_DEFAULT, "pgw_audit_get_status");
    if (s) { struct pgw_audit_status x; memset(&x,0,sizeof x); int r=s(&x);
        printf("r=%d init=%u record=%u slots=%u bytes=%u attempted=%llu enq=%llu written=%llu\n",
            r,x.initialized,x.record_enabled,x.ring_slots,x.ring_bytes,
            (unsigned long long)x.events_attempted,(unsigned long long)x.events_enqueued,
            (unsigned long long)x.events_written); }
    unsigned (*st)(void) = dlsym(RTLD_DEFAULT, "pgw_audit_selftest");
    if (st) printf("selftest=0x%x\n", st());
    return 0;
}
