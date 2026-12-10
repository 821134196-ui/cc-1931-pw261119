#define _GNU_SOURCE 1
#include <unistd.h>
#include <signal.h>
#include <dlfcn.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include "pgw_audit.h"
static volatile sig_atomic_t timed_out;
static void on_alarm(int s) { (void)s; timed_out = 1; }
int main(void)
{
    signal(SIGALRM, on_alarm);
    alarm(2);
    ssize_t r = write(-2, "x", 1);   /* EBADF; exercises wrapper chain */
    int e = errno;
    alarm(0);
    int (*st)(struct pgw_audit_status *) =
        (int (*)(struct pgw_audit_status *))dlsym(RTLD_DEFAULT, "pgw_audit_get_status");
    struct pgw_audit_status x; memset(&x, 0, sizeof x);
    if (st) st(&x);
    printf("r=%ld errno=%d timeout=%d loops=%llu attempted=%llu enq=%llu\n",
           (long)r, e, (int)timed_out,
           (unsigned long long)x.recursion_loops,
           (unsigned long long)x.events_attempted,
           (unsigned long long)x.events_enqueued);
    return 0;
}
