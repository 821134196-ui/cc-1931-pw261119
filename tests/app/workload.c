/*
 * workload.c - shared request-path driver used by the functional tests and
 * the benchmark.  Only plain libc calls; it knows nothing about the audit
 * library, so it can be run with any combination of LD_PRELOAD objects.
 */
#define _GNU_SOURCE 1
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#include <time.h>
#include <dlfcn.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/stat.h>
#include "pgw_audit.h"

/* Records the outcome of one request so the caller can assert on it. */
struct result {
    int ok;          /* all syscalls behaved as expected              */
    int open_fd;     /* fd returned by open("/tmp/pgw_probe")         */
    ssize_t wr;      /* bytes written on that fd                      */
    int bad_errno;   /* set if a libc call failed unexpectedly        */
};

static void *worker(void *arg)
{
    long iters = (long)arg;
    for (long i = 0; i < iters; i++) {
        char buf[32];
        snprintf(buf, sizeof buf, "%ld", i);
        (void)write(-1, buf, strlen(buf));   /* deliberate EINVAL/EBADF */
        int fd = open("/dev/null", O_WRONLY);
        if (fd >= 0) { (void)write(fd, buf, strlen(buf)); close(fd); }
        (void)access("/etc/hostname", R_OK);
        (void)stat("/tmp", &(struct stat){0});
    }
    return NULL;
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "smoke";
    volatile int vargv = argc;  /* keep argc alive across the mem* clobber test */
    (void)vargv;
    struct result res = {1, -1, -1, 0};

    if (!strcmp(mode, "smoke")) {
        int fd = open("/tmp/pgw_probe", O_CREAT | O_WRONLY | O_TRUNC, 0600);
        res.open_fd = fd;
        if (fd < 0) { res.ok = 0; res.bad_errno = errno; goto out; }
        res.wr = write(fd, "hello\n", 6);
        if (res.wr != 6) { res.ok = 0; res.bad_errno = errno; }
        close(fd);

        /* Network path: socket+connect to a listening loopback socket. */
        int lfd = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in a;
        memset(&a, 0, sizeof a);
        a.sin_family = AF_INET;
        a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        a.sin_port = 0;
        if (lfd >= 0 && bind(lfd, (struct sockaddr *)&a, sizeof a) == 0 &&
            listen(lfd, 4) == 0) {
            socklen_t alen = sizeof a;
            getsockname(lfd, (struct sockaddr *)&a, &alen);
            int cfd = socket(AF_INET, SOCK_STREAM, 0);
            if (cfd >= 0) {
                if (connect(cfd, (struct sockaddr *)&a, alen) != 0)
                    { res.ok = 0; res.bad_errno = errno; }
                int afd = accept(lfd, NULL, NULL);
                if (afd < 0) { res.ok = 0; res.bad_errno = errno; }
                else close(afd);
                close(cfd);
            }
        }
        if (lfd >= 0) close(lfd);

        /* A call that must remain untouched by all hooks. */
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        char tbuf[8];
        snprintf(tbuf, sizeof tbuf, "%ld", (long)ts.tv_sec); /* stdio path */
    } else if (!strcmp(mode, "chain")) {
        /* Exercise the memcpy/memset chain: with PGW_AUDIT_MEM=1 the audit
         * hooks them; vendor_b also wraps them.  Then report the vendors'
         * tick counters, which prove each layer actually ran. */
        char src[256], dst[256];
        memset(src, 0x5a, sizeof src);
        memcpy(dst, src, sizeof dst);
        memmove(dst, src, sizeof dst);
        memset(dst, 0, sizeof dst);
        volatile char sink = dst[1] + src[2];
        (void)sink;
        unsigned long (*va)(void) = dlsym(RTLD_DEFAULT, "vendor_a_ticks");
        unsigned long (*vb)(void) = dlsym(RTLD_DEFAULT, "vendor_b_ticks");
        unsigned long ta = va ? va() : 0, tb = vb ? vb() : 0;
        int fd = open("/tmp/pgw_probe", O_CREAT | O_WRONLY | O_TRUNC, 0600);
        if (fd >= 0) { write(fd, "hello\n", 6); close(fd); }
        printf("chain vendor_a=%lu vendor_b=%lu\n", ta, tb);
    } else if (!strcmp(mode, "threads")) {
        long nthreads = argc > 2 ? atol(argv[2]) : 8;
        long iters = argc > 3 ? atol(argv[3]) : 1000;
        pthread_t th[64];
        if (nthreads > 64) nthreads = 64;
        for (long i = 0; i < nthreads; i++)
            pthread_create(&th[i], NULL, worker, (void *)iters);
        for (long i = 0; i < nthreads; i++)
            pthread_join(th[i], NULL);
    } else if (!strcmp(mode, "bench")) {
        /* nthreads iters -> 4 audited calls per iteration */
        long nthreads = argc > 2 ? atol(argv[2]) : 4;
        long iters = argc > 3 ? atol(argv[3]) : 50000;
        pthread_t th[64];
        if (nthreads > 64) nthreads = 64;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        for (long i = 0; i < nthreads; i++)
            pthread_create(&th[i], NULL, worker, (void *)iters);
        for (long i = 0; i < nthreads; i++)
            pthread_join(th[i], NULL);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        double dt = (t1.tv_sec - t0.tv_sec) +
                    (t1.tv_nsec - t0.tv_nsec) / 1e9;
        long calls = nthreads * iters * 4;
        printf("bench calls=%ld seconds=%.3f rate=%.0f/s\n",
               calls, dt, calls / dt);
    } else if (!strcmp(mode, "sleep")) {
        /* For the ring-full test: hammer from threads while the sink is
         * blocked, then report how the app still progressed. */
        long iters = argc > 2 ? atol(argv[2]) : 200000;
        struct timespec t0, t1;
        clock_gettime(CLOCK_MONOTONIC, &t0);
        worker((void *)iters);
        clock_gettime(CLOCK_MONOTONIC, &t1);
        printf("sleep-path done in %.3f s\n",
               (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) / 1e9);
    } else if (!strcmp(mode, "info")) {
        /* Print what the audit library says about itself.  RTLD_DEFAULT
         * covers the LD_PRELOAD case; the dlopen fallback covers a process
         * that was started without it. */
        const char *names[] = {"pgw_audit_get_status", "pgw_audit_selftest",
                               "pgw_audit_symbol_hooked", "g_wrappers"};
        int (*s)(struct pgw_audit_status *) = NULL;
        unsigned (*st)(void) = NULL;
        int (*hooked)(const char *) = NULL;
        for (unsigned i = 0; i < sizeof names / sizeof names[0]; i++)
            (void)dlsym(RTLD_DEFAULT, names[i]);
        if (!(s = (int (*)(struct pgw_audit_status *))
                  dlsym(RTLD_DEFAULT, "pgw_audit_get_status"))) {
            void *h = dlopen("libpgwaudit.so", RTLD_LAZY);
            if (h)
                s = (int (*)(struct pgw_audit_status *))
                    dlsym(h, "pgw_audit_get_status");
            if (!s) {
                printf("no audit library loaded\n");
                goto out;
            }
        }
        st = (unsigned (*)(void))dlsym(RTLD_DEFAULT, "pgw_audit_selftest");
        hooked = (int (*)(const char *))
            dlsym(RTLD_DEFAULT, "pgw_audit_symbol_hooked");
        struct pgw_audit_status x;
        memset(&x, 0, sizeof x);
        s(&x);
        printf("init=%u record=%u slots=%u bytes=%u attempted=%llu enq=%llu drop=%llu written=%llu lost=%llu fb=%llu stall=%llu loops=%llu fail=%llu allocfail=%llu\n",
               x.initialized, x.record_enabled, x.ring_slots, x.ring_bytes,
               (unsigned long long)x.events_attempted,
               (unsigned long long)x.events_enqueued,
               (unsigned long long)x.events_dropped,
               (unsigned long long)x.events_written,
               (unsigned long long)x.events_lost,
               (unsigned long long)x.fallbacks,
               (unsigned long long)x.output_stalled,
               (unsigned long long)x.recursion_loops,
               (unsigned long long)x.resolve_failures,
               (unsigned long long)x.ring_allocation_failures);
        if (st) printf("selftest=0x%x\n", st());
        if (hooked)
            printf("hooked(write)=%d hooked(clock_gettime)=%d hooked(fopen)=%d\n",
                   hooked("write"), hooked("clock_gettime"), hooked("fopen"));
    }

out:
    printf("result ok=%d fd=%d wr=%ld errno=%d\n",
           res.ok, res.open_fd, (long)res.wr, res.bad_errno);
    return res.ok ? 0 : 1;
}
