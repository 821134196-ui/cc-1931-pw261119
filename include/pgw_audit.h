/*
 * pgw_audit.h - public introspection API for the payment-gateway libc audit
 * interposer.
 *
 * The library itself is loaded through LD_PRELOAD; applications never need
 * to link against this header.  Monitoring / verification tooling can call
 * the functions below through dlsym() on the loaded object.
 *
 * All exported entry points are async-safe with respect to the audited
 * process: they only read immutable state or atomics and never allocate.
 */
#ifndef PGW_AUDIT_H
#define PGW_AUDIT_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define PGW_AUDIT_ABI_VERSION 1u

/* Bits returned by pgw_audit_selftest(). */
#define PGW_SELFTEST_RESOLVE_OK     0x0001u /* RTLD_NEXT chain resolved    */
#define PGW_SELFTEST_SELF_DETECTED  0x0002u /* self-pointer rejected       */
#define PGW_SELFTEST_LOOP_GUARDED   0x0004u /* depth guard engaged         */
#define PGW_SELFTEST_FALLBACK_OK    0x0008u /* raw syscall fallback works  */
#define PGW_SELFTEST_RING_OK        0x0010u /* ring accepted an event      */
#define PGW_SELFTEST_NO_RECURSION   0x0020u /* no unbounded re-entry       */

struct pgw_audit_status {
    uint32_t abi_version;      /* PGW_AUDIT_ABI_VERSION                  */
    uint32_t initialized;      /* 1 once the plugin finished init        */
    uint32_t record_enabled;   /* 1 if events are being recorded         */
    uint32_t mem_hooks_enabled;/* 1 if memcpy/memmove/memset are audited */
    uint32_t ring_bytes;       /* bytes actually allocated for the ring  */
    uint32_t ring_slots;       /* number of 256-byte slots               */
    uint32_t self_preload_index; /* LD_PRELOAD/load-order index, or -1   */
    uint32_t reserved0;
    uint64_t events_attempted; /* calls that wanted to be recorded       */
    uint64_t events_enqueued;  /* events accepted by the ring            */
    uint64_t events_dropped;   /* ring full / disabled                   */
    uint64_t events_written;   /* events rendered to the log             */
    uint64_t events_lost;      /* gaps detected by the writer            */
    uint64_t write_errors;     /* failed log writes                      */
    uint64_t output_stalled;   /* batches discarded while output stalled */
    uint64_t recursion_loops;  /* depth/self guard engagements           */
    uint64_t fallbacks;        /* raw-syscall fallback invocations       */
    uint64_t resolve_failures; /* dlsym/dlvsym failures                  */
    uint64_t ring_allocation_failures;
    uint64_t fork_resets;      /* child-side state resets after fork     */
    uint64_t sampled_out;      /* calls skipped by the sampling knob     */
    uint64_t reserved1[3];
};

/* Fills *out with a consistent-ish snapshot.  Returns 0 on success. */
int pgw_audit_get_status(struct pgw_audit_status *out);

/* 1 if `name` is one of the interposed functions (unversioned name). */
int pgw_audit_symbol_hooked(const char *name);

/* Static comma-separated list of interposed functions, grouped by symbol
 * version.  Never NULL.  The returned buffer is immutable for the life of
 * the process. */
const char *pgw_audit_function_list(void);

/* Static newline-separated coverage report: every interposed symbol plus
 * the symbols documented as intentionally not intercepted. */
const char *pgw_audit_coverage_report(void);

/* Exercises RTLD_NEXT resolution, self-pointer rejection, the depth guard
 * and the ring, without writing application-visible log records for the
 * probe itself.  Returns a mask of PGW_SELFTEST_* bits, or 0 if the plugin
 * was not initialized.  Safe to call repeatedly. */
unsigned pgw_audit_selftest(void);

#ifdef __cplusplus
}
#endif

#endif /* PGW_AUDIT_H */
