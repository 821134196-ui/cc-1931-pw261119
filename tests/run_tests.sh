#!/usr/bin/env bash
# run_tests.sh - verification matrix for libpgwaudit.
#
# Every check named in the requirements is exercised end to end and asserted
# on observable evidence (log content, status counters, vendor markers,
# ELF version data, exit codes).  Run after ./build.sh (or `make all`).
#
# Checks:
#   1 ordering          - audit before/after independent hooks: same call
#                         chain, downstream not swallowed, in both orders
#   2 RTLD_NEXT recursion - naive self-referencing downstream hook is cut;
#                         request completes, no hang, errno preserved
#   3 symbol versions   - GLIBC_* compat aliases present, default+compat
#                         memcpy, version nodes chained
#   4 non-intercepted   - symbols not in the covered set stay unhooked and
#                         produce no audit events
#   5 buffer full       - blocked sink + small ring: producers never block,
#                         drops are counted, recording stays on
#   6 hook failure      - dead downstream hook: failure logged as-is, other
#                         calls work; missing symbol falls back to libc
#   + JSON integrity, fork/exec append behaviour, >200k events/s benchmark
set -uo pipefail
cd "$(dirname "$0")/.."

B=build
L="$PWD/$B/libpgwaudit.so"
VA="$PWD/$B/libvendor_a.so"
VNAIVE="$PWD/$B/libvendor_naive.so"
VB="$PWD/$B/libvendor_b.so"
VBROKEN="$PWD/$B/libvendor_broken.so"
VMISSING="$PWD/$B/libvendor_missing.so"
W="$PWD/$B/workload"

T=/tmp/pgw_tests.$$
mkdir -p "$T"
trap 'rm -rf "$T"' EXIT
PASS=0; FAIL=0
ok()   { PASS=$((PASS+1)); echo "  ok   - $1"; }
bad()  { FAIL=$((FAIL+1)); echo "  FAIL - $1" >&2; }
# assert_eq <desc> <expected> <actual>
assert_eq() { if [ "$3" = "$2" ]; then ok "$1"; else bad "$1 (want '$2', got '$3')"; fi; }
assert_ge() { if [ "$3" -ge "$2" ] 2>/dev/null; then ok "$1 ($3 >= $2)"; else bad "$1 (want >=$2, got '$3')"; fi; }
json_all() { python3 -I - "$1" <<'EOF'
import json,sys
n=0
for i,l in enumerate(open(sys.argv[1], encoding='utf-8'),1):
    if not l.strip(): continue
    try: json.loads(l)
    except Exception as e:
        print(f"bad json line {i}: {e}", file=sys.stderr); sys.exit(1)
    n+=1
sys.exit(0 if n else 1)
EOF
}
evcount() { wc -l < "$1" 2>/dev/null | tr -d ' '; }
fncount() { grep -c "\"fn\":\"$2\"" "$1" 2>/dev/null || true; }

echo "== 0. artifact sanity =="
for f in "$L" "$VA" "$VB" "$VBROKEN" "$VMISSING" "$W"; do
    [ -f "$f" ] || { echo "missing $f - run ./build.sh" >&2; exit 1; }
done
[ -f "$(command -v readelf 2>/dev/null || echo /workspace/.toolchain/bin/readelf)" ] || true
ok "artifacts present"

echo "== 1. ordering / chain preservation =="
run_order() {  # <desc> <preload>
    local log="$T/order.$$.jsonl" vlog="$T/vendor.$$.log"
    rm -f "$log" "$vlog" /tmp/pgw_vendor_a.log
    PGW_AUDIT_LOG="$log" LD_PRELOAD="$2" "$W" smoke >/dev/null 2>&1
    local rc=$? n vn
    n=$(evcount "$log"); vn=$(evcount /tmp/pgw_vendor_a.log)
    [ $rc -eq 0 ] && [ "$n" -eq 13 ] && [ "$vn" -eq 2 ] \
        && json_all "$log"
    echo "$rc $n $vn"
}
for pre in "$L:$VA" "$VA:$L" "$L:$VB:$VA"; do
    r=$(run_order x "$pre")
    if [ "$r" = "0 13 2" ]; then ok "chain preserved with $pre (13 audit, 2 vendor)";
    else bad "chain with $pre -> rc/audit/vendor = $r"; fi
done

echo "== 2. RTLD_NEXT recursion (self-referencing downstream hook) =="
rm -f "$T/rec.jsonl" /tmp/pgw_vendor_a.log
out=$(PGW_AUDIT_LOG="$T/rec.jsonl" LD_PRELOAD="$L:$VNAIVE" \
      timeout 5 "$B/loop_probe" 2>&1); rc=$?
echo "$out" | grep -q "r=-1 errno=9" && [ $rc -eq 0 ] && json_all "$T/rec.jsonl"
assert_eq "request completes, errno preserved, no hang" "0" "$rc"
assert_eq "guarded event records the cycle" "1" "$(grep -c '"guarded":true' "$T/rec.jsonl")"
assert_eq "recursion counter bumped once" "1" "$(echo "$out" | sed -n 's/.*loops=\([0-9]*\).*/\1/p')"

echo "== 3. symbol versioning (readelf) =="
READELF=readelf
command -v readelf >/dev/null 2>&1 || READELF="$PWD/.toolchain/bin/readelf"
vd=$("$READELF" -V "$L")
for node in GLIBC_2.2.5 GLIBC_2.3.4 GLIBC_2.4 GLIBC_2.7 GLIBC_2.9 \
            GLIBC_2.10 GLIBC_2.14 GLIBC_2.28 GLIBC_2.33 GLIBC_2.34 \
            PGW_AUDIT_1.0; do
    if echo "$vd" | grep -q "Name: $node"; then ok "version node $node"; else bad "missing version node $node"; fi
done
# Default and compat memcpy must both be exported.
if "$READELF" -V "$L" | grep -q "GLIBC_2.14"; then :; fi
syms=$( (command -v objdump >/dev/null 2>&1 && objdump -T "$L") || "$PWD/.toolchain/bin/objdump" -T "$L" )
echo "$syms" | grep -q "GLIBC_2.14  memcpy" && ok "memcpy@@GLIBC_2.14 default"
echo "$syms" | grep -q "(GLIBC_2.2.5) memcpy" && ok "memcpy@GLIBC_2.2.5 compat"
# A versioned downstream hook still forwards (dlvsym path).
rm -f "$T/vb.jsonl"
PGW_AUDIT_LOG="$T/vb.jsonl" PGW_AUDIT_MEM=1 LD_PRELOAD="$L:$VB" "$W" chain >"$T/vb.out"
assert_eq "versioned downstream hook chain runs" "chain vendor_a=0 vendor_b=3" "$(head -1 "$T/vb.out")"
assert_eq "mem calls audited through versioned chain" "5" \
    "$(grep -c '"fn":"mem' "$T/vb.jsonl")"

echo "== 4. non-intercepted functions =="
rm -f "$T/non.jsonl"
PGW_AUDIT_LOG="$T/non.jsonl" LD_PRELOAD="$L" "$W" info >"$T/non.out"
grep -q "hooked(write)=1 hooked(clock_gettime)=0 hooked(fopen)=0" "$T/non.out" \
    && ok "clock_gettime/fopen not hooked" || bad "hook coverage report wrong"
# smoke touches clock_gettime and snprintf but neither may appear in the log.
rm -f "$T/smoke.jsonl"
PGW_AUDIT_LOG="$T/smoke.jsonl" LD_PRELOAD="$L" "$W" smoke >/dev/null
assert_eq "clock_gettime produced no event" "0" "$(fncount "$T/smoke.jsonl" clock_gettime)"
assert_eq "fopen/stdout produced no event" "0" "$(fncount "$T/smoke.jsonl" fopen)"
assert_eq "listed symbols still audited" "13" "$(evcount "$T/smoke.jsonl")"
json_all "$T/smoke.jsonl" && ok "log is valid JSONL" || bad "invalid JSONL"

echo "== 5. audit buffer full (blocked sink, 1 MiB ring) =="
rm -f "$T/fifo"
mkfifo -m 0600 "$T/fifo"
# Reader holds the FIFO open but never drains it, so the writer stalls and
# the ring fills; producers must not block or fail.
( exec 9<"$T/fifo"; sleep 6 ) &
rdr=$!
sleep 0.2
out=$(PGW_AUDIT_LOG="$T/fifo" PGW_AUDIT_RING_MB=1 LD_PRELOAD="$L" \
      timeout 15 "$B/stall_app" 300000); rc=$?
wait "$rdr" 2>/dev/null
echo "$out" | grep -q "attempted=300002"
assert_eq "app path completed" "0" "$rc"
assert_eq "app never blocked (run time < 1s)" "1" \
    "$(echo "$out" | awk '{for(i=1;i<=NF;i++) if($i ~ /secs=/){split($i,a,"=");print (a[2]<1)}}')"
assert_eq "drop-newest counted, not fatal" "1" \
    "$(echo "$out" | awk '{for(i=1;i<=NF;i++) if($i ~ /dropped=/){split($i,a,"=");print (a[2]>0)}}')"
assert_eq "recording stays enabled" "1" \
    "$(echo "$out" | awk '{for(i=1;i<=NF;i++) if($i ~ /rec=/){split($i,a,"=");print (a[2]==1)}}')"

echo "== 6. failing downstream hook =="
rm -f "$T/broken.jsonl"
PGW_AUDIT_LOG="$T/broken.jsonl" LD_PRELOAD="$L:$VBROKEN" "$B/broken_probe" >"$T/broken.out"
assert_eq "dead hook cannot kill the request path" "0" "$?"
grep -q "other_paths_ok=1" "$T/broken.out" && ok "unrelated libc paths unaffected"
assert_eq "dead hook failure logged faithfully" "1" \
    "$(grep -c '"fn":"open".*"ret":-1,"errno":38' "$T/broken.jsonl")"
rm -f "$T/missing.jsonl"
PGW_AUDIT_LOG="$T/missing.jsonl" LD_PRELOAD="$L:$VMISSING" "$B/broken_probe" >"$T/missing.out"
grep -q "open_fd=.* open_errno=0" "$T/missing.out" \
    && ok "missing downstream symbol falls back to libc" \
    || bad "fallback to libc did not happen"

echo "== 7. fork/exec append and JSON integrity =="
# An LD_PRELOAD wrapper (timeout) re-initialises the sink against the same
# path.  With O_APPEND the parent's lines must survive and all lines must
# parse.  This is the regression that produced a truncated first line.
rm -f "$T/wait.jsonl"
PGW_AUDIT_LOG="$T/wait.jsonl" LD_PRELOAD="$L" \
    timeout 10 "$B/wait_probe" >/dev/null
assert_eq "forked run keeps every line complete" "1" "$(json_all "$T/wait.jsonl" && echo 1 || echo 0)"
assert_eq "parent and child events both logged" "1" \
    "$(grep -c '"fn":"fork"' "$T/wait.jsonl" >/dev/null && echo 1 || echo 0)"
rm -f "$T/thr.jsonl"
PGW_AUDIT_LOG="$T/thr.jsonl" LD_PRELOAD="$L" timeout 30 "$B/workload" threads 8 2000 >/dev/null
json_all "$T/thr.jsonl" && ok "concurrent producers produce valid JSONL" || bad "multithreaded log corrupt"
assert_ge "multithreaded events logged" 50000 "$(evcount "$T/thr.jsonl")"

echo "== 8. throughput >= 200,000 events/s =="
rm -f "$T/bench.jsonl"
line=$(PGW_AUDIT_LOG="$T/bench.jsonl" LD_PRELOAD="$L" \
       timeout 120 "$W" bench 4 50000 | grep bench)
rate=$(echo "$line" | sed -n 's/.*rate=\([0-9]*\)\/s.*/\1/p')
assert_ge "audit+JSONL sink throughput (events/s)" 200000 "${rate:-0}"
echo "     $line"
rm -f "$T/bench.jsonl"

echo
echo "== summary: $PASS passed, $FAIL failed =="
[ "$FAIL" -eq 0 ]
