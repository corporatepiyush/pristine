#!/usr/bin/env bash
# Attach-sampling profiler built on lldb + gawk.
#
# Usage:
#   tools/lldb_sample.sh --exe ./pristine_prof --samples 20 --interval-ms 40 \
#       --out reports/profile.txt -- /tmp/fib32.lisp
#
# The target is built with -O -g for useful names. Adjusting the sample count
# and interval trades runtime for resolution. Works on macOS and Linux (ptrace
# permissions may be required in containers).
set -euo pipefail

exe=""
samples=20
interval_ms=40
warmup_ms=500
out=""
top=40
lldb_bin="${LLDB:-lldb}"
args=()

while [[ $# -gt 0 ]]; do
    case "$1" in
        --exe) exe="$2"; shift 2 ;;
        --samples) samples="$2"; shift 2 ;;
        --interval-ms) interval_ms="$2"; shift 2 ;;
        --warmup-ms) warmup_ms="$2"; shift 2 ;;
        --out) out="$2"; shift 2 ;;
        --top) top="$2"; shift 2 ;;
        --lldb) lldb_bin="$2"; shift 2 ;;
        --) shift; args=("$@"); break ;;
        -*)
            echo "unknown option: $1" >&2
            exit 2
            ;;
        *)
            echo "unexpected argument: $1 (put program args after --)" >&2
            exit 2
            ;;
    esac
done

if [[ -z "$exe" ]]; then
    echo "usage: $0 --exe <binary> [options] -- [program args]" >&2
    exit 2
fi
if [[ ! -x "$exe" ]]; then
    echo "not executable: $exe" >&2
    exit 2
fi
if ! command -v gawk >/dev/null 2>&1; then
    echo "gawk is required for aggregation" >&2
    exit 2
fi

tmpdir="$(mktemp -d "${TMPDIR:-/tmp}/lldb-sample.XXXXXX")"
raw="$tmpdir/raw.txt"
: > "$raw"
: > "$tmpdir/target.out"

"$exe" "${args[@]}" >"$tmpdir/target.out" 2>&1 &
pid=$!
cleanup() {
    if kill -0 "$pid" 2>/dev/null; then
        kill -TERM "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    rm -rf "$tmpdir"
}
trap cleanup EXIT

sleep "$(awk -v ms="$warmup_ms" 'BEGIN{printf "%.3f", ms/1000}')"

for ((i = 0; i < samples; i++)); do
    if ! kill -0 "$pid" 2>/dev/null; then
        break
    fi
    echo '===SAMPLE===' >>"$raw"
    # Attach, grab the main-thread stack, detach. Failures are non-fatal: the
    # process may have exited between the liveness check and the attach.
    "$lldb_bin" --batch -p "$pid" \
        -o 'thread backtrace all -c 12' \
        -o 'detach' >>"$raw" 2>&1 || true
    sleep "$(awk -v ms="$interval_ms" 'BEGIN{printf "%.3f", ms/1000}')"
done

if kill -0 "$pid" 2>/dev/null; then
    kill -TERM "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
fi

report="$tmpdir/report.txt"
gawk -f "$(dirname "$0")/lldb_agg.awk" -v top="$top" "$raw" >"$report"

if [[ -n "$out" ]]; then
    mkdir -p "$(dirname "$out")"
fi

{
    echo "== lldb attach sample =="
    echo "exe=$exe samples=$samples interval_ms=$interval_ms warmup_ms=$warmup_ms"
    cat "$report"
    echo
    echo "== target stdout (tail) =="
    tail -n 20 "$tmpdir/target.out" || true
} | tee ${out:+"$out"}
