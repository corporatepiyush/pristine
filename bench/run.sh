#!/usr/bin/env bash
# Benchmark suite runner (section 9 of OPTIMIZATION_PLAN.md).
#
# Each benchmark (bench/B01.lisp .. B16.lisp) prints exactly one
# `RESULT <value>` line; the value is checked against bench/expected.tsv on
# every run.  The driver performs 1 warmup + 5 measured runs and reports
# median wall time and coefficient of variation, plus user/sys/peak-RSS.
#
# Usage:
#   bench/run.sh                          # built binary, 5 runs, writes reports/macos/baseline/
#   bench/run.sh -b ./pristine_opt --label opt
#   bench/run.sh -B B02 -r 9              # single benchmark, 9 runs
#   bench/run.sh --verify                 # checksum/exit verification only
#   bench/run.sh --compare reports/macos/baseline/bench_summary_pristine_baseline_ref_*.csv
#
# Environment:
#   PRISTINE_BIN      binary (default: <repo>/.build/release/pristine)
#   BENCH_RUNS    measured runs (default 5)
#   BENCH_TIMEOUT per-run hard timeout seconds (default 60)
#
# Outputs (in reports/macos/baseline/):
#   bench_raw_<label>_<stamp>.csv       one row per measured run
#   bench_summary_<label>_<stamp>.csv   median/CV table
#   bench_meta_<label>_<stamp>.json     binary hash + machine + protocol
#
# B14 is generated: `tools/gen_startup.py` (rerun it if the generator changes;
# `tools/gen_startup.py --check bench/B14.lisp` verifies the committed file).

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BIN="${PRISTINE_BIN:-$ROOT/.build/release/pristine}"
RUNS="${BENCH_RUNS:-5}"
TIMEOUT="${BENCH_TIMEOUT:-60}"

PASSTHRU=()
while [ $# -gt 0 ]; do
  case "$1" in
    -b|--binary)  BIN="$2"; shift 2 ;;
    -r|--runs)    RUNS="$2"; shift 2 ;;
    -t|--timeout) TIMEOUT="$2"; shift 2 ;;
    -h|--help)    sed -n '2,32p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *)            PASSTHRU+=("$1"); shift ;;
  esac
done

if [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 2
fi

# Regenerate B14 only if it is missing; never silently change a benchmark.
if [ ! -f "$HERE/B14.lisp" ]; then
  python3 "$ROOT/tools/gen_startup.py" -o "$HERE/B14.lisp"
fi

exec python3 "$HERE/measure.py" \
  --binary "$BIN" \
  --runs "$RUNS" \
  --timeout "$TIMEOUT" \
  "${PASSTHRU[@]+"${PASSTHRU[@]}"}"
