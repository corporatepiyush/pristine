#!/usr/bin/env bash
# Bounded RSS soak for the ARC cycle policy (work package C1).
#
# Runs 50 top-level batches of 10,000 unreachable closure<->array cycles and
# asserts that peak resident memory stays below a generous bound. Each batch
# completes at a top-level form boundary, which is an automatic collection
# safe point.
#
# Usage:
#   ./tests/gc_soak.sh -b .build/release/pristine
#   GC_SOAK_BATCHES=100 ./tests/gc_soak.sh -b .build/release/pristine
#
# This is not part of tests/run.sh because peak RSS parsing is platform
# specific; tests/lisp/L25_gc_cycles.lisp is the deterministic golden test.

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BIN="${PRISTINE_BIN:-$ROOT/.build/release/pristine}"
BATCHES="${GC_SOAK_BATCHES:-50}"
PER_BATCH="${GC_SOAK_PER_BATCH:-10000}"
MAX_RSS_MB="${GC_SOAK_MAX_RSS_MB:-256}"

while [ $# -gt 0 ]; do
  case "$1" in
    -b|--binary) BIN="$2"; shift 2 ;;
    -h|--help) sed -n '2,18p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 2
fi

work="$(mktemp -d "${TMPDIR:-/tmp}/pristine-gc-soak.XXXXXX")"
trap 'rm -rf "$work"' EXIT

{
  echo '(defn gc-soak-holder [x] (fn [] x))'
  echo '(defn gc-soak-make []'
  echo '  (let [a (array)]'
  echo '    (let [f (gc-soak-holder a)]'
  echo '      (do (array/push! a f) a))))'
  echo '(defn gc-soak-batch [n]'
  echo '  (loop [i 0]'
  echo "    (if (= i n) :done (do (gc-soak-make) (recur (+ i 1))))))"
  for _ in $(seq 1 "$BATCHES"); do
    echo "(gc-soak-batch $PER_BATCH)"
    echo '(gc/collect)'
  done
  echo '(println "soak-ok")'
} > "$work/soak.lisp"

rss_file="$work/rss.txt"
case "$(uname -s)" in
  Darwin)
    /usr/bin/time -l "$BIN" --trusted --gc-stats "$work/soak.lisp" \
      >"$work/out.txt" 2>"$work/err.txt"
    grep 'maximum resident set size' "$work/err.txt" > "$rss_file" || true
    rss_bytes="$(awk '/maximum resident set size/ {print $1; exit}' "$rss_file")"
    rss_mb=$(( ${rss_bytes:-0} / 1024 / 1024 ))
    ;;
  Linux)
    /usr/bin/time -v "$BIN" --trusted --gc-stats "$work/soak.lisp" \
      >"$work/out.txt" 2>"$work/err.txt"
    grep 'Maximum resident set size' "$work/err.txt" > "$rss_file" || true
    rss_kb="$(awk '/Maximum resident set size/ {print $NF; exit}' "$rss_file")"
    rss_mb=$(( ${rss_kb:-0} / 1024 ))
    ;;
  *)
    echo "unsupported platform: $(uname -s)" >&2
    exit 2
    ;;
esac

if ! grep -q '^soak-ok$' "$work/out.txt"; then
  echo "FAIL: soak program did not complete" >&2
  cat "$work/out.txt" >&2
  tail -20 "$work/err.txt" >&2
  exit 1
fi

if ! grep -q 'gc-stats:.*collected=' "$work/err.txt"; then
  echo "FAIL: --gc-stats line missing" >&2
  exit 1
fi

collected="$(grep -o 'collected=[0-9]*' "$work/err.txt" | tail -1 | cut -d= -f2)"
echo "gc soak: batches=$BATCHES per-batch=$PER_BATCH collected=$collected peak-rss=${rss_mb}MiB bound=${MAX_RSS_MB}MiB"

if [ "${rss_mb:-0}" -le 0 ]; then
  echo "FAIL: could not read peak RSS" >&2
  exit 1
fi
if [ "$rss_mb" -gt "$MAX_RSS_MB" ]; then
  echo "FAIL: peak RSS ${rss_mb}MiB exceeds ${MAX_RSS_MB}MiB" >&2
  exit 1
fi
if [ "${collected:-0}" -lt $(( BATCHES * PER_BATCH )) ]; then
  echo "FAIL: collected=$collected is below one object per cycle" >&2
  exit 1
fi
echo "PASS"
