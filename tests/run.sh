#!/usr/bin/env bash
# Golden-output test runner for the Pristine interpreter.
#
# Usage:
#   tests/run.sh                     # run all tests against .build/release/pristine
#   tests/run.sh -f L2               # only tests whose name contains "L2"
#   tests/run.sh -b ./pristine_opt     # use a different binary
#   tests/run.sh --update            # regenerate expected/*.out from the chosen binary
#   tests/run.sh -v                  # show diff on failure
#
# Environment:
#   PRISTINE_BIN       binary to run (default: <repo>/.build/release/pristine)
#   TEST_TIMEOUT   per-test hard timeout in seconds (default 60)
#
# Layout:
#   tests/lisp/L*.lisp        test programs (may contain __TEST_TMP__)
#   tests/expected/L*.out     golden stdout
#   tests/expected/L*.status  golden exit status
#
# A test's __TEST_TMP__ placeholder is replaced with a fresh unique directory
# per run so file-I/O tests never collide.

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BIN="${PRISTINE_BIN:-$ROOT/.build/release/pristine}"
TIMEOUT="${TEST_TIMEOUT:-60}"
UPDATE=0
VERBOSE=0
FILTER=""

usage() { sed -n '2,26p' "$0" | sed 's/^# \{0,1\}//'; exit 0; }

while [ $# -gt 0 ]; do
  case "$1" in
    -b|--binary)   BIN="$2"; shift 2 ;;
    -f|--filter)   FILTER="$2"; shift 2 ;;
    -t|--timeout)  TIMEOUT="$2"; shift 2 ;;
    -u|--update)   UPDATE=1; shift ;;
    -v|--verbose)  VERBOSE=1; shift ;;
    -l|--list)     ls "$HERE"/lisp/*.lisp | xargs -n1 basename | sed 's/\.lisp$//'; exit 0 ;;
    -h|--help)     usage ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 2
fi

mkdir -p "$HERE/expected" "$HERE/tmp"

pass=0; fail=0; failed_names=()

for src in "$HERE"/lisp/*.lisp; do
  name="$(basename "$src" .lisp)"
  if [ -n "$FILTER" ] && [[ "$name" != *"$FILTER"* ]]; then
    continue
  fi

  work="$HERE/tmp/${name}.$$"
  rm -rf "$work"
  mkdir -p "$work"
  # Substitute the unique temp path (no __TEST_TMP__ -> identical program).
  sed "s#__TEST_TMP__#${work}#g" "$src" > "$work/program.lisp"

  out="$work/stdout.txt"
  err="$work/stderr.txt"

  "$BIN" --trusted "$work/program.lisp" >"$out" 2>"$err" &
  pid=$!
  # Watchdog: kill the child hard if it overruns the timeout.  Its stdout is
  # discarded so a piped caller (`tests/run.sh | tail`) sees EOF immediately.
  ( sleep "$TIMEOUT"; kill -9 "$pid" 2>/dev/null; touch "$work/TIMEOUT" ) >/dev/null 2>&1 &
  watcher=$!
  wait "$pid"; rc=$?
  kill "$watcher" 2>/dev/null
  wait "$watcher" 2>/dev/null

  if [ -f "$work/TIMEOUT" ]; then
    rc=124
  fi

  exp_out="$HERE/expected/${name}.out"
  exp_status_file="$HERE/expected/${name}.status"

  if [ "$UPDATE" = "1" ]; then
    cp "$out" "$exp_out"
    printf '%s\n' "$rc" > "$exp_status_file"
    echo "updated  $name (status $rc)"
    pass=$((pass + 1))
    rm -rf "$work"
    continue
  fi

  if [ ! -f "$exp_out" ]; then
    echo "FAIL     $name (missing golden $exp_out; run --update)"
    fail=$((fail + 1)); failed_names+=("$name")
    continue
  fi
  exp_rc=0
  [ -f "$exp_status_file" ] && exp_rc="$(cat "$exp_status_file")"

  ok=1
  reason=""
  if [ "$rc" = "124" ]; then ok=0; reason="timeout after ${TIMEOUT}s"
  elif [ "$rc" != "$exp_rc" ]; then ok=0; reason="exit $rc != expected $exp_rc"
  elif ! cmp -s "$out" "$exp_out"; then ok=0; reason="stdout differs"
  fi

  if [ "$ok" = "1" ]; then
    pass=$((pass + 1))
    rm -rf "$work"
    [ "$VERBOSE" = "1" ] && echo "ok       $name"
  else
    fail=$((fail + 1)); failed_names+=("$name")
    echo "FAIL     $name ($reason)"
    if [ "$VERBOSE" = "1" ]; then
      echo "--- expected stdout ---"; cat "$exp_out"
      echo "--- actual stdout ---";   cat "$out"
      echo "--- stderr (tail) ---";   tail -20 "$err"
    fi
    echo "         artifacts: $work"
  fi
done

echo
echo "tests: $pass passed, $fail failed"
if [ "$fail" -gt 0 ]; then
  printf 'failed: %s\n' "${failed_names[*]}"
  exit 1
fi
exit 0
