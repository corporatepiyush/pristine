#!/usr/bin/env bash
# Asymmetric validation suite: process/filesystem contracts, generated-loop
# invariants, TLS interoperability, and regex/text extraction. Implemented in
# gawk (see *.gawk); bash is only a thin launcher so each suite gets a fresh
# temp tree.

set -u

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
BIN="${PRISTINE_BIN:-$ROOT/.build/release/pristine}"
SUITES="${SUITES:-process files semantics stress tls keystore network}"

usage() {
  cat <<EOF
Usage: tests/asymmetric/run.sh [-b binary] [suite ...]

Suites: process files semantics stress tls keystore network (default: all)
Env: PRISTINE_BIN, OPENSSL, VERBOSE=1
EOF
  exit 0
}

while [ $# -gt 0 ]; do
  case "$1" in
    -b|--binary) BIN="$2"; shift 2 ;;
    -h|--help) usage ;;
    *) SUITES="$*"; break ;;
  esac
done

if [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 2
fi
if ! command -v gawk >/dev/null 2>&1; then
  echo "error: gawk is required" >&2
  exit 2
fi

if [ -z "${OPENSSL:-}" ]; then
  if command -v brew >/dev/null 2>&1; then
    prefix="$(brew --prefix openssl@3 2>/dev/null || true)"
    [ -n "$prefix" ] && [ -x "$prefix/bin/openssl" ] && export OPENSSL="$prefix/bin/openssl"
  fi
fi

total_fail=0
for suite in $SUITES; do
  file="$HERE/$suite.gawk"
  [ "$suite" = "keystore" ] && file="$HERE/keystore_validation.awk"
  if [ ! -f "$file" ]; then
    echo "unknown suite: $suite" >&2
    exit 2
  fi
  work="$(mktemp -d "${TMPDIR:-/tmp}/lisp-asym-$suite.XXXXXX")"
  echo "== $suite"
  if [ "$suite" = "keystore" ]; then
    mkdir -p "$work/home" "$work/xdg"
    XDG_DATA_HOME="$work/xdg" HOME="$work/home" \
      gawk -M -v bin="$BIN" -v tmp="$work" -v n="${KEYSTORE_ITERS:-8}" \
        -f "$file"
  else
    gawk -M -f "$HERE/lib.gawk" -f "$file" -v bin="$BIN" -v tmp="$work"
  fi
  rc=$?
  if [ "$rc" -ne 0 ]; then
    total_fail=$((total_fail + 1))
    echo "suite failed: $suite (rc=$rc); artifacts: $work" >&2
  elif [ "${KEEP_ASYM:-0}" != "1" ]; then
    rm -rf "$work"
  fi
done

if [ "$total_fail" -ne 0 ]; then
  echo "asymmetric suites failed: $total_fail" >&2
  exit 1
fi
echo "asymmetric suites: all passed"
