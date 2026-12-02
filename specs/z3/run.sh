#!/usr/bin/env bash
# Check the bounded Z3 models. Exits non-zero if a model reports anything
# other than the expected result sequence.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
Z3="${Z3:-z3}"

if ! command -v "$Z3" >/dev/null 2>&1; then
    echo "error: z3 not found (set Z3=/path/to/z3)" >&2
    exit 2
fi

check() {
    local name="$1" file="$2" expected="$3"
    local out
    out="$("$Z3" "$file")"
    if [[ "$out" != "$expected" ]]; then
        echo "FAIL z3 $name" >&2
        echo "expected:" >&2
        echo "$expected" >&2
        echo "got:" >&2
        echo "$out" >&2
        exit 1
    fi
    echo "PASS z3 $name"
}

check path_containment "$ROOT/specs/z3/path_containment.smt2" \
    $'unsat\nunsat\nunsat\nunsat'
