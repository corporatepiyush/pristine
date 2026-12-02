#!/usr/bin/env bash
# Run TLC on the task-lifecycle model. Exits non-zero on any invariant
# violation, deadlock, or parse error (TLC's own exit status).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
JAR="${TLA2TOOLS_JAR:-$ROOT/tools/tla/tla2tools.jar}"

if [[ ! -f "$JAR" ]]; then
    echo "error: TLA+ tools jar not found at $JAR" >&2
    echo "       see tools/tla/README.md for the pinned download and sha256" >&2
    exit 2
fi

exec java -XX:+UseParallelGC -jar "$JAR" \
    -workers "${TLC_WORKERS:-4}" \
    -config "$ROOT/specs/tla/TaskLifecycle.cfg" \
    "$ROOT/specs/tla/TaskLifecycle.tla" \
    "$@"
