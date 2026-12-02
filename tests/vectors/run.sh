#!/usr/bin/env bash
# Wycheproof S3 harness entry point.
#
#   tests/vectors/run.sh              # offline pin check + swift test
#   tests/vectors/run.sh --quiet      # forwarded to swift test
#
# This runner never downloads anything. `SecurityVectors/refresh.sh --fetch`
# is the only network path and is never invoked from here or from swift test.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"

"$ROOT/SecurityVectors/refresh.sh" --verify
cd "$ROOT"
exec swift test --filter SecurityVectorTests "$@"
