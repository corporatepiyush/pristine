#!/usr/bin/env bash
# Refresh / verify the vendored Wycheproof slice used by the S3 harness.
#
# This script is NEVER run by `swift test` or by `tests/vectors/run.sh`.
# The committed vectors and SecurityVectors/PINS.json are the offline source of
# truth; tests only read them and fail if a hash does not match.
#
# Usage:
#   SecurityVectors/refresh.sh                 # offline verify (default)
#   SecurityVectors/refresh.sh --verify        # same
#   SecurityVectors/refresh.sh --fetch         # download pinned files, compare,
#                                              # never writes
#   SecurityVectors/refresh.sh --fetch --write-pins
#                                              # explicit update: download,
#                                              # rewrite vendored files and
#                                              # PINS.json hashes/counts
#
# Without --write-pins this script cannot modify any file.  Hashes are never
# updated implicitly.
#
# Requires bash, python3 (JSON transformation and SHA-256), and network access
# only for --fetch.  The pinned raw URL contains the commit, so tracking main is
# impossible.

set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
PINS="$HERE/PINS.json"
COMMIT="c0cfeee0654850a5f407628a00381e6e685227cd"
MODE="verify"
WRITE=0

usage() {
  sed -n '2,25p' "$0" | sed 's/^# \{0,1\}//'
}

while [ $# -gt 0 ]; do
  case "$1" in
    --verify) MODE="verify" ;;
    --fetch) MODE="fetch" ;;
    --write-pins) WRITE=1 ;;
    -h|--help) usage; exit 0 ;;
    *) echo "error: unknown argument: $1" >&2; exit 2 ;;
  esac
  shift
done

if [ ! -f "$PINS" ]; then
  echo "error: missing $PINS" >&2
  exit 2
fi
if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required" >&2
  exit 2
fi
if [ "$WRITE" -eq 1 ] && [ "$MODE" != "fetch" ]; then
  echo "error: --write-pins only makes sense together with --fetch" >&2
  exit 2
fi

python3 - "$PINS" "$HERE" "$COMMIT" "$MODE" "$WRITE" <<'PY'
import datetime
import hashlib
import json
import os
import sys
import urllib.request

pins_path, here, expected_commit, mode, write_flag = sys.argv[1:6]
write = write_flag == "1"

with open(pins_path, "r", encoding="utf-8") as fh:
    pins = json.load(fh)

if pins.get("commit") != expected_commit:
    sys.exit(f"FAIL: PINS commit {pins.get('commit')!r} != expected {expected_commit!r}")
if pins.get("license") != "Apache-2.0":
    sys.exit("FAIL: PINS license must record Apache-2.0")

files = pins.get("files")
if not isinstance(files, list) or not files:
    sys.exit("FAIL: PINS has no files")

failures = []
changed = False


def sha256(data):
    return hashlib.sha256(data).hexdigest()


def group_matches(group, selection):
    for key, want in selection.items():
        if group.get(key) != want:
            return False
    return True


def filtered_bytes(entry, upstream):
    """Return the exact vendored representation for one upstream file."""
    if entry.get("kind") == "license":
        return upstream
    try:
        original = json.loads(upstream.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - report the file, do not guess
        raise SystemExit(f"FAIL: {entry.get('upstreamPath')}: invalid JSON: {exc}")
    selection = entry.get("selection") or {}
    groups = [g for g in original.get("testGroups", []) if group_matches(g, selection)]
    if not groups:
        raise SystemExit(f"FAIL: {entry.get('upstreamPath')}: selection matched no groups")
    out = {}
    for key, value in original.items():
        if key in ("testGroups", "numberOfTests"):
            continue
        out[key] = value
    out["numberOfTests"] = sum(len(g.get("tests", [])) for g in groups)
    out["_pristine_subset"] = {
        "suite": "C2SP/wycheproof",
        "commit": expected_commit,
        "upstreamPath": entry.get("upstreamPath"),
        "selection": selection,
        "trimNote": entry.get("trimNote", ""),
    }
    out["testGroups"] = groups
    return (json.dumps(out, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def counts_for(entry, data):
    if entry.get("kind") == "license":
        return None
    doc = json.loads(data.decode("utf-8"))
    groups = doc.get("testGroups", [])
    counts = {"valid": 0, "invalid": 0, "acceptable": 0}
    for group in groups:
        for test in group.get("tests", []):
            result = test.get("result")
            if result not in counts:
                raise SystemExit(f"FAIL: unexpected Wycheproof result {result!r}")
            counts[result] += 1
    return {
        "groups": len(groups),
        "cases": sum(counts.values()),
        "valid": counts["valid"],
        "invalid": counts["invalid"],
        "acceptable": counts["acceptable"],
    }


for entry in files:
    rel = entry.get("path")
    if not rel:
        failures.append("entry without path")
        continue
    local = os.path.join(here, rel)
    upstream_path = entry.get("upstreamPath")
    url = entry.get("url")
    if not url and upstream_path:
        url = f"https://raw.githubusercontent.com/C2SP/wycheproof/{expected_commit}/{upstream_path}"
        entry["url"] = url
    if expected_commit not in (url or ""):
        failures.append(f"{rel}: URL is not pinned to {expected_commit}")

    if mode == "verify":
        if not os.path.exists(local):
            failures.append(f"{rel}: missing vendored file")
            continue
        with open(local, "rb") as fh:
            data = fh.read()
        digest = sha256(data)
        if digest != entry.get("sha256"):
            failures.append(f"{rel}: sha256 {digest} != pinned {entry.get('sha256')}")
            continue
        counts = counts_for(entry, data)
        if counts:
            for key, value in counts.items():
                if entry.get(key) != value:
                    failures.append(
                        f"{rel}: {key}={value} but PINS records {entry.get(key)!r}")
        print(f"ok  {rel}  {digest}")
        continue

    # fetch mode
    try:
        with urllib.request.urlopen(url, timeout=60) as response:
            upstream = response.read()
    except Exception as exc:  # noqa: BLE001 - network failure is a hard error
        failures.append(f"{rel}: fetch failed: {exc}")
        continue
    expected = filtered_bytes(entry, upstream)
    upstream_digest = sha256(upstream)
    digest = sha256(expected)
    counts = counts_for(entry, expected)
    if entry.get("upstreamSha256") != upstream_digest:
        changed = True
    if entry.get("sha256") != digest:
        changed = True
    if counts:
        for key, value in counts.items():
            if entry.get(key) != value:
                changed = True

    if os.path.exists(local):
        with open(local, "rb") as fh:
            existing = fh.read()
        if existing != expected:
            print(f"DIFF {rel}: vendored bytes differ from pinned upstream")
            changed = True
    else:
        print(f"MISS {rel}: vendored file is absent")
        changed = True

    if write:
        os.makedirs(os.path.dirname(local), exist_ok=True)
        with open(local, "wb") as fh:
            fh.write(expected)
        entry["sha256"] = digest
        entry["upstreamSha256"] = upstream_digest
        if counts:
            entry.update(counts)
        print(f"wrote {rel}  {digest}")
    else:
        print(f"fetched {rel}  vendored-sha256={digest}  upstream-sha256={upstream_digest}")

if write:
    pins["refreshed"] = datetime.date.today().isoformat()
    with open(pins_path, "w", encoding="utf-8") as fh:
        json.dump(pins, fh, indent=2, ensure_ascii=False)
        fh.write("\n")
    print(f"updated {pins_path}")
elif mode == "fetch" and changed:
    failures.append("fetched content differs from the committed pins/files; "
                    "re-run with --fetch --write-pins only after review")

if failures:
    print("\nFAILURES:", file=sys.stderr)
    for failure in failures:
        print(f"  - {failure}", file=sys.stderr)
    sys.exit(1)

if mode == "verify":
    total = sum(entry.get("cases", 0) for entry in files)
    print(f"verified {len(files)} pinned files, {total} vector cases")
else:
    print("pinned files match the fetched upstream subset")
PY
