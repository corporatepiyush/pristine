#!/usr/bin/env bash
# Shell-level checks for crypto/key-save/load/list/delete with an isolated
# XDG_DATA_HOME. Golden tests cannot mutate the environment, so this test is
# intentionally separate from tests/run.sh.
#
# Usage: tests/key_store.sh [-b /path/to/pristine]
set -euo pipefail

HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/.." && pwd)"
BIN="${PRISTINE_BIN:-$ROOT/.build/release/pristine}"

while [ $# -gt 0 ]; do
  case "$1" in
    -b|--binary) BIN="$2"; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done

if [ ! -x "$BIN" ]; then
  echo "error: binary not found or not executable: $BIN" >&2
  exit 2
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/pristine-keystore.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

export XDG_DATA_HOME="$TMP/xdg"
export HOME="$TMP/home"
mkdir -p "$HOME"

PROGRAM="$TMP/program.lisp"
OUT="$TMP/stdout.txt"
cat > "$PROGRAM" <<'LISP'
(def kp (crypto/p256-keygen))
(def priv (get kp :private))
(println "save" (crypto/key-save "alpha" priv "alpha-passphrase"))
(println "save" (crypto/key-save "beta" priv "beta-passphrase"))
(println "save" (crypto/key-save "beta" priv "beta-passphrase"))
(println "save" (crypto/key-save "gamma" (crypto/key-from-pem priv) "gamma-passphrase"))
(println "list" (crypto/key-list))
(println "load" (crypto/key-load "alpha" "alpha-passphrase"))
(println "rotate" (crypto/key-rotate "alpha" "alpha-passphrase" "alpha-new-passphrase"))
(println "rotate-old" (is-err? (crypto/key-load "alpha" "alpha-passphrase")))
(println "rotate-new" (is-err? (crypto/key-load "alpha" "alpha-new-passphrase")))
(println "wrong" (is-err? (crypto/key-load "alpha" "wrong-passphrase")))
(println "missing" (is-err? (crypto/key-load "missing" "alpha-passphrase")))
(println "empty" (is-err? (crypto/key-save "delta" priv "")))
(println "traversal" (is-err? (crypto/key-save "../escape" priv "x")))
(println "traversal" (is-err? (crypto/key-save ".hidden" priv "x")))
(println "traversal" (is-err? (crypto/key-save "a/b" priv "x")))
(println "delete" (crypto/key-delete "gamma") (crypto/key-delete "gamma"))
(println "list" (crypto/key-list))
(println "done")
LISP

"$BIN" "$PROGRAM" >"$OUT"

fail() { echo "FAIL: $*" >&2; exit 1; }
expect_line() { grep -qxF "$1" "$OUT" || fail "missing output: $1"; }

expect_line 'save true'
expect_line 'save true'
expect_line 'save true'
expect_line 'save true'
expect_line 'list ["alpha" "beta" "gamma"]'
expect_line 'load #<key p256 private redacted>'
expect_line 'rotate true'
expect_line 'rotate-old true'
expect_line 'rotate-new false'
expect_line 'wrong true'
expect_line 'missing true'
expect_line 'empty true'
expect_line 'traversal true'
expect_line 'traversal true'
expect_line 'traversal true'
expect_line 'delete true false'
expect_line 'list ["alpha" "beta"]'
expect_line 'done'

KEYDIR="$XDG_DATA_HOME/pristine/keys"
[ -d "$KEYDIR" ] || fail "key directory missing: $KEYDIR"

if [ "$(uname -s)" = "Darwin" ]; then
  dirmode="$(stat -f '%Lp' "$KEYDIR")"
  filemode="$(stat -f '%Lp' "$KEYDIR/alpha.pem")"
else
  dirmode="$(stat -c '%a' "$KEYDIR")"
  filemode="$(stat -c '%a' "$KEYDIR/alpha.pem")"
fi
[ "$dirmode" = "700" ] || fail "directory mode is $dirmode, expected 700"
[ "$filemode" = "600" ] || fail "file mode is $filemode, expected 600"

[ -f "$KEYDIR/alpha.pem" ] || fail "alpha.pem missing"
[ -f "$KEYDIR/beta.pem" ] || fail "beta.pem missing"
[ ! -e "$KEYDIR/gamma.pem" ] || fail "gamma.pem was not deleted"
[ ! -e "$TMP/xdg/escape.pem" ] || fail "path traversal created escape.pem"
[ ! -e "$TMP/xdg/pristine/escape.pem" ] || fail "path traversal created pristine/escape.pem"
[ ! -e "$TMP/home/.local" ] || fail "HOME was used despite XDG_DATA_HOME"

if find "$KEYDIR" -maxdepth 1 -type f -name '.tmp-*' | grep -q .; then
  fail "temporary key file left behind"
fi

for file in "$KEYDIR"/*.pem; do
  [ "$(head -n 1 "$file")" = '-----BEGIN PRISTINE KEY V2-----' ] \
    || fail "$file is not a v2 authenticated envelope"
  grep -qF -- '-----END PRISTINE KEY V2-----' "$file" \
    || fail "$file has no v2 end marker"
  if grep -qE -- '-----BEGIN .*PRIVATE KEY-----' "$file"; then
    fail "$file contains a private-key PEM marker"
  fi
  if grep -qF -- 'alpha-passphrase' "$file" || grep -qF -- 'beta-passphrase' "$file"; then
    fail "$file contains a passphrase"
  fi
done

# v1 -> v2 migration: build a legacy PKCS#8 file by hand, load it, rotate it,
# and prove the store rewrote it as the authenticated v2 envelope.
V1_PROGRAM="$TMP/generate-v1.lisp"
V1_OUT="$TMP/generate-v1.out"
cat > "$V1_PROGRAM" <<LISP
(def priv (get (crypto/p256-keygen) :private))
(def enc (crypto/pem-export-private priv "legacy-passphrase"))
(def out (io/open "file://$KEYDIR/legacy.pem" [:write :create :truncate]))
(io/write-buf out (str->u8 enc))
(sys.io/close out)
LISP
"$BIN" --trusted "$V1_PROGRAM" >"$V1_OUT"
chmod 600 "$KEYDIR/legacy.pem"
[ "$(head -n 1 "$KEYDIR/legacy.pem")" = '-----BEGIN ENCRYPTED PRIVATE KEY-----' ] \
  || fail "legacy fixture is not encrypted PKCS#8 PEM"

MIGRATE_PROGRAM="$TMP/migrate.lisp"
MIGRATE_OUT="$TMP/migrate.out"
cat > "$MIGRATE_PROGRAM" <<'LISP'
(println "migrate-load" (crypto/key-load "legacy" "legacy-passphrase"))
(println "migrate-rotate" (crypto/key-rotate "legacy" "legacy-passphrase" "legacy-new-passphrase"))
(println "migrate-old" (is-err? (crypto/key-load "legacy" "legacy-passphrase")))
(println "migrate-new" (crypto/key-load "legacy" "legacy-new-passphrase"))
(println "migrate-list" (crypto/key-list))
(println "done")
LISP
"$BIN" "$MIGRATE_PROGRAM" >"$MIGRATE_OUT"

grep -qxF 'migrate-load #<key p256 private redacted>' "$MIGRATE_OUT" \
  || fail "v1 key did not load before migration"
grep -qxF 'migrate-rotate true' "$MIGRATE_OUT" || fail "v1 rotation failed"
grep -qxF 'migrate-old true' "$MIGRATE_OUT" || fail "old passphrase still opens migrated key"
grep -qxF 'migrate-new #<key p256 private redacted>' "$MIGRATE_OUT" \
  || fail "new passphrase does not open migrated key"
grep -qxF 'migrate-list ["alpha" "beta" "legacy"]' "$MIGRATE_OUT" \
  || fail "migrated key is not listed"

[ "$(head -n 1 "$KEYDIR/legacy.pem")" = '-----BEGIN PRISTINE KEY V2-----' ] \
  || fail "legacy key was not migrated to the v2 envelope"
grep -qF -- '-----END PRISTINE KEY V2-----' "$KEYDIR/legacy.pem" \
  || fail "migrated key has no v2 end marker"
if grep -qE -- 'PRIVATE KEY|ENCRYPTED PRIVATE KEY' "$KEYDIR/legacy.pem"; then
  fail "migrated key still contains a PEM marker"
fi
if [ "$(uname -s)" = "Darwin" ]; then
  legacy_mode="$(stat -f '%Lp' "$KEYDIR/legacy.pem")"
else
  legacy_mode="$(stat -c '%a' "$KEYDIR/legacy.pem")"
fi
[ "$legacy_mode" = "600" ] || fail "migrated key mode is $legacy_mode, expected 600"

echo "key_store: PASS (XDG_DATA_HOME=$XDG_DATA_HOME)"
