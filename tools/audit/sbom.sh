#!/usr/bin/env bash
# Emit a machine-readable SBOM/provenance record for the current tree.
# This is an audit input, not a security claim. It records versions and
# hashes; it does not verify that the dependency is vulnerability-free.
#
# Usage:
#   tools/audit/sbom.sh                 # reports/audit/sbom-<sha>.json
#   tools/audit/sbom.sh -               # stdout
#   tools/audit/sbom.sh path/to/out.json
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
cd "$ROOT"

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | awk '{print $1}'
    else
        shasum -a 256 "$1" | awk '{print $1}'
    fi
}

pkgver() {
    pkg-config --modversion "$1" 2>/dev/null || printf 'unknown'
}

openssl_prefix="${OPENSSL_PREFIX:-$(brew --prefix openssl@3 2>/dev/null || true)}"
if [[ -n "$openssl_prefix" && -x "$openssl_prefix/bin/openssl" ]]; then
    openssl_version="$("$openssl_prefix/bin/openssl" version 2>/dev/null | head -1)"
    openssl_pkg="$(PKG_CONFIG_PATH="$openssl_prefix/lib/pkgconfig:${PKG_CONFIG_PATH:-}" \
        pkg-config --modversion openssl 2>/dev/null || printf 'unknown')"
else
    openssl_version="$(openssl version 2>/dev/null | head -1 || printf 'unknown')"
    openssl_pkg="$(pkgver openssl)"
fi

commit="$(git rev-parse HEAD 2>/dev/null || printf 'unknown')"
short="$(git rev-parse --short HEAD 2>/dev/null || printf 'unknown')"
dirty="false"
if [[ -n "$(git status --porcelain 2>/dev/null)" ]]; then dirty="true"; fi

binary_hash="not-built"
if [[ -f .build/release/pristine ]]; then
    binary_hash="$(sha256 .build/release/pristine)"
fi

pins_commit="unknown"
if [[ -f SecurityVectors/PINS.json ]]; then
    pins_commit="$(jq -r '.commit // "unknown"' SecurityVectors/PINS.json 2>/dev/null || printf 'unknown')"
fi

out="${1:-reports/audit/sbom-$short.json}"

json="$(jq -n \
    --arg schema "pristine-sbom-v1" \
    --arg generated "$(date -u +%Y-%m-%dT%H:%M:%SZ)" \
    --arg commit "$commit" \
    --arg dirty "$dirty" \
    --arg swift "$(swift --version 2>&1 | head -1)" \
    --arg os "$(uname -srm)" \
    --arg macos "$(sw_vers -productVersion 2>/dev/null || printf 'n/a')" \
    --arg openssl "$openssl_version" \
    --arg openssl_pkg "$openssl_pkg" \
    --arg zlib "$(pkgver zlib)" \
    --arg zstd "$(pkgver libzstd)" \
    --arg lz4 "$(pkgver liblz4)" \
    --arg argon2 "$(pkgver libargon2)" \
    --arg package_sha "$(sha256 Package.swift)" \
    --arg pins_sha "$(sha256 SecurityVectors/PINS.json 2>/dev/null || printf 'absent')" \
    --arg pins_commit "$pins_commit" \
    --arg binary_sha "$binary_hash" \
    '{
        schema: $schema,
        generated_utc: $generated,
        source: {commit: $commit, dirty: ($dirty == "true")},
        toolchain: {swift: $swift, os: $os, macos: $macos},
        libraries: {
            openssl: {version: $openssl, pkg_config: $openssl_pkg},
            zlib: $zlib,
            zstd: $zstd,
            lz4: $lz4,
            argon2: $argon2
        },
        hashes: {
            package_swift: $package_sha,
            security_vectors_pins: $pins_sha,
            release_binary: $binary_sha
        },
        external_vectors: {wycheproof_commit: $pins_commit},
        note: "Audit input only; dependency versions and hashes are not a vulnerability or correctness claim."
    }')"

if [[ "$out" == "-" ]]; then
    printf '%s\n' "$json"
else
    mkdir -p "$(dirname "$out")"
    printf '%s\n' "$json" > "$out"
    echo "wrote $out"
fi
