# Security vectors (S3 first slice)

Offline, pinned Wycheproof vectors exercised through the **shipped Lisp
builtins**, not private helpers. This is assurance evidence for the primitives
below; it is not an audit and does not make a security claim.

## Pin

| Field | Value |
|---|---|
| Suite | [C2SP/wycheproof](https://github.com/C2SP/wycheproof) |
| Commit | `c0cfeee0654850a5f407628a00381e6e685227cd` (2026-11-29) |
| License | Apache-2.0 (`wycheproof/LICENSE` is vendored) |
| Manifest | `PINS.json` (per-file SHA-256, URL, selection, counts) |

Every test run re-checks each vendored file's SHA-256 against `PINS.json`. A
missing file, missing hash, or mismatch fails the suite. Test files are read
from the repository; no network access is used by `swift test` or
`tests/vectors/run.sh`.

## Vendored slice

Only whole test groups are trimmed; cases inside a kept group are never
dropped. Excluded groups are named in `PINS.json` and below.

| File | Builtins | Groups | Cases | Result split |
|---|---|---|---|---|
| `wycheproof/aes_gcm_256_test.json` | `crypto/aead-open`, `crypto/aead-seal` (`:aes256gcm`) | 1 | 66 | 39 valid, 27 invalid |
| `wycheproof/hmac_sha256_test.json` | `crypto/hmac-sha256` | 3 | 87 | 33 valid, 54 invalid |
| `wycheproof/hkdf_sha256_test.json` | `crypto/hkdf-sha256` | 5 | 86 | 83 valid, 3 invalid |
| `wycheproof/ed25519_test.json` | `crypto/ed25519-verify` | 111 | 210 | 117 valid, 64 invalid, 29 acceptable |

Total: **449 cases**. AES-GCM is tested in both directions for valid cases
(decrypt to `msg`, seal to `ct||tag`); invalid/tampered cases must fail to
open. HMAC valid tags must match and invalid tags must not match the computed
MAC (there is no tag-verification builtin). HKDF valid OKM must match and
oversized outputs must error. Ed25519 valid signatures must verify and invalid
encodings must fail.

### Trimming record

- **AES-256-GCM:** one group (`keySize=256`, `ivSize=96`, `tagSize=128`) is
  kept. `crypto/aead-seal`/`open` require a 12-byte nonce and always emit or
  consume a full 16-byte tag, so variable-length nonce and truncated-tag
  groups are outside the shipped API contract. They are not claimed covered.
- **HMAC-SHA256:** groups with `tagSize=256` are kept (key sizes 128, 256, and
  520 bits, exercising short/block/long keys). `tagSize=128` groups are
  dropped because the builtin returns a full 32-byte MAC and exposes no
  truncated-tag verification surface.
- **HKDF-SHA256:** all five groups kept, including maximal-output-size and
  size-too-large rejection.
- **Ed25519:** all 111 groups kept, including the 29 `acceptable`
  small-order/mixed-order public-key cases.

## Result policy

- `valid` must decrypt/verify/match exactly. A reject is a failure.
- `invalid` must error/differ/reject. An accept or match is a failure.
- `acceptable` is policy-driven:
  - AEAD/HMAC/HKDF: reject is required (no acceptable case is present in the
    kept groups).
  - Ed25519: RFC 8032 permits accepting or rejecting small-order/mixed-order
    public keys. The shipped OpenSSL verifier accepts all 29. The suite
    records that split and includes a known-issue test for the identity-key
    universal-forgery case (`tcId` 152). Acceptance is **not** an endorsement:
    callers must treat raw public keys as trusted input and validate their
    provenance.

## Commands

```sh
# Offline pin check + the vector suite (also part of plain `swift test`).
./tests/vectors/run.sh

# Or directly:
./SecurityVectors/refresh.sh --verify
swift test --filter SecurityVectorTests
```

`SecurityVectors/refresh.sh --fetch` downloads the pinned raw URLs and compares
them with the committed files without writing. `--fetch --write-pins` is the
only mode that updates bytes or hashes; it is explicit and never called by
tests.

## Non-claims

- This is a subset of Wycheproof, not a complete run. AES-128/192, truncated
  tags, variable-length nonces, HMAC truncated tags, X25519, ECDSA, RSA, and
  ASN.1/X.509 vectors are not covered by this slice.
- Passing vectors says nothing about side-channel resistance, key management,
  TLS policy, or the correctness of the surrounding protocol code.
- The product crypto code was not modified to make these vectors pass.
