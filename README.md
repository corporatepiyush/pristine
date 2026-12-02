# Pristine

Pristine is a Lisp dialect and register-based bytecode VM implemented in Swift 6.
It is designed for deterministic semantics, native 64-bit arithmetic, explicit
error values, a single-owner asynchronous reactor, and safe-by-default execution
of untrusted scripts.

The runtime is distributed as a SwiftPM package with a thin CLI. It has no
interpreter-level dependency on a JIT or a garbage-collected host language:
values are native Swift values, and the VM uses manual register files plus ARC.

## Language

### Values

- `nil`, booleans, signed and unsigned 64-bit integers, and `f64`
- UTF-8 strings and mutable `u8` byte buffers
- symbols and keywords
- arrays, insertion-ordered maps, sets, vectors, and structs
- opaque keys, streams, iterators, closures, and C function values
- error values as ordinary first-class values

Numeric operations have explicit wrap, checked-division, and mixed signed/
unsigned behavior.

### Functions and control flow

- `defn` with multiple arities, guards, and variadic `& rest`
- exact arity dispatch and clean wrong-arity errors
- closures, lexical upvalues, tail calls, and `loop`/`recur`
- `let`, `if`, `if-let`, `match`, `when`, `do`, and `with`
- `quote`, quasiquote, `def-syntax`, and compile-time macro expansion
- `fn`, higher-order functions, and iterator pipelines

### Errors

Errors are values. `is-err?`, `try-val`, `on-err`, and `->?` inspect and
propagate them without exceptions. `--strict-errors` makes any created error
value fail the process; `--no-strict-errors` reports only the final result.

### Determinism and bounds

- Maps preserve insertion order; maps and sets format deterministically.
- The reader is iterative and rejects malformed UTF-8 and excessive nesting.
- Reader, macro expander, and compiler each have explicit depth bounds.
- Locals spill beyond the 250-register window; a function that cannot fit
  returns a clean compile error rather than corrupting registers.
- Deeply nested or oversized forms fail with explicit errors instead of
  overflowing the native stack.

## Runtime

- Register-based bytecode VM with a manually managed register file.
- Multi-arity dispatch, guards, variadic calls, and tail-call execution.
- ARC for acyclic values, plus a safe-point cycle collector for registered
  mutable containers (`gc/collect`, `gc/stats`, `--gc-stats`). Data-only
  structures and `FnProto.consts` cycles are outside the collection guarantee.
- kqueue on macOS and epoll on Linux, with a single-owner reactor loop.
- Non-blocking TCP, TLS, listener, file, and memory streams.
- Disk work is performed by private-descriptor workers so close/ownership
  races cannot reuse an in-flight descriptor.
- Deadline and cancellation semantics for plain TCP connect/read/write and
  TLS handshake/read/write.
- C FFI through `def-c-lib`; raw pointers and FFI are disabled in safe mode.

## Standard library

### Collections and iterators

`data/deque`, `data/queue`, `data/stack`, `data/heap`, `data/bitset`,
`data/ring-buffer`, `data/union-find`, `data/lru-cache`, `data/trie`, and
`data/bloom-filter`.

Lazy iterator adapters include `drop`, `chain`, `enumerate`, `zip`, `step-by`,
`dedupe`, `range`, and `repeat`.

### Math, strings, and arrays

`math/*`, `str/*`, and `array/*` provide sorting, splitting/joining, trimming,
searching, numeric helpers, and buffer utilities.

### Codecs

One-shot zlib/gzip, zstd, and lz4 compression and decompression over `u8`
buffers. Decompressors accept an explicit output cap for untrusted data.

### Cryptography

SHA-1/256/512, SHA3-256/512, BLAKE2b-512/BLAKE2s-256, HMAC-SHA-1/256/512,
HKDF, PBKDF2, scrypt, Argon2id, AES-GCM, ChaCha20-Poly1305, CSPRNG bytes,
hex encoding/decoding, and constant-time buffer comparison.

Asymmetric support includes Ed25519 signatures, X25519 key agreement,
ECDSA P-256, and RSA-2048+ PKCS#1 v1.5/OAEP. Ed25519 public-key validation
rejects non-canonical, identity, and small-order encodings; mixed-order
acceptance is documented as residual policy risk.

### Keys

Opaque, redacted `KeyObj` values; PKCS#8 PEM import/export for interop; an XDG
key store with 0700 directories and 0600 atomic files; and
`crypto/key-save`, `crypto/key-load`, `crypto/key-list`, `crypto/key-delete`,
and `crypto/key-rotate`. Store files use an authenticated envelope
(Argon2id + AES-256-GCM); legacy files remain readable and migrate on save or
rotation.

### TLS and X.509

OpenSSL-backed non-blocking TLS client and server:

- chain, hostname/SAN, and IP verification on by default
- explicit purpose, strict X.509 structure, and chain-depth policy
- no CN fallback; partial wildcards rejected
- ASCII/trailing-dot host normalization; IDNA names must be `xn--` form
- SNI, ALPN, mutual TLS, and SPKI SHA-256 pinning
- CRL checking, stapled OCSP validation, and client AIA fetching
- `:ocsp :off/:soft/:hard`, `:require-revocation`, and explicit `:insecure`
- server-side OCSP stapling validated for the configured leaf CertID
- TLS 1.2 floor and explicit handshake/read/write timeouts



### Networking and declarative I/O

- `getaddrinfo`-based DNS, IPv4/IPv6, bracketed IPv6 literals, and dual-stack
  listeners
- `sys.io/open`, `net/listen`, `net/accept`, `tls/connect`, and `tls/listen`
  for explicit stream ownership
- declarative `read`, `read-bytes`, `lines`, and `connect` forms that acquire
  and release resources inside the runtime
- regular-file contract for declarative whole-file/line input; FIFOs and
  devices remain behind the explicit `sys.io/open` escape hatch
- safe-mode root/host/bind allowlists and conservative read/decoder limits



## Security model

Scripts and `-e` expressions default to **safe mode**. Safe mode:

- requires explicit `--allow-read`, `--allow-write`, `--allow-host`, and
  `--allow-bind` allowlists;
- canonicalizes file paths and pins allowlisted DNS addresses at policy-build
  time;
- denies FFI, raw pointers, and `struct/ptr`;
- enforces conservative reader, file, stream, decompression, CSPRNG, RSA, and
  KDF limits;
- keeps TLS certificate verification on and disables peer-supplied AIA
  fetching.

`--trusted` disables the allowlists and safe-mode caps for scripts that are
already trusted. It is not a sandbox. Safe mode is an allowlist policy, not a
kernel sandbox.

## CLI

```sh
pristine script.lisp
pristine -e '(+ 1 2)'
pristine --repl
pristine --strict-errors script.lisp
pristine --require-revocation script.lisp
pristine --safe --allow-read /srv/data --allow-host api.example.com:443 script.lisp
pristine --trusted script.lisp
```

Other options include `--gc-stats`, `--allow-ffi`, `--allow-write`,
`--allow-bind`, `--version`, and `--help`.

## Build

Requirements:

- Swift 6.4 or newer
- macOS 14+ or Linux
- zlib, zstd, lz4, Argon2, and OpenSSL 3.x development libraries

```sh
make release
# binary: .build/release/pristine
```

On macOS, `make release` pins Homebrew's `openssl@3`. A bare `swift build`
may pick a different OpenSSL through `pkg-config`. On Linux, use
`Dockerfile.linux` or install the matching `-dev` packages.

## License

MIT. See `LICENSE`.
