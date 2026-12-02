//
//  TLSBuiltins.swift
//  Pristine
//
//  OpenSSL-backed TLS client/server. Sockets stay non-blocking and the
//  handshake/read/write state machine is driven by Reactor; no SSL_* call
//  blocks the VM thread. Verification is on by default and covers chain,
//  validity, key usage/EKU, SAN, and hostname/IP identity. `:insecure` is an
//  explicit test-only escape hatch.
//

import Foundation
import COpenSSL

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Errors and helpers

func tlsDebug(_ message: String) {
    guard getenv("PRISTINE_TLS_DEBUG") != nil else { return }
    _ = message.withCString { write(2, $0, strlen($0)) }
}

func tlsErrorText(_ ssl: OpaquePointer? = nil) -> String {
    var parts: [String] = []
    parts.reserveCapacity(4)
    var buf = [CChar](repeating: 0, count: 256)
    while true {
        let code = ERR_get_error()
        if code == 0 { break }
        ERR_error_string_n(code, &buf, buf.count)
        var bytes: [UInt8] = []
        bytes.reserveCapacity(buf.count)
        for ch in buf {
            if ch == 0 { break }
            bytes.append(UInt8(bitPattern: ch))
        }
        parts.append(String(decoding: bytes, as: UTF8.self)) // scan:allow DOD03,DOD06 OpenSSL error formatting is cold
    }
    if parts.isEmpty {
        if let ssl {
            let verify = SSL_get_verify_result(ssl)
            if verify != X509_V_OK {
                if let reason = X509_verify_cert_error_string(verify) {
                    return swiftString(cString: reason)
                }
            }
        }
        return "TLS operation failed"
    }
    return parts.joined(separator: "; ")
}

private func tlsBool(_ v: Val) -> Bool {
    if v.tag == .bool { return v.bits != 0 }
    return v.asU64 != 0
}

private func tlsString(_ v: Val) -> String? {
    (v.obj as? StrObj)?.str
}

/// Normalize and validate a TLS host name before DNS resolution, SNI, and
/// hostname/IP verification.
///
/// Policy (N5.2):
///   - ASCII only. A non-ASCII byte is rejected; Unicode names must be
///     supplied in IDNA/punycode (`xn--...`) form. No IDNA converter is
///     shipped.
///   - one trailing dot (absolute DNS name) is removed. A name with two or
///     more trailing dots is malformed and rejected.
///   - A-Z is lowercased; the empty name, NUL/control bytes, and spaces are
///     rejected.
///
/// Returns nil when the name is not acceptable. The caller maps that to
/// `:invalid-uri` before any DNS or network activity.
func tlsNormalizeHost(_ raw: String) -> String? {
    let bytes = Array(raw.utf8)
    guard !bytes.isEmpty else { return nil }
    var out = [UInt8]()
    out.reserveCapacity(bytes.count)
    for byte in bytes {
        if byte >= 0x80 || byte <= 0x20 || byte == 0x7F { return nil }
        if byte >= 0x41 && byte <= 0x5A {
            out.append(byte + 0x20)
        } else {
            out.append(byte)
        }
    }
    if out.last == 0x2E { out.removeLast() }
    guard !out.isEmpty, out.last != 0x2E else { return nil }
    return String(decoding: out, as: UTF8.self)
}

private struct TLSOptions {
    var alpn: [String] = []
    var ca: String?
    var cert: String?
    var key: String?
    var crl: String?
    var serverName: String?
    var insecure = false
    var minVersion: Int32 = TLS1_2_VERSION
    var requestClientCert = false
    var requireClientCert = false
    var pins: [String] = []
    var timeoutMs: UInt64 = 0
    var ocspMode: Int = 0
    /// Fetch from the certificate AIA responder when the server does not staple.
    var ocspFetch = true
    var ocspTimeoutMs: UInt64 = 2000
    var ocspMaxBytes: Int = 65536
    /// Server-side stapled DER response file.
    var ocspResponse: String?
    /// Client policy: unavailable revocation data is fatal even in soft mode.
    var requireRevocation = false
}

private func tlsParseALPN(_ value: Val, _ vm: VM) -> ([String]?, String?) {
    var out: [String] = []
    if let s = tlsString(value) {
        out = [s]
    } else if let a = value.obj as? ArrayObj {
        out.reserveCapacity(a.items.count)
        for item in a.items {
            guard let s = tlsString(item) else { return (nil, ":alpn must contain strings") }
            out.append(s)
        }
    } else {
        return (nil, ":alpn must be a string or array of strings")
    }
    for proto in out {
        let byteCount = proto.utf8.count
        if proto.isEmpty || byteCount > 255 {
            return (nil, "ALPN protocol names must be 1...255 bytes")
        }
    }
    return (out, nil)
}

private func tlsParsePins(_ value: Val, _ vm: VM) -> ([String]?, String?) {
    var pins: [String] = []
    if let s = tlsString(value) {
        pins = [s]
    } else if let a = value.obj as? ArrayObj {
        pins.reserveCapacity(a.items.count)
        for item in a.items {
            guard let s = tlsString(item) else { return (nil, ":pin-sha256 must contain strings") }
            pins.append(s)
        }
    } else {
        return (nil, ":pin-sha256 must be a hex string or array of strings")
    }
    var lowered: [String] = []
    lowered.reserveCapacity(pins.count)
    for pin in pins {
        if pin.utf8.count != 64 || pin.rangeOfCharacter(from: CharacterSet(charactersIn: "0123456789abcdefABCDEF").inverted) != nil {
            return (nil, ":pin-sha256 values must be 64 hex characters")
        }
        lowered.append(pin.lowercased())
    }
    return (lowered, nil)
}

private func tlsParseOCSP(_ value: Val, _ vm: VM) -> (Int?, String?) {
    let name: String
    if value.tag == .kw { name = vm.symName(value.aux).lowercased() }
    else if let s = tlsString(value) { name = s.lowercased() }
    else { return (nil, ":ocsp must be :off, :soft, or :hard") }
    switch name {
    case "off": return (0, nil)
    case "soft": return (1, nil)
    case "hard": return (2, nil)
    default: return (nil, ":ocsp must be :off, :soft, or :hard")
    }
}

private func tlsParseVersion(_ value: Val, _ vm: VM) -> (Int32?, String?) {
    guard let s = tlsString(value) else { return (nil, ":min-version must be \"1.2\" or \"1.3\"") }
    switch s {
    case "1.2", "tls1.2", "TLS1.2": return (TLS1_2_VERSION, nil)
    case "1.3", "tls1.3", "TLS1.3": return (TLS1_3_VERSION, nil)
    default: return (nil, ":min-version must be \"1.2\" or \"1.3\"")
    }
}

private func tlsParseRevocationOptions(_ map: MapObj, _ vm: VM,
                                       _ opts: inout TLSOptions) -> String? {
    func opt(_ name: String) -> Val? { map.get(.kw(vm.intern(name))) }
    if let v = opt("ocsp") {
        let (mode, err) = tlsParseOCSP(v, vm)
        if let err { return err }
        opts.ocspMode = mode ?? 0
    }
    if let v = opt("ocsp-fetch") { opts.ocspFetch = tlsBool(v) }
    if let v = opt("ocsp-timeout-ms") {
        let raw = v.asI64
        guard raw >= 0 else { return ":ocsp-timeout-ms must be >= 0" }
        opts.ocspTimeoutMs = raw == 0 ? 2000 : min(UInt64(raw), 15000)
    }
    if let v = opt("ocsp-max-bytes") {
        let raw = v.asI64
        guard raw >= 0 else { return ":ocsp-max-bytes must be >= 0" }
        let clamped = raw == 0 ? 65536 : min(max(raw, 512), 1048576)
        opts.ocspMaxBytes = Int(clamped)
    }
    if let v = opt("ocsp-response") {
        guard let s = tlsString(v) else { return ":ocsp-response must be a path string" }
        opts.ocspResponse = s
    }
    if let v = opt("require-revocation") { opts.requireRevocation = tlsBool(v) }
    return nil
}

private func parseTLSOptions(_ value: Val?, _ vm: VM) -> (TLSOptions?, String?) { // scan:allow complexity option parser; one arm per TLS option
    var opts = TLSOptions()
    guard let value else { return (opts, nil) }
    guard let map = value.obj as? MapObj else {
        return (nil, "TLS options must be a map")
    }
    func opt(_ name: String) -> Val? { map.get(.kw(vm.intern(name))) }

    if let v = opt("alpn") {
        let (alpn, err) = tlsParseALPN(v, vm)
        if let err { return (nil, err) }
        opts.alpn = alpn ?? []
    }
    if let v = opt("ca") {
        guard let s = tlsString(v) else { return (nil, ":ca must be a path string") }
        opts.ca = s
    }
    if let v = opt("cert") {
        guard let s = tlsString(v) else { return (nil, ":cert must be a path string") }
        opts.cert = s
    }
    if let v = opt("key") {
        guard let s = tlsString(v) else { return (nil, ":key must be a path string") }
        opts.key = s
    }
    if let v = opt("crl") {
        guard let s = tlsString(v) else { return (nil, ":crl must be a path string") }
        opts.crl = s
    }
    if let v = opt("server-name") {
        guard let s = tlsString(v) else { return (nil, ":server-name must be a string") }
        opts.serverName = s
    }
    if let v = opt("timeout-ms") {
        let raw = v.asI64
        guard raw >= 0 else { return (nil, ":timeout-ms must be >= 0") }
        opts.timeoutMs = raw > 0 ? UInt64(raw) : 0
    }
    if let error = tlsParseRevocationOptions(map, vm, &opts) { return (nil, error) }
    if let v = opt("insecure") { opts.insecure = tlsBool(v) }
    if let v = opt("request-client-cert") { opts.requestClientCert = tlsBool(v) }
    if let v = opt("require-client-cert") { opts.requireClientCert = tlsBool(v) }
    if let v = opt("pin-sha256") {
        let (pins, err) = tlsParsePins(v, vm)
        if let err { return (nil, err) }
        opts.pins = pins ?? []
    }
    if let v = opt("min-version") {
        let (version, err) = tlsParseVersion(v, vm)
        if let err { return (nil, err) }
        opts.minVersion = version ?? TLS1_2_VERSION
    }
    return (opts, nil)
}

private func tlsAlpnWire(_ protos: [String]) -> [UInt8] {
    var total = 0
    for proto in protos { total += proto.utf8.count + 1 }
    var out: [UInt8] = []
    out.reserveCapacity(total)
    for proto in protos {
        out.append(UInt8(proto.utf8.count))
        out.append(contentsOf: proto.utf8)
    }
    return out
}

private func tlsCheckOptionFiles(_ opts: TLSOptions, _ vm: VM) -> String? {
    guard vm.policy.safe else { return nil }
    let paths = [opts.ca, opts.cert, opts.key, opts.crl, opts.ocspResponse]
    for path in paths {
        guard let path else { continue }
        if let deny = vm.policy.checkRead(path) { return deny }
    }
    return nil
}

/// Read at most `maxBytes` from a regular file. The size check happens after
/// `open` so a concurrent replacement cannot force an unbounded allocation.
private func tlsReadBoundedFile(_ path: String, maxBytes: Int) -> ([UInt8]?, String?) {
    let fd = open(path, O_RDONLY)
    guard fd >= 0 else { return (nil, "cannot open OCSP response file") }
    defer { close(fd) }
    var st = stat()
    guard fstat(fd, &st) == 0 else { return (nil, "cannot stat OCSP response file") }
    guard st.st_size > 0 else { return (nil, "OCSP response file is empty") }
    guard st.st_size <= maxBytes else {
        return (nil, "OCSP response file exceeds \(maxBytes) bytes")
    }
    let total = Int(st.st_size)
    var data = [UInt8](repeating: 0, count: total)
    let filled = data.withUnsafeMutableBytes { raw -> Int in
        guard let base = raw.baseAddress else { return -1 }
        var off = 0
        while off < total {
            let n = read(fd, base.advanced(by: off), total - off)
            if n <= 0 { return -1 }
            off += n
        }
        return off
    }
    if filled != total { return (nil, "short read from OCSP response file") }
    return (data, nil)
}

/// Run a C helper that fills a fixed error buffer. Returns (rc, message).
private func tlsCError(_ invoke: (UnsafeMutablePointer<CChar>, Int) -> Int32) -> (Int32, String) {
    var buffer = [CChar](repeating: 0, count: 256)
    let rc = buffer.withUnsafeMutableBufferPointer { invoke($0.baseAddress!, $0.count) }
    if rc == 1 { return (rc, "") }
    var bytes: [UInt8] = []
    bytes.reserveCapacity(buffer.count)
    for ch in buffer {
        if ch == 0 { break }
        bytes.append(UInt8(bitPattern: ch))
    }
    return (rc, String(decoding: bytes, as: UTF8.self))
}

private func tlsLoadServerContext(_ ctx: OpaquePointer, _ opts: TLSOptions) -> String? {
    guard let cert = opts.cert, let key = opts.key else {
        return "TLS server requires :cert and :key"
    }
    guard SSL_CTX_use_certificate_chain_file(ctx, cert) == 1 else {
        return "failed to load certificate chain: \(tlsErrorText())"
    }
    guard SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) == 1 else {
        return "failed to load private key: \(tlsErrorText())"
    }
    guard SSL_CTX_check_private_key(ctx) == 1 else {
        return "certificate/private key mismatch"
    }
    if let responsePath = opts.ocspResponse {
        let (der, readError) = tlsReadBoundedFile(responsePath, maxBytes: 262144)
        guard let der else { return readError }
        let (rc, message) = tlsCError { buffer, length in
            der.withUnsafeBufferPointer { bytes in
                lisp_ssl_ctx_set_ocsp_response(ctx, bytes.baseAddress, Int(bytes.count),
                                               buffer, length)
            }
        }
        if rc != 1 {
            return message.isEmpty ? "failed to load OCSP response file" : message
        }
    }
    if opts.requestClientCert || opts.requireClientCert || opts.ca != nil {
        var mode: Int32 = SSL_VERIFY_PEER
        if opts.requireClientCert { mode |= SSL_VERIFY_FAIL_IF_NO_PEER_CERT }
        SSL_CTX_set_verify(ctx, mode, nil)
        if let ca = opts.ca {
            guard SSL_CTX_load_verify_locations(ctx, ca, nil) == 1 else {
                return "failed to load client CA bundle: \(tlsErrorText())"
            }
        } else {
            _ = SSL_CTX_set_default_verify_paths(ctx)
        }
    }
    lisp_ssl_ctx_alpn_any(ctx)
    return nil
}

private func tlsLoadClientContext(_ ctx: OpaquePointer, _ opts: TLSOptions) -> String? {
    SSL_CTX_set_verify(ctx, opts.insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, nil)
    if let ca = opts.ca {
        guard SSL_CTX_load_verify_locations(ctx, ca, nil) == 1 else {
            return "failed to load CA bundle: \(tlsErrorText())"
        }
    } else {
        guard SSL_CTX_set_default_verify_paths(ctx) == 1 else {
            return "failed to load system trust store"
        }
    }
    if let cert = opts.cert, let key = opts.key {
        guard SSL_CTX_use_certificate_chain_file(ctx, cert) == 1,
              SSL_CTX_use_PrivateKey_file(ctx, key, SSL_FILETYPE_PEM) == 1,
              SSL_CTX_check_private_key(ctx) == 1 else {
            return "failed to load client certificate/key: \(tlsErrorText())"
        }
    } else if opts.cert != nil || opts.key != nil {
        return "client certificate and key must be supplied together"
    }
    if !opts.alpn.isEmpty {
        let wire = tlsAlpnWire(opts.alpn)
        let rc = wire.withUnsafeBufferPointer { buf in
            lisp_ssl_ctx_alpn(ctx, buf.baseAddress, UInt32(buf.count))
        }
        if rc != 0 { return "failed to configure ALPN" }
    }
    return nil
}

private func tlsLoadContext(_ opts: TLSOptions, server: Bool) -> (OpaquePointer?, String?) {
    guard let ctx = SSL_CTX_new(server ? TLS_server_method() : TLS_client_method()) else {
        return (nil, "SSL_CTX_new failed: \(tlsErrorText())")
    }
    lisp_ssl_ctx_harden(ctx)
    _ = lisp_ssl_ctx_min_version(ctx, opts.minVersion)
    guard lisp_ssl_ctx_verify_policy(ctx, server ? 1 : 0) == 1 else {
        SSL_CTX_free(ctx)
        return (nil, "failed to configure X.509 verification policy: \(tlsErrorText())")
    }

    let loadError = server ? tlsLoadServerContext(ctx, opts) : tlsLoadClientContext(ctx, opts)
    if let loadError {
        SSL_CTX_free(ctx)
        return (nil, loadError)
    }
    if let crl = opts.crl {
        guard lisp_ssl_ctx_crl(ctx, crl) == 1 else {
            SSL_CTX_free(ctx)
            return (nil, "failed to load CRL: \(tlsErrorText())")
        }
    }
    return (ctx, nil)
}

private func tlsWrapClient(_ ctx: OpaquePointer, fd: Int32, opts: TLSOptions,
                           host: String) -> (OpaquePointer?, String?) {
    guard let ssl = SSL_new(ctx) else { return (nil, "SSL_new failed: \(tlsErrorText())") }
    guard SSL_set_fd(ssl, fd) == 1 else {
        SSL_free(ssl)
        return (nil, "SSL_set_fd failed: \(tlsErrorText())")
    }
    let verifyHost = opts.serverName ?? host
    if !verifyHost.isEmpty {
        // SNI must be a DNS name; literal IPs are verified through the IP SAN
        // path inside lisp_ssl_set_verify_host.
        var isIP = false
        var addr = [UInt8](repeating: 0, count: 16)
        if inet_pton(AF_INET, verifyHost, &addr) == 1 || inet_pton(AF_INET6, verifyHost, &addr) == 1 {
            isIP = true
        }
        if !isIP {
            guard lisp_ssl_set_sni(ssl, verifyHost) == 1 else {
                SSL_free(ssl)
                return (nil, "failed to set SNI")
            }
        }
        if !opts.insecure {
            guard lisp_ssl_set_verify_host(ssl, verifyHost) == 1 else {
                SSL_free(ssl)
                return (nil, "failed to configure hostname verification")
            }
        }
    }
    if opts.ocspMode != 0 {
        guard lisp_ssl_request_ocsp(ssl) == 1 else {
            SSL_free(ssl)
            return (nil, "failed to request OCSP stapling")
        }
        _ = lisp_ssl_set_ocsp_policy(
            ssl,
            opts.ocspMode == 2 ? 1 : 0,
            opts.ocspFetch ? 1 : 0,
            UInt32(opts.ocspTimeoutMs),
            UInt32(opts.ocspMaxBytes))
    }
    return (ssl, nil)
}

func tlsWrapAccepted(ctx: OpaquePointer, fd: Int32) -> OpaquePointer? {
    guard let ssl = SSL_new(ctx) else { return nil }
    guard SSL_set_fd(ssl, fd) == 1 else {
        SSL_free(ssl)
        return nil
    }
    return ssl
}

private func tlsSchemeToTCP(_ uri: String) -> String? {
    if uri.hasPrefix("tcp://") { return uri }
    guard uri.hasPrefix("tls://") else { return nil }
    return "tcp://" + uri.dropFirst(6)
}

private func tlsParseHostPort(_ spec: String) -> (String, UInt16)? {
    if let parsed = parseHostPort(spec) { return parsed }
    // Default port 443 for tls://host and tls://[ipv6].
    if spec.hasPrefix("[") {
        guard let close = spec.firstIndex(of: "]"), spec.index(after: close) == spec.endIndex else {
            return nil
        }
        return (String(spec[spec.index(after: spec.startIndex)..<close]), 443)
    }
    if spec.contains(":") { return nil }
    return spec.isEmpty ? nil : (spec, 443)
}

private func callBuiltin(_ vm: VM, _ task: VMTask, _ name: String, _ argv: [Val]) -> (VMStatus, Val) {
    vm.ensureLazyModule(for: name)
    let idx = Int(vm.intern(name))
    guard idx < vm.globalSlots.count, vm.globalBound[idx],
          let box = vm.globalSlots[idx].obj as? CFuncBox else {
        return (.done, vm.makeErr("missing-builtin", name))
    }
    return argv.withUnsafeBufferPointer { box.fn(task, argv.count, $0) }
}

private let tlsHexDigits: [UInt8] = Array("0123456789abcdef".utf8)

private func tlsHexLower(_ bytes: [UInt8]) -> String {
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(tlsHexDigits[Int(byte >> 4)])
        out.append(tlsHexDigits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

func tlsPinsMatch(_ ssl: OpaquePointer, _ pins: [String]) -> Bool {
    guard !pins.isEmpty else { return true }
    var digest = [UInt8](repeating: 0, count: 32)
    guard lisp_ssl_peer_spki_sha256(ssl, &digest) == 1 else { return false }
    let candidate = tlsHexLower(digest)
    for pin in pins where pin == candidate { return true }
    return false
}

private func tlsPeerSPKIHex(_ ssl: OpaquePointer) -> String? {
    var digest = [UInt8](repeating: 0, count: 32)
    guard lisp_ssl_peer_spki_sha256(ssl, &digest) == 1 else { return nil }
    return tlsHexLower(digest)
}

// MARK: - Builtins

extension VM {
    func registerTLSBuiltins() {
        registerModule(namespace: "tls", [
            ("connect", { task, argc, argv in
                let vm = task.vm
                guard (argc == 1 || argc == 2), let uriObj = argv[0].obj as? StrObj,
                      uriObj.str.hasPrefix("tls://") else {
                    return (.done, vm.makeErr("invalid-uri", "tls/connect expects (tls://host[:port][, options])"))
                }
                let optionValue: Val? = argc == 2 ? argv[1] : nil
                let (parsed, optionError) = parseTLSOptions(optionValue, vm)
                guard var opts = parsed else {
                    return (.done, vm.makeErr("invalid-option", optionError ?? "invalid TLS options"))
                }
                if opts.ocspResponse != nil {
                    return (.done, vm.makeErr("invalid-option", ":ocsp-response is a server option"))
                }
                // Process-wide --require-revocation: with no CRL, default to
                // hard OCSP fetching (or a required staple in safe mode, where
                // fetching is disabled). A supplied CRL is already checked
                // hard by OpenSSL. Per-connection :require-revocation remains
                // additive.
                if vm.requireRevocation {
                    if opts.crl == nil { opts.ocspMode = 2 }
                    opts.requireRevocation = true
                }
                if opts.requireRevocation {
                    guard opts.ocspMode != 0 || opts.crl != nil else {
                        return (.done, vm.makeErr("invalid-option",
                            ":require-revocation needs :ocsp or :crl"))
                    }
                    if opts.ocspMode == 1 { opts.ocspMode = 2 }
                }
                let spec = String(uriObj.str.dropFirst(6))
                guard let (rawHost, port) = tlsParseHostPort(spec) else {
                    return (.done, vm.makeErr("invalid-uri", "expected tls://host:port"))
                }
                guard let host = tlsNormalizeHost(rawHost) else {
                    return (.done, vm.makeErr("invalid-uri",
                        "tls host must be a non-empty ASCII DNS name or IDNA (xn--) form"))
                }
                if let rawServerName = opts.serverName {
                    guard let normalized = tlsNormalizeHost(rawServerName) else {
                        return (.done, vm.makeErr("invalid-uri",
                            ":server-name must be a non-empty ASCII DNS name or IDNA (xn--) form"))
                    }
                    opts.serverName = normalized
                }
                if vm.policy.safe {
                    if opts.insecure {
                        return (.done, vm.makeErr("policy-denied", ":insecure is not allowed in safe mode"))
                    }
                    if let serverName = opts.serverName, serverName != host {
                        return (.done, vm.makeErr("policy-denied", "safe mode does not allow :server-name overrides"))
                    }
                    // The responder URL comes from the peer certificate and is
                    // outside the --allow-host allowlist; never fetch in safe
                    // mode. Stapled responses still validate.
                    opts.ocspFetch = false
                }
                if let deny = tlsCheckOptionFiles(opts, vm) {
                    return (.done, vm.makeErr("policy-denied", deny))
                }
                let (ctx, ctxError) = tlsLoadContext(opts, server: false)
                guard let ctx else {
                    return (.done, vm.makeErr("tls-context", ctxError ?? "TLS context setup failed"))
                }
                let (addresses, resolveError) = resolveAddresses(host: host, port: port, passive: false)
                if let resolveError {
                    SSL_CTX_free(ctx)
                    return (.done, vm.makeErr("resolve-err", resolveError))
                }
                let (allowedAddresses, policyError) = vm.policy.filterConnect(
                    host: host, port: port, addresses: addresses)
                if let policyError {
                    SSL_CTX_free(ctx)
                    return (.done, vm.makeErr("policy-denied", policyError))
                }
                var lastError = "no usable address"
                for resolved in allowedAddresses {
                    let fd = socket(resolved.family, resolved.sockType, resolved.proto)
                    if fd < 0 {
                        lastError = swiftString(cString: strerror(errno))
                        continue
                    }
                    setNonBlocking(fd)
                    var storage = resolved.storage
                    let rc = withUnsafePointer(to: &storage) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            connect(fd, sa, resolved.length)
                        }
                    }
                    if rc != 0 && errno != EINPROGRESS {
                        lastError = swiftString(cString: strerror(errno))
                        close(fd)
                        continue
                    }
                    let (ssl, sslError) = tlsWrapClient(ctx, fd: fd, opts: opts, host: host)
                    guard let ssl else {
                        lastError = sslError ?? "TLS setup failed"
                        close(fd)
                        continue
                    }
                    let stream = StreamObj(kind: .tcp, fd: fd,
                                           caps: [.readable, .writable, .zeroCopy],
                                           reactor: task.reactor)
                    stream.ssl = ssl
                    stream.sslCtxOwned = ctx
                    stream.tlsPins = opts.pins
                    stream.ioTimeoutMs = opts.timeoutMs
                    stream.tlsOCSPMode = opts.ocspMode
                    task.reactor?.parkIo(PendingIo(
                        fd: fd, op: .tlsHandshake, task: task, stream: stream,
                        deadlineMs: opts.timeoutMs > 0 ? monotonicNowMs() + opts.timeoutMs : 0,
                        wantWrite: true, serverMode: false))
                    return (.yielded, .nil)
                }
                SSL_CTX_free(ctx)
                return (.done, vm.makeErr("connect-err", lastError))
            }),

            ("listen", { task, argc, argv in
                let vm = task.vm
                guard argc == 2, let uriObj = argv[0].obj as? StrObj,
                      let tcpURI = tlsSchemeToTCP(uriObj.str) else {
                    return (.done, vm.makeErr("invalid-uri", "tls/listen expects (tls://host:port, options)"))
                }
                let (opts, optionError) = parseTLSOptions(argv[1], vm)
                guard let opts else {
                    return (.done, vm.makeErr("invalid-option", optionError ?? "invalid TLS options"))
                }
                // --require-revocation covers the server's client-certificate
                // verification too. OCSP stapling is about the server's own
                // certificate, so client revocation needs a CRL.
                if vm.requireRevocation,
                   (opts.requestClientCert || opts.requireClientCert || opts.ca != nil),
                   opts.crl == nil {
                    return (.done, vm.makeErr("invalid-option",
                        "--require-revocation requires :crl when the server verifies client certificates"))
                }
                if opts.requireRevocation {
                    return (.done, vm.makeErr("invalid-option",
                        ":require-revocation is a client option; use :ocsp-response to staple"))
                }
                if opts.ocspMode != 0 || opts.ocspFetch == false {
                    return (.done, vm.makeErr("invalid-option",
                        ":ocsp is a client option; use :ocsp-response to staple"))
                }
                if vm.policy.safe && opts.insecure {
                    return (.done, vm.makeErr("policy-denied", ":insecure is not allowed in safe mode"))
                }
                if let deny = tlsCheckOptionFiles(opts, vm) {
                    return (.done, vm.makeErr("policy-denied", deny))
                }
                let (ctx, ctxError) = tlsLoadContext(opts, server: true)
                guard let ctx else {
                    return (.done, vm.makeErr("tls-context", ctxError ?? "TLS context setup failed"))
                }
                let (status, result) = callBuiltin(vm, task, "net/listen", [.obj(StrObj(tcpURI))])
                guard status == .done, !result.isErr, let info = result.obj as? MapObj,
                      let stream = info.get(.kw(vm.intern("stream")))?.obj as? StreamObj else {
                    SSL_CTX_free(ctx)
                    return (status, result)
                }
                stream.sslCtx = ctx
                stream.ioTimeoutMs = opts.timeoutMs
                tlsDebug("tls/listen attached ctx=\(ctx) stream=\(ObjectIdentifier(stream))\n")
                return (.done, result)
            }),

            // Accepting a TLS listener is performed by net/accept: it notices
            // the listener's SSL_CTX and performs SSL_accept through Reactor.
            ("accept", { task, argc, argv in
                callBuiltin(task.vm, task, "net/accept", Array(argv))
            }),

            ("close", { task, argc, argv in
                callBuiltin(task.vm, task, "sys.io/close", Array(argv))
            }),

            ("alpn", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl else {
                    return (.done, .nil)
                }
                var len: UInt32 = 0
                guard let proto = lisp_ssl_alpn_selected(ssl, &len), len > 0 else {
                    return (.done, .nil)
                }
                let bytes = Array(UnsafeBufferPointer(start: proto, count: Int(len)))
                return (.done, .obj(StrObj(String(decoding: bytes, as: UTF8.self))))
            }),

            ("version", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl,
                      let version = SSL_get_version(ssl) else {
                    return (.done, .nil)
                }
                return (.done, .obj(StrObj(swiftString(cString: version))))
            }),

            ("cipher", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl,
                      let cipher = lisp_ssl_cipher_name(ssl) else {
                    return (.done, .nil)
                }
                return (.done, .obj(StrObj(swiftString(cString: cipher))))
            }),

            ("peer-subject", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl,
                      let raw = lisp_ssl_peer_subject(ssl) else {
                    return (.done, .nil)
                }
                defer { lisp_ssl_free_string(raw) }
                return (.done, .obj(StrObj(swiftString(cString: raw))))
            }),

            ("peer-spki-sha256", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl else {
                    return (.done, .nil)
                }
                return (.done, tlsPeerSPKIHex(ssl).map { .obj(StrObj($0)) } ?? .nil)
            }),

            ("peer-issuer", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl,
                      let raw = lisp_ssl_peer_issuer(ssl) else {
                    return (.done, .nil)
                }
                defer { lisp_ssl_free_string(raw) }
                return (.done, .obj(StrObj(swiftString(cString: raw))))
            }),

            ("verify-result", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj, let ssl = s.ssl else {
                    return (.done, .nil)
                }
                return (.done, .i64(Int64(lisp_ssl_verify_result(ssl))))
            })
        ])
    }
}
