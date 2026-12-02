//
//  SafeMode.swift
//  Pristine
//
//  Opt-in capability policy for untrusted programs. Trusted mode remains
//  uncapped; safe mode denies FFI/raw pointers and requires explicit
//  filesystem/network allowlists. Paths are canonicalized with realpath and
//  compared by components, not string prefixes. Host allowlists pin the
//  addresses resolved at startup so DNS rebinding cannot redirect a permitted
//  connection to an unlisted IP.
//

import Foundation

struct AllowedEndpoint {
    let host: String
    let port: UInt16?
    /// Addresses resolved when the policy was built. Empty means "any"
    /// (explicit `*` wildcard only).
    let pinned: Set<String>
}

func numericAddress(_ storage: sockaddr_storage) -> String? {
    var copy = storage
    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
    let rc = withUnsafePointer(to: &copy) { ptr in
        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
            #if canImport(Darwin)
            let len = socklen_t(sa.pointee.sa_len)
            #else
            let len: socklen_t = storageFamily(storage) == AF_INET
                ? socklen_t(MemoryLayout<sockaddr_in>.size)
                : socklen_t(MemoryLayout<sockaddr_in6>.size)
            #endif
            return getnameinfo(sa, len, &host, socklen_t(host.count),
                               nil, 0, NI_NUMERICHOST)
        }
    }
    guard rc == 0 else { return nil }
    var bytes: [UInt8] = []
    bytes.reserveCapacity(Int(NI_MAXHOST))
    for ch in host {
        if ch == 0 { break }
        bytes.append(UInt8(bitPattern: ch))
    }
    return String(decoding: bytes, as: UTF8.self)
}

private func endpointAddresses(host: String, port: UInt16) -> Set<String> {
    var pinned = Set<String>()
    if host == "*" { return pinned }
    let (addresses, _) = resolveAddresses(host: host, port: port, passive: false)
    for addr in addresses {
        if let numeric = numericAddress(addr.storage) { pinned.insert(numeric) }
    }
    return pinned
}

private func normalizedHost(_ host: String) -> String {
    var h = host.lowercased()
    if h.hasSuffix(".") { h.removeLast() }
    return h
}

// SAFETY: the policy is built once during startup, then treated as immutable;
// only the VM/reactor thread reads it after construction.
final class SecurityPolicy: @unchecked Sendable { // scan:allow concurrency-escape immutable after startup
    static let trusted = SecurityPolicy(safe: false)

    let safe: Bool
    let allowFFI: Bool
    let readRoots: [String]
    let writeRoots: [String]
    let allowAnyHost: Bool
    let allowedHosts: [AllowedEndpoint]
    let allowedBinds: [AllowedEndpoint]
    let maxReaderDepth: Int
    let maxFileBytes: Int
    let maxStreamReadBytes: Int
    let maxDecodedBytes: Int
    let maxRandomBytes: Int
    let maxKDFMemoryKiB: Int
    let maxKDFIterations: Int
    let maxKDFOutputBytes: Int
    let maxKDFParallelism: Int

    init(safe: Bool,
         allowFFI: Bool = false,
         readRoots: [String] = [],
         writeRoots: [String] = [],
         allowedHosts: [AllowedEndpoint] = [],
         allowedBinds: [AllowedEndpoint] = [],
         maxReaderDepth: Int = 2048,
         maxFileBytes: Int = 1 << 30,
         maxStreamReadBytes: Int = 64 << 20,
         maxDecodedBytes: Int = 256 << 20,
         maxRandomBytes: Int = 1 << 20,
         maxKDFMemoryKiB: Int = 1 << 20,
         maxKDFIterations: Int = 10_000_000,
         maxKDFOutputBytes: Int = 1 << 20,
         maxKDFParallelism: Int = 16) {
        self.safe = safe
        self.allowFFI = allowFFI
        self.readRoots = readRoots
        self.writeRoots = writeRoots
        self.allowedHosts = allowedHosts
        self.allowedBinds = allowedBinds
        self.allowAnyHost = allowedHosts.contains { $0.host == "*" }
        self.maxReaderDepth = maxReaderDepth
        self.maxFileBytes = maxFileBytes
        self.maxStreamReadBytes = maxStreamReadBytes
        self.maxDecodedBytes = maxDecodedBytes
        self.maxRandomBytes = maxRandomBytes
        self.maxKDFMemoryKiB = maxKDFMemoryKiB
        self.maxKDFIterations = maxKDFIterations
        self.maxKDFOutputBytes = maxKDFOutputBytes
        self.maxKDFParallelism = maxKDFParallelism
    }

    // MARK: Filesystem

    static func canonicalRoot(_ path: String) -> String? {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        guard let real = realpath(standardized, nil) else { return nil }
        defer { free(real) }
        return swiftString(cString: real)
    }

    static func canonicalFile(_ path: String, forWrite: Bool) -> String? {
        let standardized = URL(fileURLWithPath: path).standardizedFileURL.path
        if !forWrite {
            guard let real = realpath(standardized, nil) else { return nil }
            defer { free(real) }
            return swiftString(cString: real)
        }
        // If the file exists, resolve symlinks and check the final target.
        if let real = realpath(standardized, nil) {
            defer { free(real) }
            return swiftString(cString: real)
        }
        // Creating: the parent must exist and be canonicalizable.
        let parent = (standardized as NSString).deletingLastPathComponent
        let base = (standardized as NSString).lastPathComponent
        guard !base.isEmpty, base != ".", base != "..",
              let realParent = realpath(parent, nil) else { return nil }
        defer { free(realParent) }
        let root = swiftString(cString: realParent)
        return root == "/" ? "/" + base : root + "/" + base
    }

    static func path(_ path: String, inside roots: [String]) -> Bool {
        for root in roots {
            if root == "/" { return path.hasPrefix("/") }
            if path == root { return true }
            if path.hasPrefix(root) && path.dropFirst(root.count).first == "/" { return true }
        }
        return false
    }

    func checkRead(_ path: String) -> String? {
        guard safe else { return nil }
        guard let canonical = SecurityPolicy.canonicalFile(path, forWrite: false) else {
            return "cannot resolve path: \(path)"
        }
        guard SecurityPolicy.path(canonical, inside: readRoots) else {
            return "read denied outside allowed roots: \(path)"
        }
        return nil
    }

    /// Returns the canonical path to open, or a denial message.
    func checkFile(_ path: String, needRead: Bool, needWrite: Bool) -> (String?, String?) {
        guard safe else { return (path, nil) }
        guard let canonical = SecurityPolicy.canonicalFile(path, forWrite: needWrite) else {
            return (nil, "cannot resolve path: \(path)")
        }
        if needRead && !SecurityPolicy.path(canonical, inside: readRoots) {
            return (nil, "read denied outside allowed roots: \(path)")
        }
        if needWrite && !SecurityPolicy.path(canonical, inside: writeRoots) {
            return (nil, "write denied outside allowed roots: \(path)")
        }
        return (canonical, nil)
    }

    // MARK: Network

    func checkBind(host: String, port: UInt16) -> String? {
        guard safe else { return nil }
        let wantedHost = normalizedHost(host)
        for entry in allowedBinds {
            if entry.host != "*" && normalizedHost(entry.host) != wantedHost { continue }
            if let allowedPort = entry.port, port != 0, allowedPort != port { continue }
            return nil
        }
        return "bind denied for \(host):\(port)"
    }

    /// Filters resolved addresses to those pinned by an allowed host entry.
    func filterConnect(host: String, port: UInt16,
                       addresses: [ResolvedAddress]) -> ([ResolvedAddress], String?) {
        guard safe else { return (addresses, nil) }
        let wantedHost = normalizedHost(host)
        var allowedPins = Set<String>()
        var hostMatched = false
        for entry in allowedHosts { // scan:allow DOD01 allowedHosts is a small immutable config list
            let entryHost = normalizedHost(entry.host)
            if entry.host != "*" && entryHost != wantedHost { continue }
            if let entryPort = entry.port, entryPort != port { continue }
            hostMatched = true
            if entry.host == "*" { return (addresses, nil) }
            allowedPins.formUnion(entry.pinned)
        }
        guard hostMatched else { return ([], "connect denied for \(host):\(port)") }
        var filtered: [ResolvedAddress] = []
        filtered.reserveCapacity(addresses.count)
        for addr in addresses {
            guard let numeric = numericAddress(addr.storage) else { continue }
            if allowedPins.contains(numeric) { filtered.append(addr) } // scan:allow DOD05 allowedPins is a Set membership test, O(1)
        }
        if filtered.isEmpty {
            return ([], "connect denied: \(host):\(port) did not resolve to a pinned address")
        }
        return (filtered, nil)
    }

}

// MARK: - CLI allowlist parsing

struct SecurityPolicyBuilder {
    var safe = false
    var allowFFI = false
    var readRoots: [String] = []
    var writeRoots: [String] = []
    var hosts: [AllowedEndpoint] = []
    var binds: [AllowedEndpoint] = []
    var errors: [String] = []

    mutating func addReadRoot(_ path: String) {
        guard let root = SecurityPolicy.canonicalRoot(path) else {
            errors.append("--allow-read: cannot resolve directory: \(path)")
            return
        }
        readRoots.append(root)
    }

    mutating func addWriteRoot(_ path: String) {
        guard let root = SecurityPolicy.canonicalRoot(path) else {
            errors.append("--allow-write: cannot resolve directory: \(path)")
            return
        }
        writeRoots.append(root)
    }

    mutating func addHost(_ spec: String) {
        guard let (host, port) = parseEndpointSpec(spec) else {
            errors.append("--allow-host: expected host[:port|:*]: \(spec)")
            return
        }
        let pinned = endpointAddresses(host: host, port: port ?? 0)
        hosts.append(AllowedEndpoint(host: host, port: port, pinned: pinned))
    }

    mutating func addBind(_ spec: String) {
        guard let (host, port) = parseEndpointSpec(spec) else {
            errors.append("--allow-bind: expected host:port: \(spec)")
            return
        }
        binds.append(AllowedEndpoint(host: host, port: port, pinned: []))
    }

    func build() -> SecurityPolicy {
        SecurityPolicy(safe: safe, allowFFI: allowFFI,
                       readRoots: readRoots, writeRoots: writeRoots,
                       allowedHosts: hosts, allowedBinds: binds)
    }
}

private func parseEndpointSpec(_ spec: String) -> (String, UInt16?)? {
    if spec == "*" { return ("*", nil) }
    if spec.hasPrefix("[") {
        guard let close = spec.firstIndex(of: "]") else { return nil }
        let host = String(spec[spec.index(after: spec.startIndex)..<close])
        let rest = spec[spec.index(after: close)...]
        if rest.isEmpty { return (host, nil) }
        guard rest.first == ":" else { return nil }
        let portPart = rest.dropFirst()
        if portPart == "*" { return (host, nil) }
        guard let port = UInt16(portPart) else { return nil }
        return (host, port)
    }
    if spec == "*:*" { return ("*", nil) }
    guard let colon = spec.lastIndex(of: ":") else { return (spec, nil) }
    let host = String(spec[..<colon])
    let portPart = spec[spec.index(after: colon)...]
    guard !host.contains(":") else { return nil }
    if portPart == "*" { return (host, nil) }
    guard let port = UInt16(portPart) else { return nil }
    return (host, port)
}
