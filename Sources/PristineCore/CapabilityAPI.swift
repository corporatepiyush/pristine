//
//  CapabilityAPI.swift
//  Pristine
//
//  Frozen, byte-oriented interfaces for cold feature modules (codecs, crypto,
//  TLS, layered streams). These types deliberately do not mention `Val`, so a
//  feature target can depend on this contract without importing VM internals.
//
//  Rules:
//  - Trusted mode has no implicit limits: every `Limits` field defaults to nil.
//  - A caller that supplies a limit owns the failure behavior; backends must
//    enforce limits while producing/consuming bytes, never after the fact.
//  - Backends are value-oriented and must not retain caller buffers.
//

import Foundation

// MARK: - Limits

/// Explicit per-operation limits.
///
/// `nil` means unbounded. The default `Limits()` is therefore the trusted-mode
/// contract; `--safe` constructs a populated value and passes it explicitly.
public struct Limits: Sendable, Equatable {
    public var maxInputBytes: Int?
    public var maxOutputBytes: Int?
    /// Maximum output/input ratio, checked incrementally by streaming codecs.
    public var maxExpansionRatio: Double?
    public var maxMemoryBytes: Int?
    public var timeout: Duration?

    public init(
        maxInputBytes: Int? = nil,
        maxOutputBytes: Int? = nil,
        maxExpansionRatio: Double? = nil,
        maxMemoryBytes: Int? = nil,
        timeout: Duration? = nil
    ) {
        self.maxInputBytes = maxInputBytes
        self.maxOutputBytes = maxOutputBytes
        self.maxExpansionRatio = maxExpansionRatio
        self.maxMemoryBytes = maxMemoryBytes
        self.timeout = timeout
    }

    /// Trusted mode: no caps. This is a value, not a hidden global policy.
    public static let trusted = Limits()
}

// MARK: - Errors

public enum CapabilityError: Error, Sendable, Equatable, CustomStringConvertible {
    case unsupported(String)
    case invalidParameter(String)
    case limitExceeded(String)
    case backend(String)

    public var description: String {
        switch self {
        case .unsupported(let what): return "unsupported: \(what)"
        case .invalidParameter(let what): return "invalid parameter: \(what)"
        case .limitExceeded(let what): return "limit exceeded: \(what)"
        case .backend(let what): return "backend error: \(what)"
        }
    }
}

// MARK: - Compression

public enum CompressionAlgorithm: String, Sendable, CaseIterable {
    case deflate
    case gzip
    case zstd
    case lz4
}

/// Streaming is the production path; this seed contract is the one-shot form
/// used by first-party tests and the initial builtins. Streaming adds
/// `CodecStream` in the codec wave without changing these calls.
public protocol CodecBackend: Sendable {
    func compress(
        _ input: [UInt8],
        algorithm: CompressionAlgorithm,
        level: Int,
        limits: Limits?
    ) throws -> [UInt8]

    func decompress(
        _ input: [UInt8],
        algorithm: CompressionAlgorithm,
        limits: Limits?
    ) throws -> [UInt8]
}

// MARK: - Crypto

public enum HashAlgorithm: String, Sendable, CaseIterable {
    case sha1          // legacy interoperability only; not a default
    case sha256
    case sha384
    case sha512
    case sha3_256
    case sha3_512
    case blake2b256
    case blake2s256
}

public enum AEADAlgorithm: String, Sendable, CaseIterable {
    case aes128gcm
    case aes256gcm
    case chacha20poly1305
}

public struct Argon2idParameters: Sendable, Equatable {
    /// Memory in KiB. OWASP's current baseline is 19 MiB for interactive use.
    public var memoryKiB: Int
    public var iterations: Int
    public var parallelism: Int
    public var outputLength: Int

    public init(
        memoryKiB: Int = 19 * 1024,
        iterations: Int = 2,
        parallelism: Int = 1,
        outputLength: Int = 32
    ) {
        self.memoryKiB = memoryKiB
        self.iterations = iterations
        self.parallelism = parallelism
        self.outputLength = outputLength
    }
}

/// Byte-oriented crypto contract. Asymmetric key handles live in the crypto
/// module and never cross this protocol as raw secret bytes.
public protocol CryptoBackend: Sendable {
    func randomBytes(count: Int) throws -> [UInt8]

    func hash(_ algorithm: HashAlgorithm, _ input: [UInt8]) throws -> [UInt8]

    func hmac(
        _ algorithm: HashAlgorithm,
        key: [UInt8],
        message: [UInt8]
    ) throws -> [UInt8]

    func hkdf(
        _ algorithm: HashAlgorithm,
        inputKeyMaterial: [UInt8],
        salt: [UInt8],
        info: [UInt8],
        outputLength: Int
    ) throws -> [UInt8]

    func pbkdf2(
        _ algorithm: HashAlgorithm,
        password: [UInt8],
        salt: [UInt8],
        iterations: Int,
        outputLength: Int
    ) throws -> [UInt8]

    func scrypt(
        password: [UInt8],
        salt: [UInt8],
        n: Int,
        r: Int,
        p: Int,
        outputLength: Int
    ) throws -> [UInt8]

    func argon2id(
        password: [UInt8],
        salt: [UInt8],
        parameters: Argon2idParameters
    ) throws -> [UInt8]

    func aeadSeal(
        _ algorithm: AEADAlgorithm,
        key: [UInt8],
        nonce: [UInt8],
        plaintext: [UInt8],
        authenticatedData: [UInt8]
    ) throws -> [UInt8]

    func aeadOpen(
        _ algorithm: AEADAlgorithm,
        key: [UInt8],
        nonce: [UInt8],
        ciphertext: [UInt8],
        authenticatedData: [UInt8]
    ) throws -> [UInt8]
}

// MARK: - Streams

public struct StreamCapabilities: OptionSet, Sendable, Hashable {
    public let rawValue: UInt32

    public init(rawValue: UInt32) {
        self.rawValue = rawValue
    }

    public static let read = StreamCapabilities(rawValue: 1 << 0)
    public static let write = StreamCapabilities(rawValue: 1 << 1)
    public static let seek = StreamCapabilities(rawValue: 1 << 2)
    public static let deadlines = StreamCapabilities(rawValue: 1 << 3)
    public static let halfClose = StreamCapabilities(rawValue: 1 << 4)
    public static let datagram = StreamCapabilities(rawValue: 1 << 5)
    public static let duplex = StreamCapabilities(rawValue: 1 << 6)
}

/// A layered stream is owned by exactly one task/reactor at a time.
public protocol StreamLayer: AnyObject {
    var capabilities: StreamCapabilities { get }

    /// Returns 0 at EOF. Throws on timeout/cancel/transport error.
    func read(into buffer: UnsafeMutableRawBufferPointer, timeout: Duration?) throws -> Int

    /// Writes at least one byte or throws; callers loop for full writes.
    func write(_ bytes: UnsafeRawBufferPointer, timeout: Duration?) throws -> Int

    func close() throws
}

// MARK: - VM boundary (internal until the first feature target extracts)

/// The narrow surface a future feature target gets from the VM. Kept internal
/// in Wave 0 so the public library surface stays honest: no feature module
/// exists yet to consume it.
protocol VMCapability: AnyObject {
    func makeError(_ code: String, _ message: String) -> Val
    func intern(_ string: String) -> UInt32
    func globalSlot(_ symbol: UInt32) -> Val
    func setGlobalSlot(_ symbol: UInt32, _ value: Val)
    func registerBuiltins(namespace: String, _ entries: [(String, LispCFn)])
}
