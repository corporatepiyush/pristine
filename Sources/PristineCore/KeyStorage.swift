//
//  KeyStorage.swift
//  Pristine
//
//  Opaque key objects, encrypted PKCS#8 PEM import/export, and the on-disk
//  key store. All asymmetric primitives still come from OpenSSL; this file
//  only adds the surrounding policy:
//
//    * `KeyObj` never formats key material. `formatVal` delegates to
//      `lispFormat`, which prints `#<key p256 private redacted>`.
//    * private keys written through `crypto/key-save` use the v2 authenticated
//      envelope in `KeyEnvelope.swift` (Argon2id + AES-256-GCM). Files written
//      by older builds are OpenSSL PKCS#8 PEM (AES-256-CBC + PBKDF2) and are
//      still readable; the next save/rotation rewrites them as v2. The store
//      directory is 0700, files are 0600, and writes use temp-file + rename.
//    * `crypto/pem-export-private`/`pem-import-private` intentionally remain
//      OpenSSL-compatible PKCS#8 PEM for interoperability; they are not the
//      authenticated on-disk store format. See docs/KEY_STORAGE.md.
//    * key names are a small ASCII allowlist; path separators and leading
//      dots are rejected before any filesystem call.
//
// Zeroization honesty: passphrase, derived-key, and plaintext buffers that we
// own are wiped with OPENSSL_cleanse where practical. Swift `String` and
// `[UInt8]` copies made by ARC/the standard library are not guaranteed to be
// wiped: strings are immutable, the compiler may copy them, and
// Foundation/OpenSSL BIO/EVP paths allocate temporary buffers we cannot reach.
// We therefore do not claim perfect zeroization; we only minimise and wipe the
// buffers we control.
//

import Foundation
import COpenSSL

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

#if canImport(Security)
import Security
#endif

/// Opaque, redacted key handle. Raw PEM bytes are retained internally so the
/// existing PEM-string builtins can keep working, but they are never exposed
/// through `formatVal`, `str`, logs, or error messages.
final class KeyObj: LispFormattable {
    let algorithm: String
    let privatePEM: String?
    let publicPEM: String?
    let privateRaw: [UInt8]?
    let publicRaw: [UInt8]?

    init(
        algorithm: String,
        privatePEM: String? = nil,
        publicPEM: String? = nil,
        privateRaw: [UInt8]? = nil,
        publicRaw: [UInt8]? = nil
    ) {
        self.algorithm = algorithm
        self.privatePEM = privatePEM
        self.publicPEM = publicPEM
        self.privateRaw = privateRaw
        self.publicRaw = publicRaw
    }

    var hasPrivate: Bool { privatePEM != nil || privateRaw != nil }

    func lispFormat(_ vm: VM) -> String {
        let visibility = hasPrivate ? "private" : "public"
        return "#<key \(algorithm) \(visibility) redacted>"
    }
}

struct KeyFailure {
    let code: String
    let message: String

    init(_ code: String, _ message: String) {
        self.code = code
        self.message = message
    }
}

private struct KeyPEMPassBox {
    var bytes: UnsafePointer<UInt8>?
    var length: Int
}

/// OpenSSL password callback. It copies at most `size` bytes and never
/// consults a terminal, so an encrypted key without a supplied password fails
/// instead of prompting. This must be a top-level function to form a C
/// function pointer.
private func keyPEMPasswordCallback(
    _ buf: UnsafeMutablePointer<CChar>?,
    _ size: Int32,
    _ rwflag: Int32,
    _ userdata: UnsafeMutableRawPointer?
) -> Int32 {
    guard let buf, size > 0, let userdata else { return 0 }
    let box = userdata.assumingMemoryBound(to: KeyPEMPassBox.self)
    guard let source = box.pointee.bytes else { return 0 }
    let count = min(Int(size), box.pointee.length)
    guard count > 0 else { return 0 }
    memcpy(buf, source, count)
    return Int32(count)
}

enum KeyStorageLimits {
    /// PEM text accepted from Lisp or read from disk. Keys are tiny; this is
    /// only a denial-of-service bound, not a key-size policy.
    static let maxPEMBytes = 1 << 20          // 1 MiB
    static let maxStoredFileBytes = 2 << 20   // 2 MiB
    static let maxPassphraseBytes = 1024
    static let maxKeyNameBytes = 128
    static let keyFileSuffix = ".pem"
    /// OWASP-scale PBKDF2-SHA256 work factor for PKCS#8 at-rest wrapping.
    static let pemPBKDF2Iterations = 600_000
    static let serviceName = "pristine.keys"
}

enum KeyStorage {
    // MARK: - Buffer hygiene

    /// Best-effort wipe for mutable byte buffers we own. OPENSSL_cleanse is
    /// specified not to be elided; the trailing zero loop also covers the
    /// (rare) case where a platform's cleanse implementation is unavailable.
    static func zeroize(_ bytes: inout [UInt8]) {
        let count = bytes.count
        guard count > 0 else { return }
        bytes.withUnsafeMutableBytes { raw in
            if let base = raw.baseAddress {
                OPENSSL_cleanse(base, count)
                base.initializeMemory(as: UInt8.self, repeating: 0, count: count)
            }
        }
    }

    /// Validates and converts a passphrase. Empty and NUL-containing strings
    /// are rejected because OpenSSL's PEM callbacks are length-delimited but
    /// callers must not be able to smuggle an embedded terminator.
    static func passphraseBytes(_ passphrase: String) -> ([UInt8]?, KeyFailure?) {
        // Check the UTF-8 length before allocating a byte copy.
        let byteCount = passphrase.utf8.count
        guard byteCount > 0 else {
            return (nil, KeyFailure("passphrase-error", "passphrase must not be empty"))
        }
        guard byteCount <= KeyStorageLimits.maxPassphraseBytes else {
            return (nil, KeyFailure("passphrase-error", "passphrase is too long"))
        }
        let bytes = Array(passphrase.utf8)
        guard !bytes.contains(0) else {
            return (nil, KeyFailure("passphrase-error", "passphrase contains a NUL byte"))
        }
        return (bytes, nil)
    }

    // MARK: - PEM parsing

    static func algorithmName(_ pkey: OpaquePointer) -> String {
        switch EVP_PKEY_get_base_id(pkey) {
        case EVP_PKEY_ED25519: return "ed25519"
        case EVP_PKEY_X25519: return "x25519"
        case EVP_PKEY_RSA, EVP_PKEY_RSA_PSS: return "rsa"
        case EVP_PKEY_EC:
            // The interpreter's ECDSA builtin is P-256; keep other curves
            // clearly labelled rather than claiming P-256.
            return EVP_PKEY_get_bits(pkey) == 256 ? "p256" : "ec"
        default: return "unknown"
        }
    }

    private static func rawPrivateBytes(_ pkey: OpaquePointer) -> [UInt8]? {
        var length = 0
        guard EVP_PKEY_get_raw_private_key(pkey, nil, &length) == 1, length > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: length)
        let ok = bytes.withUnsafeMutableBufferPointer { buf in
            EVP_PKEY_get_raw_private_key(pkey, buf.baseAddress, &length)
        }
        guard ok == 1, length == bytes.count else { return nil }
        return bytes
    }

    private static func rawPublicBytes(_ pkey: OpaquePointer) -> [UInt8]? {
        var length = 0
        guard EVP_PKEY_get_raw_public_key(pkey, nil, &length) == 1, length > 0 else { return nil }
        var bytes = [UInt8](repeating: 0, count: length)
        let ok = bytes.withUnsafeMutableBufferPointer { buf in
            EVP_PKEY_get_raw_public_key(pkey, buf.baseAddress, &length)
        }
        guard ok == 1, length == bytes.count else { return nil }
        return bytes
    }

    private static func readBIO(_ bio: OpaquePointer, limit: Int) -> String? {
        var out: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 4096)
        while true {
            let n = chunk.withUnsafeMutableBytes { raw -> Int32 in // scan:allow DOD21 partial BIO/file I/O requires a per-call buffer view
                BIO_read(bio, raw.baseAddress, Int32(raw.count))
            }
            if n <= 0 { break }
            out.append(contentsOf: chunk[0..<Int(n)])
            if out.count > limit {
                zeroize(&out)
                return nil
            }
        }
        guard !out.isEmpty else { return nil }
        let text = String(decoding: out, as: UTF8.self)
        zeroize(&out)
        return text
    }

    private static func writePrivatePEM(_ pkey: OpaquePointer) -> String? {
        guard let bio = BIO_new(BIO_s_mem()) else { return nil }
        defer { BIO_free(bio) }
        guard PEM_write_bio_PrivateKey(bio, pkey, nil, nil, 0, nil, nil) == 1 else {
            return nil
        }
        return readBIO(bio, limit: KeyStorageLimits.maxPEMBytes)
    }

    private static func writePublicPEM(_ pkey: OpaquePointer) -> String? {
        guard let bio = BIO_new(BIO_s_mem()) else { return nil }
        defer { BIO_free(bio) }
        guard PEM_write_bio_PUBKEY(bio, pkey) == 1 else { return nil }
        return readBIO(bio, limit: KeyStorageLimits.maxPEMBytes)
    }

    private static func loadPublicKeyPEM(_ pem: String) -> OpaquePointer? {
        var bytes = Array(pem.utf8)
        defer { zeroize(&bytes) }
        var key: OpaquePointer?
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress,
                  let bio = BIO_new_mem_buf(base, Int32(bytes.count)) else { return }
            defer { BIO_free(bio) }
            key = PEM_read_bio_PUBKEY(bio, nil, nil, nil)
        }
        return key
    }

    private static func loadPrivateKeyPEM(
        _ pem: String,
        passphrase: [UInt8]?
    ) -> OpaquePointer? {
        var bytes = Array(pem.utf8)
        defer { zeroize(&bytes) }
        var key: OpaquePointer?
        bytes.withUnsafeBytes { raw in
            guard let base = raw.baseAddress,
                  let bio = BIO_new_mem_buf(base, Int32(bytes.count)) else { return }
            defer { BIO_free(bio) }
            if let passphrase, !passphrase.isEmpty {
                var box = KeyPEMPassBox(bytes: nil, length: passphrase.count)
                key = passphrase.withUnsafeBytes { passRaw -> OpaquePointer? in
                    box.bytes = passRaw.bindMemory(to: UInt8.self).baseAddress
                    return withUnsafeMutablePointer(to: &box) { boxPtr in
                        PEM_read_bio_PrivateKey(bio, nil, keyPEMPasswordCallback, boxPtr)
                    }
                }
            } else {
                // Always supply a callback: OpenSSL's default callback may read
                // from the terminal. With nil userdata ours returns 0, so an
                // unexpected encrypted PEM fails instead of prompting.
                key = PEM_read_bio_PrivateKey(bio, nil, keyPEMPasswordCallback, nil)
            }
        }
        return key
    }

    private static func makeKeyObject(
        pkey: OpaquePointer,
        includePrivate: Bool
    ) -> (KeyObj?, KeyFailure?) {
        let algorithm = algorithmName(pkey)
        let publicPEM = writePublicPEM(pkey)
        guard let publicPEM else {
            return (nil, KeyFailure("pem-error", "could not export public key"))
        }
        var privatePEM: String?
        if includePrivate {
            privatePEM = writePrivatePEM(pkey)
            guard privatePEM != nil else {
                return (nil, KeyFailure("pem-error", "could not export private key"))
            }
        }
        var privateRaw: [UInt8]?
        var publicRaw: [UInt8]?
        if algorithm == "ed25519" || algorithm == "x25519" {
            if includePrivate { privateRaw = rawPrivateBytes(pkey) }
            publicRaw = rawPublicBytes(pkey)
        }
        return (KeyObj(
            algorithm: algorithm,
            privatePEM: privatePEM,
            publicPEM: publicPEM,
            privateRaw: privateRaw,
            publicRaw: publicRaw
        ), nil)
    }

    /// Parses an unencrypted private or public PEM into a `KeyObj`.
    /// Encrypted PEMs are rejected here; use `importEncryptedPrivatePEM`.
    static func keyObject(fromPEM text: String) -> (KeyObj?, KeyFailure?) {
        guard text.utf8.count <= KeyStorageLimits.maxPEMBytes else {
            return (nil, KeyFailure("pem-error", "PEM is too large"))
        }
        if text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") {
            return (nil, KeyFailure("pem-error", "encrypted PEM requires crypto/pem-import-private"))
        }
        if text.contains("Proc-Type: 4,ENCRYPTED") {
            return (nil, KeyFailure("pem-error", "encrypted PEM requires crypto/pem-import-private"))
        }

        ERR_clear_error()
        if let pkey = loadPrivateKeyPEM(text, passphrase: nil) {
            defer { EVP_PKEY_free(pkey) }
            return makeKeyObject(pkey: pkey, includePrivate: true)
        }
        ERR_clear_error()

        if let pkey = loadPublicKeyPEM(text) {
            defer { EVP_PKEY_free(pkey) }
            return makeKeyObject(pkey: pkey, includePrivate: false)
        }
        ERR_clear_error()
        return (nil, KeyFailure("pem-error", "invalid or unsupported PEM"))
    }

    /// Returns a public-only `KeyObj` suitable for verification/encryption.
    static func publicKeyObject(from key: KeyObj) -> (KeyObj?, KeyFailure?) {
        if let publicPEM = key.publicPEM {
            return (KeyObj(
                algorithm: key.algorithm,
                publicPEM: publicPEM,
                publicRaw: key.publicRaw
            ), nil)
        }
        guard let privatePEM = key.privatePEM else {
            return (nil, KeyFailure("key-error", "key has no public material"))
        }
        ERR_clear_error()
        guard let pkey = loadPrivateKeyPEM(privatePEM, passphrase: nil) else {
            ERR_clear_error()
            return (nil, KeyFailure("pem-error", "could not read private key"))
        }
        defer { EVP_PKEY_free(pkey) }
        guard let publicPEM = writePublicPEM(pkey) else {
            return (nil, KeyFailure("pem-error", "could not export public key"))
        }
        return (KeyObj(
            algorithm: algorithmName(pkey),
            publicPEM: publicPEM,
            publicRaw: rawPublicBytes(pkey)
        ), nil)
    }

    /// Internal plaintext PEM for an existing key object. Callers must not
    /// print the result. Returns nil for public-only/raw-less objects.
    static func privatePEM(from key: KeyObj) -> String? {
        if let privatePEM = key.privatePEM { return privatePEM }
        guard let raw = key.privateRaw, !raw.isEmpty else { return nil }
        let type: Int32
        switch key.algorithm {
        case "ed25519": type = EVP_PKEY_ED25519
        case "x25519": type = EVP_PKEY_X25519
        default: return nil
        }
        let pkey = raw.withUnsafeBufferPointer { buf in
            EVP_PKEY_new_raw_private_key(type, nil, buf.baseAddress, raw.count)
        }
        guard let pkey else { return nil }
        defer { EVP_PKEY_free(pkey) }
        return writePrivatePEM(pkey)
    }

    // MARK: - Encrypted PKCS#8 PEM

    /// Exports a private key as an OpenSSL-compatible encrypted PKCS#8 PEM
    /// using AES-256-CBC and PBKDF2-SHA256 with an explicit 600k iteration
    /// count. This is the v1 interoperability format used by
    /// `crypto/pem-export-private`; it is deliberately not what
    /// `crypto/key-save` writes. Empty/oversized passphrases are rejected
    /// before any OpenSSL call.
    static func encryptedPrivatePEM(
        from key: KeyObj,
        passphrase: String
    ) -> (String?, KeyFailure?) {
        guard let pem = privatePEM(from: key) else {
            return (nil, KeyFailure("key-error", "key has no private material"))
        }
        return encryptPEM(pem, passphrase: passphrase)
    }

    static func encryptPEM(
        _ pem: String,
        passphrase: String
    ) -> (String?, KeyFailure?) {
        guard pem.utf8.count <= KeyStorageLimits.maxPEMBytes else {
            return (nil, KeyFailure("pem-error", "PEM is too large"))
        }
        let (passBytesOpt, passFailure) = passphraseBytes(passphrase)
        guard var passBytes = passBytesOpt else {
            return (nil, passFailure)
        }
        defer { zeroize(&passBytes) }

        ERR_clear_error()
        guard let pkey = loadPrivateKeyPEM(pem, passphrase: nil) else {
            ERR_clear_error()
            return (nil, KeyFailure("pem-error", "invalid or unsupported private key PEM"))
        }
        defer { EVP_PKEY_free(pkey) }
        guard let bio = BIO_new(BIO_s_mem()) else {
            return (nil, KeyFailure("pem-error", "BIO allocation failed"))
        }
        defer { BIO_free(bio) }

        let rc = passBytes.withUnsafeBytes { raw -> Int32 in
            lisp_pem_write_encrypted_pkcs8(
                bio,
                pkey,
                raw.baseAddress?.assumingMemoryBound(to: CChar.self),
                Int32(passBytes.count),
                Int32(KeyStorageLimits.pemPBKDF2Iterations)
            )
        }
        guard rc == 1 else {
            ERR_clear_error()
            return (nil, KeyFailure("pem-error", "encrypted PEM export failed"))
        }
        guard let text = readBIO(bio, limit: KeyStorageLimits.maxPEMBytes),
              text.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") else {
            ERR_clear_error()
            return (nil, KeyFailure("pem-error", "encrypted PEM export produced no data"))
        }
        return (text, nil)
    }

    /// Decrypts an encrypted private PEM and wraps it in a `KeyObj`. The
    /// returned object formats as redacted; the intermediate plaintext PEM
    /// string is unavoidable (Swift String is immutable) and is documented,
    /// not claimed to be wiped.
    static func importEncryptedPrivatePEM(
        _ pem: String,
        passphrase: String
    ) -> (KeyObj?, KeyFailure?) {
        guard pem.utf8.count <= KeyStorageLimits.maxPEMBytes else {
            return (nil, KeyFailure("pem-error", "PEM is too large"))
        }
        guard pem.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----") ||
              pem.contains("Proc-Type: 4,ENCRYPTED") else {
            return (nil, KeyFailure("pem-error", "PEM is not encrypted"))
        }
        let (passBytesOpt, passFailure) = passphraseBytes(passphrase)
        guard var passBytes = passBytesOpt else {
            return (nil, passFailure)
        }
        defer { zeroize(&passBytes) }

        ERR_clear_error()
        guard let pkey = loadPrivateKeyPEM(pem, passphrase: passBytes) else {
            ERR_clear_error()
            return (nil, KeyFailure("pem-error", "wrong passphrase or corrupt encrypted key"))
        }
        defer { EVP_PKEY_free(pkey) }
        // `makeKeyObject` re-exports the plaintext PEM into the key object;
        // the intermediate string is immutable and not claimed to be wiped.
        return makeKeyObject(pkey: pkey, includePrivate: true)
    }

    // MARK: - Key names and directory

    /// Allowlist: 1...128 ASCII bytes from `[A-Za-z0-9._-]`, no leading dot.
    /// This rejects `..`, slashes, NULs, unicode lookalikes, and hidden names.
    static func validateKeyName(_ name: String) -> KeyFailure? {
        let byteCount = name.utf8.count
        guard byteCount > 0, byteCount <= KeyStorageLimits.maxKeyNameBytes else {
            return KeyFailure("keystore-error", "invalid key name")
        }
        let bytes = Array(name.utf8)
        guard bytes[0] != UInt8(ascii: ".") else {
            return KeyFailure("keystore-error", "key name must not start with a dot")
        }
        for byte in bytes {
            let isUpper = byte >= 65 && byte <= 90
            let isLower = byte >= 97 && byte <= 122
            let isDigit = byte >= 48 && byte <= 57
            let isPunct = byte == UInt8(ascii: ".") || byte == UInt8(ascii: "_") || byte == UInt8(ascii: "-")
            guard isUpper || isLower || isDigit || isPunct else {
                return KeyFailure("keystore-error", "key name may only contain A-Z a-z 0-9 . _ -")
            }
        }
        return nil
    }

    /// Read the live C environment (not a Foundation snapshot), so tests and
    /// embedders can point the store at an isolated directory with setenv.
    private static func environmentValue(_ name: String) -> String? {
        guard let raw = getenv(name) else { return nil }
        let value = swiftString(cString: raw)
        return value.isEmpty ? nil : value
    }

    /// `${XDG_DATA_HOME:-$HOME/.local/share}/pristine/keys`. Relative bases are
    /// rejected so a hostile working directory cannot redirect the store.
    static func defaultDirectory() -> (String?, KeyFailure?) {
        let base: String
        if let xdg = environmentValue("XDG_DATA_HOME") {
            base = xdg
        } else if let home = environmentValue("HOME") {
            base = home + "/.local/share"
        } else {
            return (nil, KeyFailure("keystore-error", "HOME and XDG_DATA_HOME are unset"))
        }
        guard base.hasPrefix("/") else {
            return (nil, KeyFailure("keystore-error", "key store base must be an absolute path"))
        }
        return (base + "/pristine/keys", nil)
    }

    private static func resolveDirectory(_ override: String?) -> (String?, KeyFailure?) {
        if let override { return (override, nil) }
        return defaultDirectory()
    }

    private static func openDirectory(_ path: String, create: Bool) -> (Int32, KeyFailure?) {
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        if !fm.fileExists(atPath: path, isDirectory: &isDirectory) {
            guard create else {
                return (-1, KeyFailure("keystore-error", "key store does not exist"))
            }
            do {
                try fm.createDirectory(
                    atPath: path,
                    withIntermediateDirectories: true,
                    attributes: [.posixPermissions: 0o700]
                )
            } catch {
                return (-1, KeyFailure("keystore-error", "cannot create key store directory"))
            }
        } else if !isDirectory.boolValue {
            return (-1, KeyFailure("keystore-error", "key store path is not a directory"))
        }

        let fd = path.withCString { open($0, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW) }
        guard fd >= 0 else {
            return (-1, KeyFailure("keystore-error", "cannot open key store directory"))
        }
        guard fchmod(fd, 0o700) == 0 else {
            close(fd)
            return (-1, KeyFailure("keystore-error", "cannot secure key store directory"))
        }
        return (fd, nil)
    }

    private static func fileName(_ name: String) -> String {
        name + KeyStorageLimits.keyFileSuffix
    }

    // MARK: - Store operations

    static func save( // scan:allow function-length,complexity key-store write path; split is a readability follow-up
        name: String,
        key: KeyObj,
        passphrase: String,
        directory understoodDirectory: String? = nil
    ) -> KeyFailure? {
        if let failure = validateKeyName(name) { return failure }
        let (dirOpt, dirFailure) = resolveDirectory(understoodDirectory)
        guard let dir = dirOpt else { return dirFailure }
        let (dfd, openFailure) = openDirectory(dir, create: true)
        guard dfd >= 0 else { return openFailure }
        defer { close(dfd) }

        // The plaintext PEM String is immutable and cannot be wiped; the
        // envelope wipes its own UTF-8/plaintext byte copies. See the
        // zeroization note at the top of this file.
        guard let pem = privatePEM(from: key) else {
            return KeyFailure("key-error", "key has no private material")
        }
        let (armoredOpt, sealFailure) = KeyEnvelope.seal(pem: pem, passphrase: passphrase)
        guard let armored = armoredOpt else { return sealFailure }
        guard armored.utf8.count <= KeyStorageLimits.maxStoredFileBytes else {
            return KeyFailure("keystore-error", "encrypted key is too large")
        }

        var bytes = Array(armored.utf8)
        defer { zeroize(&bytes) }

        let random = UInt32.random(in: 0...UInt32.max)
        let tempName = ".tmp-\(getpid())-\(random)"
        let file = fileName(name)

        let tempFD = tempName.withCString { tmp in
            openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0o600)
        }
        guard tempFD >= 0 else {
            return KeyFailure("keystore-error", "cannot create temporary key file")
        }
        var success = true

        if fchmod(tempFD, 0o600) != 0 { success = false }
        if success {
            var offset = 0
            let total = bytes.count
            while offset < total {
                let n = bytes.withUnsafeBytes { raw -> Int in // scan:allow DOD21 partial BIO/file I/O requires a per-call buffer view
                    guard let base = raw.baseAddress else { return 0 }
                    return write(tempFD, base.advanced(by: offset), total - offset)
                }
                if n < 0 {
                    if errno == EINTR { continue }
                    success = false
                    break
                }
                if n == 0 { success = false; break }
                offset += n
            }
        }
        if success && fsync(tempFD) != 0 { success = false }
        if close(tempFD) != 0 { success = false }

        if success {
            let rc = tempName.withCString { tmp in
                file.withCString { dst in renameat(dfd, tmp, dfd, dst) }
            }
            if rc != 0 { success = false }
        }
        if !success {
            tempName.withCString { _ = unlinkat(dfd, $0, 0) }
            return KeyFailure("keystore-error", "cannot write key file")
        }
        _ = fsync(dfd)
        return nil
    }

    private static func readFile(
        directory: String,
        file: String
    ) -> ([UInt8]?, KeyFailure?) {
        let (dfd, openFailure) = openDirectory(directory, create: false)
        guard dfd >= 0 else { return (nil, openFailure) }
        defer { close(dfd) }

        let fd = file.withCString { openat(dfd, $0, O_RDONLY | O_CLOEXEC | O_NOFOLLOW) }
        guard fd >= 0 else {
            return (nil, KeyFailure("keystore-error", "cannot open key file"))
        }
        defer { close(fd) }

        var st = stat()
        guard fstat(fd, &st) == 0,
              (UInt32(st.st_mode) & 0o170000) == 0o100000,
              st.st_size >= 0,
              st.st_size <= Int64(KeyStorageLimits.maxStoredFileBytes) else {
            return (nil, KeyFailure("keystore-error", "key file is not a regular file or is too large"))
        }
        var bytes = [UInt8](repeating: 0, count: Int(st.st_size))
        let total = bytes.count
        var offset = 0
        while offset < total {
            let n = bytes.withUnsafeMutableBytes { raw -> Int in // scan:allow DOD21 partial BIO/file I/O requires a per-call buffer view
                guard let base = raw.baseAddress else { return 0 }
                return read(fd, base.advanced(by: offset), total - offset)
            }
            if n < 0 {
                if errno == EINTR { continue }
                zeroize(&bytes)
                return (nil, KeyFailure("keystore-error", "cannot read key file"))
            }
            if n == 0 { break }
            offset += n
        }
        if offset != bytes.count {
            zeroize(&bytes)
            return (nil, KeyFailure("keystore-error", "cannot read key file"))
        }
        return (bytes, nil)
    }

    static func load(
        name: String,
        passphrase: String,
        directory understoodDirectory: String? = nil
    ) -> (KeyObj?, KeyFailure?) {
        if let failure = validateKeyName(name) { return (nil, failure) }
        let (dirOpt, dirFailure) = resolveDirectory(understoodDirectory)
        guard let dir = dirOpt else { return (nil, dirFailure) }
        let (bytesOpt, readFailure) = readFile(directory: dir, file: fileName(name))
        guard var bytes = bytesOpt else {
            return (nil, readFailure)
        }
        defer { zeroize(&bytes) }
        guard let text = String(bytes: bytes, encoding: .utf8) else {
            return (nil, KeyFailure("keystore-error", "key file is not valid UTF-8"))
        }
        if KeyEnvelope.looksLikeEnvelope(text) {
            guard KeyEnvelope.isSupportedVersion(text) else {
                return (nil, KeyFailure("keystore-error", "unsupported key envelope version"))
            }
            let (pem, envelopeFailure) = KeyEnvelope.openEnvelope(armored: text, passphrase: passphrase)
            guard let pem else { return (nil, envelopeFailure) }
            let (key, parseFailure) = keyObject(fromPEM: pem)
            guard let key, key.hasPrivate else {
                return (nil, parseFailure ?? KeyFailure("keystore-error", "key envelope has no private key"))
            }
            return (key, nil)
        }
        // v1: OpenSSL-compatible encrypted PKCS#8 PEM written by older builds.
        return importEncryptedPrivatePEM(text, passphrase: passphrase)
    }

    /// Re-wraps an existing key under a new passphrase atomically. Load errors
    /// are returned before any file is touched.
    static func rotate(
        name: String,
        oldPassphrase: String,
        newPassphrase: String,
        directory understoodDirectory: String? = nil
    ) -> KeyFailure? {
        let (key, loadFailure) = load(name: name, passphrase: oldPassphrase,
                                      directory: understoodDirectory)
        guard let key else { return loadFailure }
        return save(name: name, key: key, passphrase: newPassphrase,
                    directory: understoodDirectory)
    }

    static func list(directory understoodDirectory: String? = nil) -> ([String]?, KeyFailure?) {
        let (dirOpt, dirFailure) = resolveDirectory(understoodDirectory)
        guard let dir = dirOpt else { return (nil, dirFailure) }
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: dir, isDirectory: &isDirectory) else {
            return ([], nil)
        }
        guard isDirectory.boolValue else {
            return (nil, KeyFailure("keystore-error", "key store path is not a directory"))
        }
        guard let entries = try? fm.contentsOfDirectory(atPath: dir) else {
            return (nil, KeyFailure("keystore-error", "cannot list key store"))
        }
        var names: [String] = []
        names.reserveCapacity(entries.count)
        for entry in entries {
            guard entry.hasSuffix(KeyStorageLimits.keyFileSuffix) else { continue }
            let name = String(entry.dropLast(KeyStorageLimits.keyFileSuffix.count)) // scan:allow DOD03 file-name construction is one String per directory entry
            guard validateKeyName(name) == nil else { continue }
            names.append(name)
        }
        names.sort()
        return (names, nil)
    }

    static func delete(
        name: String,
        directory understoodDirectory: String? = nil
    ) -> (Bool?, KeyFailure?) {
        if let failure = validateKeyName(name) { return (nil, failure) }
        let (dirOpt, dirFailure) = resolveDirectory(understoodDirectory)
        guard let dir = dirOpt else { return (nil, dirFailure) }
        let fm = FileManager.default
        var isDirectory: ObjCBool = false
        guard fm.fileExists(atPath: dir, isDirectory: &isDirectory) else {
            return (false, nil)
        }
        guard isDirectory.boolValue else {
            return (nil, KeyFailure("keystore-error", "key store path is not a directory"))
        }
        let (dfd, openFailure) = openDirectory(dir, create: false)
        guard dfd >= 0 else { return (nil, openFailure) }
        defer { close(dfd) }
        let file = fileName(name)
        let rc = file.withCString { unlinkat(dfd, $0, 0) }
        if rc == 0 { return (true, nil) }
        if errno == ENOENT { return (false, nil) }
        return (nil, KeyFailure("keystore-error", "cannot delete key file"))
    }

    // MARK: - System keyring

    enum SystemKeyringKind: Equatable {
        case keychain
        case secretService
        case unavailable
    }

    /// Backend probe for the documented platform keyring. Linux Secret Service
    /// support is intentionally not linked in this package (no new system
    /// dependency); the encrypted file store remains the supported fallback.
    /// A future Linux backend plugs in behind this probe without changing the
    /// public `crypto/key-*` surface.
    static func systemKeyringKind() -> SystemKeyringKind {
        #if canImport(Security)
        return .keychain
        #else
        return .unavailable
        #endif
    }

    // MARK: - macOS Keychain

    /// Stores the private key PEM as a generic-password item. The keychain
    /// applies OS protection; this path does not add a passphrase layer.
    /// `service` is overridable so integration tests can use a unique,
    /// disposable service instead of the shared application service.
    static func keychainSave(
        name: String,
        key: KeyObj,
        service: String = KeyStorageLimits.serviceName
    ) -> KeyFailure? {
        #if canImport(Security)
        if let failure = validateKeyName(name) { return failure }
        guard !service.isEmpty else {
            return KeyFailure("keychain-error", "invalid Keychain service")
        }
        guard let pem = privatePEM(from: key) else {
            return KeyFailure("key-error", "key has no private material")
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
        ]
        let value = Data(pem.utf8)
        // Private keys are device-local: no iCloud Keychain sync or backup
        // migration. This is the conservative default for at-rest key storage.
        let accessible = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let update: [String: Any] = [
            kSecValueData as String: value,
            kSecAttrAccessible as String: accessible,
        ]
        let updateStatus = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if updateStatus == errSecSuccess { return nil }
        if updateStatus != errSecItemNotFound {
            return keychainFailure(updateStatus, "could not update key in Keychain")
        }
        var addQuery = query
        addQuery[kSecValueData as String] = value
        addQuery[kSecAttrAccessible as String] = accessible
        let status = SecItemAdd(addQuery as CFDictionary, nil)
        guard status == errSecSuccess else {
            return keychainFailure(status, "could not save key to Keychain")
        }
        return nil
        #else
        return KeyFailure("keychain-unsupported", "Keychain backend requires the Security framework")
        #endif
    }

    static func keychainLoad(
        name: String,
        service: String = KeyStorageLimits.serviceName
    ) -> (KeyObj?, KeyFailure?) {
        #if canImport(Security)
        if let failure = validateKeyName(name) { return (nil, failure) }
        guard !service.isEmpty else {
            return (nil, KeyFailure("keychain-error", "invalid Keychain service"))
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        guard status == errSecSuccess else {
            return (nil, keychainFailure(status, "could not load key from Keychain"))
        }
        guard let data = result as? Data,
              let pem = String(data: data, encoding: .utf8),
              pem.utf8.count <= KeyStorageLimits.maxPEMBytes else {
            return (nil, KeyFailure("keychain-error", "Keychain item is not a usable key"))
        }
        let (key, parseFailure) = keyObject(fromPEM: pem)
        if let key, key.hasPrivate { return (key, nil) }
        return (nil, parseFailure ?? KeyFailure("keychain-error", "Keychain item has no private key"))
        #else
        return (nil, KeyFailure("keychain-unsupported", "Keychain backend requires the Security framework"))
        #endif
    }

    static func keychainDelete(
        name: String,
        service: String = KeyStorageLimits.serviceName
    ) -> (Bool?, KeyFailure?) {
        #if canImport(Security)
        if let failure = validateKeyName(name) { return (nil, failure) }
        guard !service.isEmpty else {
            return (nil, KeyFailure("keychain-error", "invalid Keychain service"))
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: name,
        ]
        let status = SecItemDelete(query as CFDictionary)
        if status == errSecSuccess { return (true, nil) }
        if status == errSecItemNotFound { return (false, nil) }
        return (nil, keychainFailure(status, "could not delete key from Keychain"))
        #else
        return (nil, KeyFailure("keychain-unsupported", "Keychain backend requires the Security framework"))
        #endif
    }

    #if canImport(Security)
    /// Keychain calls fail rather than prompt when no login keychain is
    /// available (headless CI, locked session). Classify those states so the
    /// integration test can skip instead of making CI depend on a GUI.
    private static func keychainFailure(_ status: OSStatus, _ message: String) -> KeyFailure {
        switch status {
        case errSecNotAvailable, errSecInteractionNotAllowed:
            return KeyFailure("keychain-unavailable", "Keychain is not available in this environment")
        default:
            return KeyFailure("keychain-error", message)
        }
    }
    #endif
}
