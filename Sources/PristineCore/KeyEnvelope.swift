//
//  KeyEnvelope.swift
//  Pristine
//
//  Versioned authenticated envelope for keys written by `crypto/key-save`.
//
//  v1 (legacy, still readable) is OpenSSL's encrypted PKCS#8 PEM:
//  PBES2 + AES-256-CBC + PBKDF2-HMAC-SHA256, written by `crypto/pem-export-private`
//  and `crypto/key-save` before this file existed. CBC has no integrity check,
//  so a modified file is only detected if the padding or ASN.1 happens to
//  break. It is kept for OpenSSL interoperability and for reading old stores.
//
//  v2, defined here, is encrypt-then-MAC in the AEAD sense:
//
//    -----BEGIN PRISTINE KEY V2-----
//    <base64 of the binary envelope, 64 columns>
//    -----END PRISTINE KEY V2-----
//
//  The base64 payload decodes to (all integers big-endian):
//
//    offset  size  field
//    0       8     magic "PRISTIN2"
//    8       1     envelope version (2)
//    9       1     KDF id (1 = Argon2id)
//    10      1     AEAD id (1 = AES-256-GCM)
//    11      4     Argon2id iterations (t)
//    15      4     Argon2id memory in KiB (m)
//    19      1     Argon2id parallelism (p)
//    20      1     salt length (16)
//    21      1     nonce length (12)
//    22      4     ciphertext length
//    26      16    salt
//    42      12    nonce
//    54      N     ciphertext
//    54+N    16    GCM tag
//
//  The AEAD additional data is the 54-byte header+salt+nonce prefix. Any
//  change to the version, KDF parameters, salt, nonce, or ciphertext length
//  changes the derived key or the authenticated data and fails the tag check.
//  The plaintext is the PKCS#8 PEM text; the envelope is a storage format, not
//  a PEM replacement.
//
//  KDF defaults are the OWASP interactive Argon2id baseline (t=2, m=19 MiB,
//  p=1, 32-byte key). Parameters are stored per file and bounded before use so
//  a hostile file cannot turn a load into an unbounded allocation.
//

import Foundation

enum KeyEnvelope {
    enum Format {
        static let armorBegin = "-----BEGIN PRISTINE KEY V2-----"
        static let armorEnd = "-----END PRISTINE KEY V2-----"
        static let armorPrefix = "-----BEGIN PRISTINE KEY "
        // 8 bytes so the fixed v2 header offsets stay unchanged.
        static let magic: [UInt8] = Array("PRISTIN2".utf8)
        // Read-only compatibility with envelopes written before the rename.
        static let legacyArmorBegin = "-----BEGIN LISP64 KEY V2-----"
        static let legacyArmorEnd = "-----END LISP64 KEY V2-----"
        static let legacyArmorPrefix = "-----BEGIN LISP64 KEY "
        static let legacyMagic: [UInt8] = Array("LISP64K2".utf8)
        static let version: UInt8 = 2
        static let kdfArgon2id: UInt8 = 1
        static let aeadAES256GCM: UInt8 = 1

        static let headerLength = 26
        static let saltLength = 16
        static let nonceLength = 12
        static let tagLength = 16
        static let keyLength = 32

        static let defaultIterations = 2
        static let defaultMemoryKiB = 19 * 1024
        static let defaultParallelism = 1

        /// Upper bounds applied to values read from a file. They are policy
        /// limits against resource exhaustion, not part of the wire format.
        static let maxIterations = 16
        static let maxMemoryKiB = 64 * 1024
        static let maxParallelism = 16
        static let maxCiphertextBytes = KeyStorageLimits.maxPEMBytes
    }

    private struct Header {
        let iterations: Int
        let memoryKiB: Int
        let parallelism: Int
        let saltStart: Int
        let nonceStart: Int
        let ciphertextStart: Int
    }

    // MARK: - Detection

    /// True for any `-----BEGIN PRISTINE KEY ...-----` armor, including a
    /// version this build does not understand. Callers use this to return an
    /// explicit "unsupported version" error instead of treating the file as a
    /// corrupt PEM.
    static func looksLikeEnvelope(_ text: String) -> Bool {
        guard let first = firstLine(text) else { return false }
        return first.hasPrefix(Format.armorPrefix) ||
               first.hasPrefix(Format.legacyArmorPrefix)
    }

    static func isSupportedVersion(_ text: String) -> Bool {
        firstLine(text) == Format.armorBegin ||
        firstLine(text) == Format.legacyArmorBegin
    }

    // MARK: - Seal and open

    /// Encrypts the unencrypted PKCS#8 PEM into a v2 armored envelope.
    static func seal(pem: String, passphrase: String) -> (String?, KeyFailure?) {
        let (passBytesOpt, passFailure) = KeyStorage.passphraseBytes(passphrase)
        guard var passBytes = passBytesOpt else { return (nil, passFailure) }
        defer { KeyStorage.zeroize(&passBytes) }

        var plaintext = Array(pem.utf8)
        defer { KeyStorage.zeroize(&plaintext) }
        guard !plaintext.isEmpty else {
            return (nil, KeyFailure("keystore-error", "key has no private material"))
        }
        guard plaintext.count <= Format.maxCiphertextBytes else {
            return (nil, KeyFailure("keystore-error", "key is too large"))
        }
        guard var salt = KeyEnvelopeCrypto.randomBytes(Format.saltLength) else {
            return (nil, KeyFailure("keystore-error", "random source failed"))
        }
        defer { KeyStorage.zeroize(&salt) }
        guard var nonce = KeyEnvelopeCrypto.randomBytes(Format.nonceLength) else {
            return (nil, KeyFailure("keystore-error", "random source failed"))
        }
        defer { KeyStorage.zeroize(&nonce) }

        guard var key = deriveKey(passphrase: passBytes, salt: salt, header: nil) else {
            return (nil, KeyFailure("keystore-error", "key derivation failed"))
        }
        defer { KeyStorage.zeroize(&key) }

        let header = makeHeader(ciphertextLength: plaintext.count)
        var aad = header
        aad.append(contentsOf: salt)
        aad.append(contentsOf: nonce)
        defer { KeyStorage.zeroize(&aad) }

        let (sealedOpt, _) = KeyEnvelopeCrypto.sealAES256GCM(
            key: key, nonce: nonce, plaintext: plaintext, aad: aad
        )
        guard let sealed = sealedOpt else {
            return (nil, KeyFailure("keystore-error", "key encryption failed"))
        }
        guard sealed.count == plaintext.count + Format.tagLength else {
            return (nil, KeyFailure("keystore-error", "key encryption produced an unexpected length"))
        }

        var binary = aad
        binary.append(contentsOf: sealed)
        defer { KeyStorage.zeroize(&binary) }
        return (armor(binary), nil)
    }

    /// Decrypts a v2 envelope. Wrong passphrases, modified bytes, unknown
    /// versions, truncation, and trailing data all fail with a `keystore-error`;
    /// no plaintext is returned on any failure.
    static func openEnvelope(armored: String, passphrase: String) -> (String?, KeyFailure?) {
        guard let payload = base64Payload(armored) else {
            return (nil, KeyFailure("keystore-error", "invalid key envelope armor"))
        }
        guard let decoded = Data(base64Encoded: payload) else {
            return (nil, KeyFailure("keystore-error", "invalid key envelope encoding"))
        }
        var binary = [UInt8](decoded)
        defer { KeyStorage.zeroize(&binary) }

        let (headerOpt, parseFailure) = parseHeader(binary)
        guard let header = headerOpt else { return (nil, parseFailure) }

        let (passBytesOpt, passFailure) = KeyStorage.passphraseBytes(passphrase)
        guard var passBytes = passBytesOpt else { return (nil, passFailure) }
        defer { KeyStorage.zeroize(&passBytes) }

        let salt = Array(binary[header.saltStart..<header.nonceStart])
        let nonce = Array(binary[header.nonceStart..<header.ciphertextStart])
        guard var key = deriveKey(passphrase: passBytes, salt: salt, header: header) else {
            return (nil, KeyFailure("keystore-error", "key derivation failed"))
        }
        defer { KeyStorage.zeroize(&key) }

        let aad = Array(binary[0..<header.ciphertextStart])
        let sealed = Array(binary[header.ciphertextStart..<binary.count])
        let (plaintextOpt, _) = KeyEnvelopeCrypto.openAES256GCM(
            key: key, nonce: nonce, sealed: sealed, aad: aad
        )
        guard var plaintext = plaintextOpt else {
            return (nil, KeyFailure("keystore-error", "key envelope authentication failed"))
        }
        defer { KeyStorage.zeroize(&plaintext) }
        guard !plaintext.isEmpty else {
            return (nil, KeyFailure("keystore-error", "key envelope contains no key"))
        }
        guard let text = String(bytes: plaintext, encoding: .utf8) else {
            return (nil, KeyFailure("keystore-error", "key envelope payload is not UTF-8"))
        }
        return (text, nil)
    }

    // MARK: - Armor

    /// Wraps a binary envelope in the documented text armor. Kept internal so
    /// tamper tests can re-armor a modified body.
    static func armor(_ binary: [UInt8]) -> String {
        let encoded = Data(binary).base64EncodedString(options: [.lineLength64Characters])
            .replacingOccurrences(of: "\r\n", with: "\n")
        var body = encoded
        if !body.hasSuffix("\n") { body += "\n" }
        return Format.armorBegin + "\n" + body + Format.armorEnd + "\n"
    }

    private static func firstLine(_ text: String) -> String? {
        guard !text.isEmpty else { return nil }
        let end = text.firstIndex(where: { $0 == "\n" || $0 == "\r" }) ?? text.endIndex
        return String(text[..<end])
    }

    private static func lines(_ text: String) -> [String] {
        text.split(whereSeparator: { $0 == "\n" || $0 == "\r" }).map(String.init)
    }

    /// Extracts and validates the base64 body. The end marker must be present,
    /// bytes after it must be whitespace-only, and only base64 characters are
    /// accepted inside the body.
    private static func base64Payload(_ text: String) -> String? {
        // Armor must start at byte 0; leading whitespace is not accepted.
        guard text.hasPrefix(Format.armorBegin + "\n") ||
              text.hasPrefix(Format.armorBegin + "\r\n") ||
              text.hasPrefix(Format.legacyArmorBegin + "\n") ||
              text.hasPrefix(Format.legacyArmorBegin + "\r\n") else { return nil }
        let all = lines(text)
        guard let first = all.first else { return nil }
        let end: String
        if first == Format.armorBegin {
            end = Format.armorEnd
        } else if first == Format.legacyArmorBegin {
            end = Format.legacyArmorEnd
        } else {
            return nil
        }
        guard let endIndex = all.firstIndex(of: end), endIndex > 1 else { return nil }
        guard all[(endIndex + 1)...].allSatisfy({ $0.isEmpty }) else { return nil }
        let payload = all[1..<endIndex].joined()
        guard !payload.isEmpty, payload.utf8.allSatisfy(isBase64Byte) else { return nil }
        return payload
    }

    private static func isBase64Byte(_ byte: UInt8) -> Bool {
        let isUpper = byte >= 65 && byte <= 90
        let isLower = byte >= 97 && byte <= 122
        let isDigit = byte >= 48 && byte <= 57
        return isUpper || isLower || isDigit || byte == 43 || byte == 47 || byte == 61
    }

    // MARK: - Binary layout

    private static func makeHeader(ciphertextLength: Int) -> [UInt8] {
        var header = Format.magic
        header.append(Format.version)
        header.append(Format.kdfArgon2id)
        header.append(Format.aeadAES256GCM)
        appendUInt32BE(Format.defaultIterations, to: &header)
        appendUInt32BE(Format.defaultMemoryKiB, to: &header)
        header.append(UInt8(Format.defaultParallelism))
        header.append(UInt8(Format.saltLength))
        header.append(UInt8(Format.nonceLength))
        appendUInt32BE(ciphertextLength, to: &header)
        return header
    }

    /// Parses and bounds-checks the fixed header before any KDF work. A
    /// hostile file can therefore not request a multi-gigabyte Argon2 run.
    private static func parseHeader(_ bytes: [UInt8]) -> (Header?, KeyFailure?) {
        guard bytes.count >= Format.headerLength else {
            return (nil, KeyFailure("keystore-error", "key envelope is truncated"))
        }
        let magic = Array(bytes[0..<Format.magic.count])
        guard magic == Format.magic || magic == Format.legacyMagic else {
            return (nil, KeyFailure("keystore-error", "key envelope magic is invalid"))
        }
        guard bytes[8] == Format.version else {
            return (nil, KeyFailure("keystore-error", "unsupported key envelope version"))
        }
        guard bytes[9] == Format.kdfArgon2id, bytes[10] == Format.aeadAES256GCM else {
            return (nil, KeyFailure("keystore-error", "unsupported key envelope algorithm"))
        }
        guard let iterations = readUInt32BE(bytes, 11),
              let memoryKiB = readUInt32BE(bytes, 15),
              let ciphertextLength = readUInt32BE(bytes, 22) else {
            return (nil, KeyFailure("keystore-error", "key envelope header is truncated"))
        }
        let parallelism = Int(bytes[19])
        guard bytes[20] == Format.saltLength, bytes[21] == Format.nonceLength else {
            return (nil, KeyFailure("keystore-error", "unsupported key envelope parameters"))
        }
        guard iterations >= 1, iterations <= Format.maxIterations,
              parallelism >= 1, parallelism <= Format.maxParallelism,
              memoryKiB >= 8 * parallelism, memoryKiB <= Format.maxMemoryKiB else {
            return (nil, KeyFailure("keystore-error", "key envelope KDF parameters are out of range"))
        }
        guard ciphertextLength >= 1, ciphertextLength <= Format.maxCiphertextBytes else {
            return (nil, KeyFailure("keystore-error", "key envelope ciphertext length is out of range"))
        }
        let saltStart = Format.headerLength
        let nonceStart = saltStart + Format.saltLength
        let ciphertextStart = nonceStart + Format.nonceLength
        let tagStart = ciphertextStart + ciphertextLength
        guard tagStart + Format.tagLength == bytes.count else {
            return (nil, KeyFailure("keystore-error", "key envelope is truncated or has trailing data"))
        }
        return (Header(
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            saltStart: saltStart,
            nonceStart: nonceStart,
            ciphertextStart: ciphertextStart
        ), nil)
    }

    private static func deriveKey(
        passphrase: [UInt8],
        salt: [UInt8],
        header: Header?
    ) -> [UInt8]? {
        let iterations = header?.iterations ?? Format.defaultIterations
        let memoryKiB = header?.memoryKiB ?? Format.defaultMemoryKiB
        let parallelism = header?.parallelism ?? Format.defaultParallelism
        let (key, _) = KeyEnvelopeCrypto.deriveKey(
            passphrase: passphrase,
            salt: salt,
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            length: Format.keyLength
        )
        return key
    }

    private static func appendUInt32BE(_ value: Int, to bytes: inout [UInt8]) {
        let word = UInt32(truncatingIfNeeded: value)
        bytes.append(UInt8((word >> 24) & 0xFF))
        bytes.append(UInt8((word >> 16) & 0xFF))
        bytes.append(UInt8((word >> 8) & 0xFF))
        bytes.append(UInt8(word & 0xFF))
    }

    private static func readUInt32BE(_ bytes: [UInt8], _ offset: Int) -> Int? {
        guard offset >= 0, offset + 4 <= bytes.count else { return nil }
        let word = (UInt32(bytes[offset]) << 24)
            | (UInt32(bytes[offset + 1]) << 16)
            | (UInt32(bytes[offset + 2]) << 8)
            | UInt32(bytes[offset + 3])
        return Int(word)
    }
}
