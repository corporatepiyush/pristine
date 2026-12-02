//
//  CryptoBuiltins.swift
//  Pristine
//
//  Hash/HMAC/RNG/hex primitives. macOS uses CryptoKit + Security; Linux uses
//  OpenSSL. No custom primitive is implemented here. Asymmetric keys, KDFs,
//  AEAD, and TLS live in later waves.
//

#if canImport(CryptoKit)
import CryptoKit
import Security
import Foundation
#endif
// OpenSSL is linked on both platforms for asymmetric operations and TLS in
// later waves; macOS still prefers CryptoKit for hashes/AEAD.
import COpenSSL
import CArgon2

private enum CryptoHashKind {
    case sha1
    case sha256
    case sha512
    case sha3_256
    case sha3_512
    case blake2b512
    case blake2s256

    var byteCount: Int {
        switch self {
        case .sha1: return 20
        case .sha256, .sha3_256, .blake2s256: return 32
        case .sha512, .sha3_512, .blake2b512: return 64
        }
    }
}

private func cryptoDigest(_ kind: CryptoHashKind, _ bytes: [UInt8]) -> [UInt8]? {
    #if canImport(CryptoKit)
    switch kind {
    case .sha1:
        return Array(Insecure.SHA1.hash(data: Data(bytes)))
    case .sha256:
        return Array(SHA256.hash(data: Data(bytes)))
    case .sha512:
        return Array(SHA512.hash(data: Data(bytes)))
    default:
        break
    }
    #endif
    #if canImport(COpenSSL)
    return opensslDigest(kind, bytes)
    #else
    return nil
    #endif
}

#if canImport(COpenSSL)
private func opensslDigest(_ kind: CryptoHashKind, _ bytes: [UInt8]) -> [UInt8]? {
    let md: OpaquePointer?
    switch kind {
    case .sha1: md = EVP_sha1()
    case .sha256: md = EVP_sha256()
    case .sha512: md = EVP_sha512()
    case .sha3_256: md = EVP_sha3_256()
    case .sha3_512: md = EVP_sha3_512()
    case .blake2b512: md = EVP_blake2b512()
    case .blake2s256: md = EVP_blake2s256()
    }
    guard let md, let ctx = EVP_MD_CTX_new() else { return nil }
    defer { EVP_MD_CTX_free(ctx) }
    guard EVP_DigestInit_ex(ctx, md, nil) == 1 else { return nil }
    let updated = bytes.withUnsafeBytes { raw -> Int32 in
        guard let base = raw.baseAddress else { return EVP_DigestUpdate(ctx, "", 0) }
        return EVP_DigestUpdate(ctx, base, bytes.count)
    }
    guard updated == 1 else { return nil }
    var out = [UInt8](repeating: 0, count: kind.byteCount)
    var outLen: UInt32 = 0
    let finalized = out.withUnsafeMutableBufferPointer { buf -> Int32 in
        EVP_DigestFinal_ex(ctx, buf.baseAddress, &outLen)
    }
    guard finalized == 1, Int(outLen) == kind.byteCount else { return nil }
    return out
}
#endif

private func cryptoHMAC(_ kind: CryptoHashKind, key: [UInt8], message: [UInt8]) -> [UInt8]? {
    #if canImport(CryptoKit)
    let symmetricKey = SymmetricKey(data: Data(key))
    switch kind {
    case .sha1:
        return Array(HMAC<Insecure.SHA1>.authenticationCode(for: Data(message), using: symmetricKey))
    case .sha256:
        return Array(HMAC<SHA256>.authenticationCode(for: Data(message), using: symmetricKey))
    case .sha512:
        return Array(HMAC<SHA512>.authenticationCode(for: Data(message), using: symmetricKey))
    default:
        return nil
    }
    #elseif canImport(COpenSSL)
    let md: OpaquePointer?
    switch kind {
    case .sha1: md = EVP_sha1()
    case .sha256: md = EVP_sha256()
    case .sha512: md = EVP_sha512()
    default: return nil
    }
    guard let md else { return nil }
    var out = [UInt8](repeating: 0, count: kind.byteCount)
    var outLen: UInt32 = 0
    let ok = key.withUnsafeBytes { keyRaw -> Int32 in
        message.withUnsafeBytes { msgRaw -> Int32 in
            let keyPtr = keyRaw.baseAddress ?? UnsafeRawPointer(bitPattern: 0x1)!
            let msgPtr = msgRaw.baseAddress ?? UnsafeRawPointer(bitPattern: 0x1)!
            let result = out.withUnsafeMutableBufferPointer { outBuf -> UnsafeMutablePointer<UInt8>? in
                HMAC(md, keyPtr, Int32(key.count), msgPtr, message.count, outBuf.baseAddress, &outLen)
            }
            return result == nil ? 0 : 1
        }
    }
    guard ok == 1, Int(outLen) == kind.byteCount else { return nil }
    return out
    #else
    return nil
    #endif
}

private func cryptoRandom(count: Int) -> [UInt8]? {
    guard count >= 0 else { return nil }
    #if canImport(CryptoKit)
    var bytes = [UInt8](repeating: 0, count: count)
    if count == 0 { return bytes }
    let rc = bytes.withUnsafeMutableBytes { raw -> Int32 in
        guard let base = raw.baseAddress else { return errSecParam }
        return SecRandomCopyBytes(kSecRandomDefault, count, base)
    }
    return rc == errSecSuccess ? bytes : nil
    #elseif canImport(COpenSSL)
    guard count <= Int(Int32.max) else { return nil }
    var bytes = [UInt8](repeating: 0, count: count)
    if count == 0 { return bytes }
    let rc = bytes.withUnsafeMutableBufferPointer { buf -> Int32 in
        RAND_bytes(buf.baseAddress, Int32(count))
    }
    return rc == 1 ? bytes : nil
    #else
    return nil
    #endif
}

private func hkdf(
    _ kind: CryptoHashKind,
    inputKeyMaterial: [UInt8],
    salt: [UInt8],
    info: [UInt8],
    outputLength: Int
) -> ([UInt8]?, String?) {
    guard outputLength >= 0 else { return (nil, "output length must be non-negative") }
    let hLen = kind.byteCount
    guard outputLength <= 255 * hLen else { return (nil, "output length exceeds HKDF limit") }
    let effectiveSalt = salt.isEmpty ? [UInt8](repeating: 0, count: hLen) : salt
    guard let prk = cryptoHMAC(kind, key: effectiveSalt, message: inputKeyMaterial) else {
        return (nil, "HKDF extract failed")
    }
    var okm: [UInt8] = []
    okm.reserveCapacity(outputLength)
    var previous: [UInt8] = []
    var counter: UInt8 = 1
    while okm.count < outputLength {
        var input = previous
        input.append(contentsOf: info)
        input.append(counter)
        guard let block = cryptoHMAC(kind, key: prk, message: input) else {
            return (nil, "HKDF expand failed")
        }
        previous = block
        okm.append(contentsOf: block)
        counter &+= 1
    }
    return (Array(okm.prefix(outputLength)), nil)
}

private func pbkdf2(
    _ kind: CryptoHashKind,
    password: [UInt8],
    salt: [UInt8],
    iterations: Int,
    outputLength: Int
) -> ([UInt8]?, String?) {
    guard iterations >= 1 else { return (nil, "iterations must be >= 1") }
    guard outputLength >= 0 else { return (nil, "output length must be non-negative") }
    let hLen = kind.byteCount
    guard outputLength <= (Int(UInt32.max) * hLen) else { return (nil, "output length is too large") }
    var out: [UInt8] = []
    out.reserveCapacity(outputLength)
    var block: UInt32 = 1
    while out.count < outputLength {
        var saltBlock = salt
        saltBlock.append(UInt8(truncatingIfNeeded: block >> 24))
        saltBlock.append(UInt8(truncatingIfNeeded: block >> 16))
        saltBlock.append(UInt8(truncatingIfNeeded: block >> 8))
        saltBlock.append(UInt8(truncatingIfNeeded: block))
        guard var u = cryptoHMAC(kind, key: password, message: saltBlock) else {
            return (nil, "PBKDF2 HMAC failed")
        }
        var t = u
        if iterations > 1 {
            for _ in 1..<iterations {
                guard let next = cryptoHMAC(kind, key: password, message: u) else {
                    return (nil, "PBKDF2 HMAC failed")
                }
                u = next
                for i in 0..<hLen { t[i] ^= u[i] }
            }
        }
        out.append(contentsOf: t)
        block &+= 1
    }
    return (Array(out.prefix(outputLength)), nil)
}

private enum AEADKind {
    case aes128gcm
    case aes256gcm
    case chacha20poly1305

    var keyLength: Int {
        switch self {
        case .aes128gcm: return 16
        case .aes256gcm, .chacha20poly1305: return 32
        }
    }

    var tagLength: Int { 16 }
}

private func aeadSeal(
    _ kind: AEADKind,
    key: [UInt8],
    nonce: [UInt8],
    plaintext: [UInt8],
    authenticatedData: [UInt8]
) -> ([UInt8]?, String?) {
    guard key.count == kind.keyLength else { return (nil, "invalid key length") }
    guard nonce.count == 12 else { return (nil, "nonce must be 12 bytes") }

    #if canImport(CryptoKit)
    do {
        switch kind {
        case .aes128gcm, .aes256gcm:
            let box = try AES.GCM.seal(
                Data(plaintext),
                using: SymmetricKey(data: Data(key)),
                nonce: try AES.GCM.Nonce(data: Data(nonce)),
                authenticating: Data(authenticatedData)
            )
            return (Array(box.ciphertext) + Array(box.tag), nil)
        case .chacha20poly1305:
            let box = try ChaChaPoly.seal(
                Data(plaintext),
                using: SymmetricKey(data: Data(key)),
                nonce: try ChaChaPoly.Nonce(data: Data(nonce)),
                authenticating: Data(authenticatedData)
            )
            return (Array(box.ciphertext) + Array(box.tag), nil)
        }
    } catch {
        return (nil, "AEAD seal failed")
    }
    #elseif canImport(COpenSSL)
    return opensslAEAD(kind: kind, key: key, nonce: nonce,
                       input: plaintext, aad: authenticatedData, encrypt: true)
    #else
    return (nil, "no AEAD backend")
    #endif
}

private func aeadOpen(
    _ kind: AEADKind,
    key: [UInt8],
    nonce: [UInt8],
    ciphertext: [UInt8],
    authenticatedData: [UInt8]
) -> ([UInt8]?, String?) {
    guard key.count == kind.keyLength else { return (nil, "invalid key length") }
    guard nonce.count == 12 else { return (nil, "nonce must be 12 bytes") }
    guard ciphertext.count >= kind.tagLength else { return (nil, "ciphertext is shorter than the tag") }
    let body = Array(ciphertext.dropLast(kind.tagLength))
    let tag = Array(ciphertext.suffix(kind.tagLength))

    #if canImport(CryptoKit)
    do {
        switch kind {
        case .aes128gcm, .aes256gcm:
            let box = try AES.GCM.SealedBox(
                nonce: try AES.GCM.Nonce(data: Data(nonce)),
                ciphertext: Data(body),
                tag: Data(tag)
            )
            return (Array(try AES.GCM.open(box, using: SymmetricKey(data: Data(key)),
                                          authenticating: Data(authenticatedData))), nil)
        case .chacha20poly1305:
            let box = try ChaChaPoly.SealedBox(
                nonce: try ChaChaPoly.Nonce(data: Data(nonce)),
                ciphertext: Data(body),
                tag: Data(tag)
            )
            return (Array(try ChaChaPoly.open(box, using: SymmetricKey(data: Data(key)),
                                             authenticating: Data(authenticatedData))), nil)
        }
    } catch {
        return (nil, "authentication failed")
    }
    #elseif canImport(COpenSSL)
    return opensslAEADOpen(kind: kind, key: key, nonce: nonce,
                           body: body, tag: tag, aad: authenticatedData)
    #else
    return (nil, "no AEAD backend")
    #endif
}

#if canImport(COpenSSL)
private func opensslCipher(_ kind: AEADKind) -> OpaquePointer? {
    switch kind {
    case .aes128gcm: return EVP_aes_128_gcm()
    case .aes256gcm: return EVP_aes_256_gcm()
    case .chacha20poly1305: return EVP_chacha20_poly1305()
    }
}

private func opensslAEAD( // scan:allow function-length cold crypto backend; split is a readability follow-up
    kind: AEADKind,
    key: [UInt8],
    nonce: [UInt8],
    input: [UInt8],
    aad: [UInt8],
    encrypt: Bool
) -> ([UInt8]?, String?) {
    guard let cipher = opensslCipher(kind), let ctx = EVP_CIPHER_CTX_new() else {
        return (nil, "EVP context allocation failed")
    }
    defer { EVP_CIPHER_CTX_free(ctx) }

    let initMode = encrypt ? EVP_EncryptInit_ex(ctx, cipher, nil, nil, nil)
                           : EVP_DecryptInit_ex(ctx, cipher, nil, nil, nil)
    guard initMode == 1 else { return (nil, "EVP init failed") }
    guard EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, Int32(nonce.count), nil) == 1 else {
        return (nil, "EVP IV length failed")
    }
    let initKey = key.withUnsafeBytes { keyRaw -> Int32 in
        nonce.withUnsafeBytes { nonceRaw -> Int32 in
            let keyPtr = keyRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            let noncePtr = nonceRaw.baseAddress?.assumingMemoryBound(to: UInt8.self)
            return encrypt ? EVP_EncryptInit_ex(ctx, nil, nil, keyPtr, noncePtr)
                           : EVP_DecryptInit_ex(ctx, nil, nil, keyPtr, noncePtr)
        }
    }
    guard initKey == 1 else { return (nil, "EVP key/IV init failed") }

    if !aad.isEmpty {
        var aadLen: Int32 = 0
        let ok = aad.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return 1 }
            return encrypt ? EVP_EncryptUpdate(ctx, nil, &aadLen, base.assumingMemoryBound(to: UInt8.self), Int32(aad.count))
                           : EVP_DecryptUpdate(ctx, nil, &aadLen, base.assumingMemoryBound(to: UInt8.self), Int32(aad.count))
        }
        guard ok == 1 else { return (nil, "EVP AAD failed") }
    }

    var out = [UInt8](repeating: 0, count: input.count + 16)
    var outLen: Int32 = 0
    let updateOK = input.withUnsafeBytes { raw -> Int32 in
        guard let base = raw.baseAddress else { return 1 }
        return out.withUnsafeMutableBufferPointer { outBuf -> Int32 in
            encrypt ? EVP_EncryptUpdate(ctx, outBuf.baseAddress, &outLen,
                                        base.assumingMemoryBound(to: UInt8.self), Int32(input.count))
                    : EVP_DecryptUpdate(ctx, outBuf.baseAddress, &outLen,
                                        base.assumingMemoryBound(to: UInt8.self), Int32(input.count))
        }
    }
    guard updateOK == 1 else { return (nil, "EVP update failed") }

    if encrypt {
        var tag = [UInt8](repeating: 0, count: kind.tagLength)
        var finalLen: Int32 = 0
        let finalOK = out.withUnsafeMutableBufferPointer { outBuf -> Int32 in
            EVP_EncryptFinal_ex(ctx, outBuf.baseAddress?.advanced(by: Int(outLen)), &finalLen)
        }
        guard finalOK == 1 else { return (nil, "EVP final failed") }
        let total = Int(outLen) + Int(finalLen)
        let tagOK = tag.withUnsafeMutableBufferPointer { tagBuf -> Int32 in
            EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, Int32(kind.tagLength), tagBuf.baseAddress)
        }
        guard tagOK == 1 else { return (nil, "EVP tag failed") }
        return (Array(out.prefix(total)) + tag, nil)
    }

    return (nil, "internal: use aeadOpen")
}

private func opensslAEADOpen(
    kind: AEADKind,
    key: [UInt8],
    nonce: [UInt8],
    body: [UInt8],
    tag: [UInt8],
    aad: [UInt8]
) -> ([UInt8]?, String?) {
    guard let cipher = opensslCipher(kind), let ctx = EVP_CIPHER_CTX_new() else {
        return (nil, "EVP context allocation failed")
    }
    defer { EVP_CIPHER_CTX_free(ctx) }
    guard EVP_DecryptInit_ex(ctx, cipher, nil, nil, nil) == 1 else { return (nil, "EVP init failed") }
    guard EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, Int32(nonce.count), nil) == 1 else {
        return (nil, "EVP IV length failed")
    }
    let initKey = key.withUnsafeBytes { keyRaw -> Int32 in
        nonce.withUnsafeBytes { nonceRaw -> Int32 in
            EVP_DecryptInit_ex(ctx, nil, nil,
                               keyRaw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                               nonceRaw.baseAddress?.assumingMemoryBound(to: UInt8.self))
        }
    }
    guard initKey == 1 else { return (nil, "EVP key/IV init failed") }

    if !aad.isEmpty {
        var aadLen: Int32 = 0
        let ok = aad.withUnsafeBytes { raw -> Int32 in
            guard let base = raw.baseAddress else { return 1 }
            return EVP_DecryptUpdate(ctx, nil, &aadLen, base.assumingMemoryBound(to: UInt8.self), Int32(aad.count))
        }
        guard ok == 1 else { return (nil, "EVP AAD failed") }
    }

    var out = [UInt8](repeating: 0, count: body.count + 16)
    var outLen: Int32 = 0
    let updateOK = body.withUnsafeBytes { raw -> Int32 in
        guard let base = raw.baseAddress else { return 1 }
        return out.withUnsafeMutableBufferPointer { outBuf -> Int32 in
            EVP_DecryptUpdate(ctx, outBuf.baseAddress, &outLen,
                              base.assumingMemoryBound(to: UInt8.self), Int32(body.count))
        }
    }
    guard updateOK == 1 else { return (nil, "EVP update failed") }

    let tagOK = tag.withUnsafeBufferPointer { tagBuf -> Int32 in
        EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, Int32(tag.count),
                            UnsafeMutableRawPointer(mutating: tagBuf.baseAddress))
    }
    guard tagOK == 1 else { return (nil, "EVP set tag failed") }

    var finalLen: Int32 = 0
    let finalOK = out.withUnsafeMutableBufferPointer { outBuf -> Int32 in
        EVP_DecryptFinal_ex(ctx, outBuf.baseAddress?.advanced(by: Int(outLen)), &finalLen)
    }
    guard finalOK == 1 else { return (nil, "authentication failed") }
    return (Array(out.prefix(Int(outLen) + Int(finalLen))), nil)
}
#endif

private func hexEncode(_ bytes: [UInt8]) -> String {
    let digits = Array("0123456789abcdef".utf8)
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count * 2)
    for byte in bytes {
        out.append(digits[Int(byte >> 4)])
        out.append(digits[Int(byte & 0x0F)])
    }
    return String(decoding: out, as: UTF8.self)
}

private func hexDecode(_ text: String) -> [UInt8]? {
    let bytes = Array(text.utf8)
    guard bytes.count % 2 == 0 else { return nil }
    func nibble(_ b: UInt8) -> UInt8? {
        switch b {
        case 48...57: return b - 48
        case 65...70: return b - 55
        case 97...102: return b - 87
        default: return nil
        }
    }
    var out: [UInt8] = []
    out.reserveCapacity(bytes.count / 2)
    var i = 0
    let byteCount = bytes.count
    while i < byteCount {
        guard let hi = nibble(bytes[i]), let lo = nibble(bytes[i + 1]) else { return nil }
        out.append((hi << 4) | lo)
        i += 2
    }
    return out
}

private func cryptoBackendName() -> String {
    #if canImport(CryptoKit)
    return "CryptoKit"
    #elseif canImport(COpenSSL)
    return "OpenSSL"
    #else
    return "unsupported"
    #endif
}

private func u8Bytes(_ value: Val) -> [UInt8]? {
    guard let b = value.obj as? ByteBufObj, b.elemType == .u8 else { return nil }
    guard b.len > 0 else { return [] }
    let ptr = b.ptr.assumingMemoryBound(to: UInt8.self)
    return Array(UnsafeBufferPointer(start: ptr, count: b.len))
}

private func keyObjValue(_ value: Val) -> KeyObj? {
    value.obj as? KeyObj
}

/// PRISTINE policy for raw Ed25519 public keys (S4a).
///
/// RFC 8032 decoding (§5.1.3) accepts any canonical point encoding,
/// including the eight points of the small-order subgroup; the verification
/// equation (§5.1.7, §8.8) does not reject them either. PRISTINE rejects
/// those keys before verification: the identity key plus the identity
/// signature verifies every message, and any small-order key makes a
/// signature independent of the signer's secret.
///
/// This is byte-level input validation in front of OpenSSL, not a curve
/// implementation. It checks:
///
/// 1. exactly 32 bytes;
/// 2. canonical `y`: `y < p`, `p = 2^255 - 19`;
/// 3. `x = 0` with the sign bit set is an invalid encoding;
/// 4. the encoding is not one of the eight small-order points.
///
/// The list is equivalent, for canonical inputs, to libsodium's
/// `ge25519_has_small_order` predicate used by
/// `crypto_sign_ed25519_verify_detached` (`crypto_sign/ed25519/ref10/open.c`):
/// the torsion subgroup E[8] has exactly these eight points. Mixed-order keys
/// (a prime-order point plus a torsion point) are not rejected here because
/// detecting them needs subgroup arithmetic (`[L]A = O`); libsodium's
/// `crypto_core_ed25519_is_valid_point` performs that check with curve code.
/// See docs/ED25519.md.
private enum Ed25519PublicKeyPolicy {
    static let byteCount = 32

    /// p = 2^255 - 19, little-endian.
    private static let fieldPrime: [UInt8] = [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
    ]

    /// The eight points of the order-1/2/4/8 torsion subgroup, compressed:
    /// `y` little-endian with the `x` sign in bit 255.
    private static let smallOrder: [[UInt8]] = [ // scan:allow DOD18 fixed eight-entry policy list; one lookup per verify call
        // identity (order 1), y = 1
        [0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        // order 2, y = p - 1
        [0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
         0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f],
        // order 4, y = 0, x = 1
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        // order 4, y = 0, x = -1
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
         0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x80],
        // order 8, y = 2707385501144840649318225287225658788936804267575313519463743609750303402022, x = 1
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
         0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
         0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x05],
        // order 8, y = 2707385501144840649318225287225658788936804267575313519463743609750303402022, x = -1
        [0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0,
         0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98, 0xf0,
         0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39,
         0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53, 0xfc, 0x85],
        // order 8, y = 55188659117513257062467267217118295137698188065244968500265048394206261417927, x = 1
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
         0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
         0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0x7a],
        // order 8, y = 55188659117513257062467267217118295137698188065244968500265048394206261417927, x = -1
        [0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f,
         0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67, 0x0f,
         0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6,
         0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac, 0x03, 0xfa],
    ]

    static func isValid(_ key: [UInt8]) -> Bool {
        guard key.count == byteCount else { return false }
        var y = key
        y[31] &= 0x7f
        guard isCanonical(y) else { return false }
        // RFC 8032 §5.1.3: x = 0 with the sign bit set must fail decoding.
        // x = 0 only for y = 1 (identity) and y = p - 1 (order 2); both
        // sign-clear encodings are rejected by the small-order list below.
        if key[31] & 0x80 != 0, isZeroX(y) { return false }
        return !smallOrder.contains(key)
    }

    /// True when `y` (bit 255 already cleared) is below p.
    private static func isCanonical(_ y: [UInt8]) -> Bool {
        for i in stride(from: byteCount - 1, through: 0, by: -1) {
            if y[i] != fieldPrime[i] { return y[i] < fieldPrime[i] }
        }
        return false
    }

    /// The two field elements whose curve points have x = 0: 1 and p - 1.
    private static func isZeroX(_ y: [UInt8]) -> Bool {
        var one = [UInt8](repeating: 0, count: byteCount)
        one[0] = 0x01
        var minusOne = fieldPrime
        minusOne[0] = 0xec
        return y == one || y == minusOne
    }
}

/// Rejects an imported `KeyObj` whose Ed25519 public key fails the S4a policy,
/// so a key object never carries material that `crypto/ed25519-verify` would
/// refuse. Other algorithms keep their existing import behavior.
private func ed25519ImportRejection(_ key: KeyObj) -> KeyFailure? {
    guard key.algorithm == "ed25519", let publicRaw = key.publicRaw,
          !Ed25519PublicKeyPolicy.isValid(publicRaw) else { return nil }
    return KeyFailure(
        "key-error",
        "Ed25519 public key is not acceptable: small-order or non-canonical encoding"
    )
}

private func keyFailureVal(_ task: VMTask, _ failure: KeyFailure?, _ fallback: String) -> Val {
    task.vm.makeErr(failure?.code ?? "key-error", failure?.message ?? fallback)
}

/// Private PEM for a string argument (legacy API) or a `KeyObj`. Never logs
/// or embeds the PEM in an error.
private func privatePEMValue(_ value: Val) -> String? {
    if let text = value.obj as? StrObj { return text.str }
    guard let key = keyObjValue(value) else { return nil }
    return KeyStorage.privatePEM(from: key)
}

/// Public PEM for a string argument (legacy API) or a `KeyObj`. A private key
/// object is also usable here because it carries its derived public PEM.
private func publicPEMValue(_ value: Val) -> String? {
    if let text = value.obj as? StrObj { return text.str }
    return keyObjValue(value)?.publicPEM
}

/// Raw bytes for Ed25519/X25519 arguments: the existing 32-byte buffers or a
/// `KeyObj` produced by `crypto/key-from-pem`.
private func rawKeyValue(_ value: Val, private isPrivate: Bool) -> [UInt8]? {
    if let bytes = u8Bytes(value) { return bytes }
    guard let key = keyObjValue(value) else { return nil }
    return isPrivate ? key.privateRaw : key.publicRaw
}

private func byteBuf(_ bytes: [UInt8]) -> ByteBufObj {
    let out = ByteBufObj(elemType: .u8, count: bytes.count)
    if !bytes.isEmpty {
        bytes.withUnsafeBytes { raw in
            if let base = raw.baseAddress {
                out.ptr.copyMemory(from: base, byteCount: bytes.count)
            }
        }
    }
    return out
}

private func scryptKDF(
    password: [UInt8],
    salt: [UInt8],
    n: UInt64,
    r: UInt64,
    p: UInt64,
    outputLength: Int
) -> ([UInt8]?, String?) {
    guard n > 1, (n & (n - 1)) == 0 else { return (nil, "N must be a power of two greater than 1") }
    guard r >= 1, p >= 1 else { return (nil, "r and p must be >= 1") }
    guard outputLength >= 1, outputLength <= Int(UInt32.max) else {
        return (nil, "output length must be >= 1")
    }
    var out = [UInt8](repeating: 0, count: outputLength)
    let rc = password.withUnsafeBytes { pwdRaw -> Int32 in
        salt.withUnsafeBytes { saltRaw -> Int32 in
            out.withUnsafeMutableBufferPointer { outBuf -> Int32 in
                EVP_PBE_scrypt(
                    pwdRaw.baseAddress?.assumingMemoryBound(to: CChar.self), password.count,
                    saltRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), salt.count,
                    n, r, p, 0,
                    outBuf.baseAddress, outputLength
                )
            }
        }
    }
    guard rc == 1 else { return (nil, "scrypt failed") }
    return (out, nil)
}

private func argon2id( // scan:allow function-length cold KDF wrapper; split is a readability follow-up
    password: [UInt8],
    salt: [UInt8],
    iterations: Int,
    memoryKiB: Int,
    parallelism: Int,
    outputLength: Int,
    encoded: Bool
) -> (String?, [UInt8]?, String?) {
    guard salt.count >= 8 else { return (nil, nil, "salt must be at least 8 bytes") }
    guard iterations >= 1, iterations <= Int(UInt32.max) else { return (nil, nil, "iterations must be >= 1") }
    guard parallelism >= 1, parallelism <= Int(UInt32.max) else { return (nil, nil, "parallelism must be >= 1") }
    guard memoryKiB >= 8 * parallelism, memoryKiB <= Int(UInt32.max) else {
        return (nil, nil, "memory must be at least 8 KiB per lane")
    }
    guard outputLength >= 4, outputLength <= Int(UInt32.max) else {
        return (nil, nil, "output length must be at least 4 bytes")
    }

    var hash = [UInt8](repeating: 0, count: outputLength)
    let rc = password.withUnsafeBytes { pwdRaw -> Int32 in
        salt.withUnsafeBytes { saltRaw -> Int32 in
            hash.withUnsafeMutableBufferPointer { hashBuf -> Int32 in
                let pwdPtr = pwdRaw.baseAddress ?? UnsafeRawPointer(bitPattern: 0x1)!
                let saltPtr = saltRaw.baseAddress ?? UnsafeRawPointer(bitPattern: 0x1)!
                return argon2id_hash_raw(
                    UInt32(iterations), UInt32(memoryKiB), UInt32(parallelism),
                    pwdPtr, password.count, saltPtr, salt.count,
                    hashBuf.baseAddress, outputLength
                )
            }
        }
    }
    guard rc == ARGON2_OK.rawValue else {
        return (nil, nil, swiftString(cString: argon2_error_message(rc)))
    }
    guard encoded else { return (nil, hash, nil) }

    let encodedLength = argon2_encodedlen(
        UInt32(iterations), UInt32(memoryKiB), UInt32(parallelism),
        UInt32(salt.count), UInt32(outputLength), Argon2_id
    )
    var encodedBytes = [CChar](repeating: 0, count: Int(encodedLength) + 1)
    let erc = password.withUnsafeBytes { pwdRaw -> Int32 in
        salt.withUnsafeBytes { saltRaw -> Int32 in
            let pwdPtr = pwdRaw.baseAddress ?? UnsafeRawPointer(bitPattern: 0x1)!
            let saltPtr = saltRaw.baseAddress ?? UnsafeRawPointer(bitPattern: 0x1)!
            return argon2id_hash_encoded(
                UInt32(iterations), UInt32(memoryKiB), UInt32(parallelism),
                pwdPtr, password.count, saltPtr, salt.count,
                outputLength, &encodedBytes, encodedBytes.count
            )
        }
    }
    guard erc == ARGON2_OK.rawValue else {
        return (nil, nil, swiftString(cString: argon2_error_message(erc)))
    }
    var encoded: [UInt8] = []
    encoded.reserveCapacity(encodedBytes.count)
    for ch in encodedBytes {
        if ch == 0 { break }
        encoded.append(UInt8(bitPattern: ch))
    }
    return (String(decoding: encoded, as: UTF8.self), nil, nil)
}

/// Narrow internal bridge for `KeyStorage`'s authenticated key envelope.
///
/// The AEAD/KDF/random implementations stay in this file so the storage layer
/// uses the same CryptoKit-on-macOS/OpenSSL-on-Linux primitives that the
/// public crypto builtins use. It intentionally does not expose a new public
/// API: only `crypto/key-save` and the migration path reach it.
enum KeyEnvelopeCrypto {
    static func randomBytes(_ count: Int) -> [UInt8]? {
        cryptoRandom(count: count)
    }

    static func deriveKey(
        passphrase: [UInt8],
        salt: [UInt8],
        iterations: Int,
        memoryKiB: Int,
        parallelism: Int,
        length: Int
    ) -> ([UInt8]?, String?) {
        let (_, key, error) = argon2id(
            password: passphrase,
            salt: salt,
            iterations: iterations,
            memoryKiB: memoryKiB,
            parallelism: parallelism,
            outputLength: length,
            encoded: false
        )
        return (key, error)
    }

    static func sealAES256GCM(
        key: [UInt8],
        nonce: [UInt8],
        plaintext: [UInt8],
        aad: [UInt8]
    ) -> ([UInt8]?, String?) {
        aeadSeal(.aes256gcm, key: key, nonce: nonce,
                 plaintext: plaintext, authenticatedData: aad)
    }

    static func openAES256GCM(
        key: [UInt8],
        nonce: [UInt8],
        sealed: [UInt8],
        aad: [UInt8]
    ) -> ([UInt8]?, String?) {
        aeadOpen(.aes256gcm, key: key, nonce: nonce,
                 ciphertext: sealed, authenticatedData: aad)
    }
}

#if canImport(COpenSSL)
private func opensslGenerateRawKey(_ type: Int32) -> ([UInt8]?, [UInt8]?, String?) {
    guard let ctx = EVP_PKEY_CTX_new_id(type, nil) else {
        return (nil, nil, "EVP_PKEY_CTX_new_id failed")
    }
    defer { EVP_PKEY_CTX_free(ctx) }
    guard EVP_PKEY_keygen_init(ctx) == 1 else { return (nil, nil, "EVP_PKEY_keygen_init failed") }
    var pkey: OpaquePointer?
    guard EVP_PKEY_keygen(ctx, &pkey) == 1, let pkey else {
        return (nil, nil, "EVP_PKEY_keygen failed")
    }
    defer { EVP_PKEY_free(pkey) }

    var priv = [UInt8](repeating: 0, count: 32)
    var privLen = 32
    let privRC = priv.withUnsafeMutableBufferPointer { buf in
        EVP_PKEY_get_raw_private_key(pkey, buf.baseAddress, &privLen)
    }
    guard privRC == 1 else { return (nil, nil, "raw private key export failed") }
    var pub = [UInt8](repeating: 0, count: 32)
    var pubLen = 32
    let pubRC = pub.withUnsafeMutableBufferPointer { buf in
        EVP_PKEY_get_raw_public_key(pkey, buf.baseAddress, &pubLen)
    }
    guard pubRC == 1 else { return (nil, nil, "raw public key export failed") }
    return (Array(priv.prefix(privLen)), Array(pub.prefix(pubLen)), nil)
}

private func opensslImportRawKey(_ type: Int32, _ bytes: [UInt8], isPrivate: Bool) -> OpaquePointer? {
    bytes.withUnsafeBufferPointer { buf in
        if isPrivate {
            return EVP_PKEY_new_raw_private_key(type, nil, buf.baseAddress, bytes.count)
        }
        return EVP_PKEY_new_raw_public_key(type, nil, buf.baseAddress, bytes.count)
    }
}

private func ed25519Sign(privateKey: [UInt8], message: [UInt8]) -> ([UInt8]?, String?) {
    guard privateKey.count == 32 else { return (nil, "Ed25519 private key must be 32 bytes") }
    guard let pkey = opensslImportRawKey(EVP_PKEY_ED25519, privateKey, isPrivate: true),
          let ctx = EVP_MD_CTX_new() else {
        return (nil, "Ed25519 key import failed")
    }
    defer { EVP_PKEY_free(pkey); EVP_MD_CTX_free(ctx) }
    guard EVP_DigestSignInit(ctx, nil, nil, nil, pkey) == 1 else {
        return (nil, "Ed25519 sign init failed")
    }
    var signature = [UInt8](repeating: 0, count: 64)
    var signatureLen = 64
    let rc = signature.withUnsafeMutableBufferPointer { sigBuf -> Int32 in
        message.withUnsafeBytes { msgRaw -> Int32 in
            EVP_DigestSign(ctx, sigBuf.baseAddress, &signatureLen,
                           msgRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), message.count)
        }
    }
    guard rc == 1 else { return (nil, "Ed25519 sign failed") }
    return (Array(signature.prefix(signatureLen)), nil)
}

private func ed25519Verify(publicKey: [UInt8], message: [UInt8], signature: [UInt8]) -> Bool {
    // S4a: reject small-order/identity and non-canonical keys before OpenSSL.
    // OpenSSL's RFC 8032 verifier would accept several of them.
    guard Ed25519PublicKeyPolicy.isValid(publicKey), signature.count == 64,
          let pkey = opensslImportRawKey(EVP_PKEY_ED25519, publicKey, isPrivate: false),
          let ctx = EVP_MD_CTX_new() else {
        return false
    }
    defer { EVP_PKEY_free(pkey); EVP_MD_CTX_free(ctx) }
    guard EVP_DigestVerifyInit(ctx, nil, nil, nil, pkey) == 1 else { return false }
    let rc = signature.withUnsafeBytes { sigRaw -> Int32 in
        message.withUnsafeBytes { msgRaw -> Int32 in
            EVP_DigestVerify(ctx,
                             sigRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), signature.count,
                             msgRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), message.count)
        }
    }
    return rc == 1
}

private func x25519Shared(privateKey: [UInt8], peerPublic: [UInt8]) -> ([UInt8]?, String?) {
    guard privateKey.count == 32, peerPublic.count == 32 else {
        return (nil, "X25519 keys must be 32 bytes")
    }
    guard let priv = opensslImportRawKey(EVP_PKEY_X25519, privateKey, isPrivate: true),
          let peer = opensslImportRawKey(EVP_PKEY_X25519, peerPublic, isPrivate: false),
          let ctx = EVP_PKEY_CTX_new(priv, nil) else {
        return (nil, "X25519 key import failed")
    }
    defer { EVP_PKEY_free(priv); EVP_PKEY_free(peer); EVP_PKEY_CTX_free(ctx) }
    guard EVP_PKEY_derive_init(ctx) == 1, EVP_PKEY_derive_set_peer(ctx, peer) == 1 else {
        return (nil, "X25519 derive init failed")
    }
    var secret = [UInt8](repeating: 0, count: 32)
    var secretLen = 32
    let rc = secret.withUnsafeMutableBufferPointer { buf in
        EVP_PKEY_derive(ctx, buf.baseAddress, &secretLen)
    }
    guard rc == 1 else { return (nil, "X25519 derive failed") }
    return (Array(secret.prefix(secretLen)), nil)
}
private func pkeyPEM(_ pkey: OpaquePointer) -> (String?, String?, String?) {
    guard let bio = BIO_new(BIO_s_mem()) else { return (nil, nil, "BIO_new failed") }
    defer { BIO_free(bio) }
    guard PEM_write_bio_PrivateKey(bio, pkey, nil, nil, 0, nil, nil) == 1 else {
        return (nil, nil, "PEM private key export failed")
    }
    guard let pubBio = BIO_new(BIO_s_mem()) else { return (nil, nil, "BIO_new failed") }
    defer { BIO_free(pubBio) }
    guard PEM_write_bio_PUBKEY(pubBio, pkey) == 1 else {
        return (nil, nil, "PEM public key export failed")
    }
    func readPEM(_ bio: OpaquePointer) -> String? {
        var buffer = [UInt8](repeating: 0, count: 16384)
        var readCount = 0
        let rc = buffer.withUnsafeMutableBytes { raw -> Int32 in
            BIO_read_ex(bio, raw.baseAddress, raw.count, &readCount)
        }
        guard rc == 1, readCount > 0 else { return nil }
        return String(decoding: buffer.prefix(readCount), as: UTF8.self)
    }
    guard let privatePEM = readPEM(bio), let publicPEM = readPEM(pubBio) else {
        return (nil, nil, "PEM read failed")
    }
    return (privatePEM, publicPEM, nil)
}

private func ecP256Generate() -> (String?, String?, String?) {
    guard let ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_EC, nil) else {
        return (nil, nil, "EVP_PKEY_CTX_new_id failed")
    }
    defer { EVP_PKEY_CTX_free(ctx) }
    guard EVP_PKEY_keygen_init(ctx) == 1 else { return (nil, nil, "EC keygen init failed") }
    guard EVP_PKEY_CTX_set_ec_paramgen_curve_nid(ctx, NID_X9_62_prime256v1) == 1 else {
        return (nil, nil, "P-256 curve setup failed")
    }
    var pkey: OpaquePointer?
    guard EVP_PKEY_keygen(ctx, &pkey) == 1, let pkey else {
        return (nil, nil, "EC keygen failed")
    }
    defer { EVP_PKEY_free(pkey) }
    return pkeyPEM(pkey)
}

private func rsaGenerate(bits: Int) -> (String?, String?, String?) {
    guard bits >= 1024 && bits <= 16384 else {
        return (nil, nil, "RSA key size must be between 1024 and 16384 bits")
    }
    guard let ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nil) else {
        return (nil, nil, "EVP_PKEY_CTX_new_id failed")
    }
    defer { EVP_PKEY_CTX_free(ctx) }
    guard EVP_PKEY_keygen_init(ctx) == 1 else { return (nil, nil, "RSA keygen init failed") }
    guard EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_KEYGEN,
                            EVP_PKEY_CTRL_RSA_KEYGEN_BITS, Int32(bits), nil) == 1 else {
        return (nil, nil, "RSA key size rejected")
    }
    var pkey: OpaquePointer?
    guard EVP_PKEY_keygen(ctx, &pkey) == 1, let pkey else {
        return (nil, nil, "RSA keygen failed")
    }
    defer { EVP_PKEY_free(pkey) }

    guard let bio = BIO_new(BIO_s_mem()) else { return (nil, nil, "BIO_new failed") }
    defer { BIO_free(bio) }
    guard PEM_write_bio_PrivateKey(bio, pkey, nil, nil, 0, nil, nil) == 1 else {
        return (nil, nil, "PEM private key export failed")
    }
    guard let pubBio = BIO_new(BIO_s_mem()) else { return (nil, nil, "BIO_new failed") }
    defer { BIO_free(pubBio) }
    guard PEM_write_bio_PUBKEY(pubBio, pkey) == 1 else {
        return (nil, nil, "PEM public key export failed")
    }

    func readPEM(_ bio: OpaquePointer) -> String? {
        var buffer = [UInt8](repeating: 0, count: 16384)
        var readCount = 0
        let rc = buffer.withUnsafeMutableBytes { raw -> Int32 in
            BIO_read_ex(bio, raw.baseAddress, raw.count, &readCount)
        }
        guard rc == 1, readCount > 0 else { return nil }
        return String(decoding: buffer.prefix(readCount), as: UTF8.self)
    }
    guard let privatePEM = readPEM(bio), let publicPEM = readPEM(pubBio) else {
        return (nil, nil, "PEM read failed")
    }
    return (privatePEM, publicPEM, nil)
}

private func rsaPrivateKey(_ pem: String) -> OpaquePointer? {
    let bytes = Array(pem.utf8)
    return bytes.withUnsafeBytes { raw -> OpaquePointer? in
        guard let base = raw.baseAddress,
              let bio = BIO_new_mem_buf(base, Int32(bytes.count)) else { return nil }
        defer { BIO_free(bio) }
        return PEM_read_bio_PrivateKey(bio, nil, nil, nil)
    }
}

private func rsaPublicKey(_ pem: String) -> OpaquePointer? {
    let bytes = Array(pem.utf8)
    return bytes.withUnsafeBytes { raw -> OpaquePointer? in
        guard let base = raw.baseAddress,
              let bio = BIO_new_mem_buf(base, Int32(bytes.count)) else { return nil }
        defer { BIO_free(bio) }
        return PEM_read_bio_PUBKEY(bio, nil, nil, nil)
    }
}

private func rsaSign(privatePEM: String, message: [UInt8]) -> ([UInt8]?, String?) {
    guard let pkey = rsaPrivateKey(privatePEM), let ctx = EVP_MD_CTX_new() else {
        return (nil, "RSA private key import failed")
    }
    defer { EVP_PKEY_free(pkey); EVP_MD_CTX_free(ctx) }
    guard EVP_DigestSignInit(ctx, nil, EVP_sha256(), nil, pkey) == 1 else {
        return (nil, "RSA sign init failed")
    }
    guard message.withUnsafeBytes({ raw in
        EVP_DigestSignUpdate(ctx, raw.baseAddress, message.count)
    }) == 1 else { return (nil, "RSA sign update failed") }
    var sigLen = 0
    guard EVP_DigestSignFinal(ctx, nil, &sigLen) == 1 else {
        return (nil, "RSA signature size failed")
    }
    var signature = [UInt8](repeating: 0, count: sigLen)
    let rc = signature.withUnsafeMutableBufferPointer { buf in
        EVP_DigestSignFinal(ctx, buf.baseAddress, &sigLen)
    }
    guard rc == 1 else { return (nil, "RSA sign failed") }
    return (Array(signature.prefix(sigLen)), nil)
}

private func rsaVerify(publicPEM: String, message: [UInt8], signature: [UInt8]) -> Bool {
    guard let pkey = rsaPublicKey(publicPEM), let ctx = EVP_MD_CTX_new() else { return false }
    defer { EVP_PKEY_free(pkey); EVP_MD_CTX_free(ctx) }
    guard EVP_DigestVerifyInit(ctx, nil, EVP_sha256(), nil, pkey) == 1 else { return false }
    guard message.withUnsafeBytes({ raw in
        EVP_DigestVerifyUpdate(ctx, raw.baseAddress, message.count)
    }) == 1 else { return false }
    let rc = signature.withUnsafeBytes { sigRaw in
        EVP_DigestVerifyFinal(ctx, sigRaw.baseAddress?.assumingMemoryBound(to: UInt8.self), signature.count)
    }
    return rc == 1
}

private func rsaEncrypt(publicPEM: String, message: [UInt8]) -> ([UInt8]?, String?) {
    guard let pkey = rsaPublicKey(publicPEM), let ctx = EVP_PKEY_CTX_new(pkey, nil) else {
        return (nil, "RSA public key import failed")
    }
    defer { EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx) }
    guard EVP_PKEY_encrypt_init(ctx) == 1 else { return (nil, "RSA encrypt init failed") }
    guard EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_ENCRYPT,
                            EVP_PKEY_CTRL_RSA_PADDING, RSA_PKCS1_OAEP_PADDING, nil) == 1 else {
        return (nil, "RSA OAEP setup failed")
    }
    var outLen = 0
    guard message.withUnsafeBytes({ raw in
        EVP_PKEY_encrypt(ctx, nil, &outLen, raw.baseAddress, message.count)
    }) == 1 else { return (nil, "RSA encrypt size failed") }
    var out = [UInt8](repeating: 0, count: outLen)
    let rc = message.withUnsafeBytes { raw in
        out.withUnsafeMutableBufferPointer { buf in
            EVP_PKEY_encrypt(ctx, buf.baseAddress, &outLen, raw.baseAddress, message.count)
        }
    }
    guard rc == 1 else { return (nil, "RSA encrypt failed") }
    return (Array(out.prefix(outLen)), nil)
}

private func rsaDecrypt(privatePEM: String, ciphertext: [UInt8]) -> ([UInt8]?, String?) {
    guard let pkey = rsaPrivateKey(privatePEM), let ctx = EVP_PKEY_CTX_new(pkey, nil) else {
        return (nil, "RSA private key import failed")
    }
    defer { EVP_PKEY_free(pkey); EVP_PKEY_CTX_free(ctx) }
    guard EVP_PKEY_decrypt_init(ctx) == 1 else { return (nil, "RSA decrypt init failed") }
    guard EVP_PKEY_CTX_ctrl(ctx, EVP_PKEY_RSA, EVP_PKEY_OP_DECRYPT,
                            EVP_PKEY_CTRL_RSA_PADDING, RSA_PKCS1_OAEP_PADDING, nil) == 1 else {
        return (nil, "RSA OAEP setup failed")
    }
    var outLen = 0
    guard ciphertext.withUnsafeBytes({ raw in
        EVP_PKEY_decrypt(ctx, nil, &outLen, raw.baseAddress, ciphertext.count)
    }) == 1 else { return (nil, "RSA decrypt size failed") }
    var out = [UInt8](repeating: 0, count: outLen)
    let rc = ciphertext.withUnsafeBytes { raw in
        out.withUnsafeMutableBufferPointer { buf in
            EVP_PKEY_decrypt(ctx, buf.baseAddress, &outLen, raw.baseAddress, ciphertext.count)
        }
    }
    guard rc == 1 else { return (nil, "RSA decrypt failed") }
    return (Array(out.prefix(outLen)), nil)
}
#endif

private func aeadKind(_ value: Val, _ vm: VM) -> AEADKind? {
    guard value.tag == .kw else { return nil }
    switch vm.symName(value.aux) {
    case "aes128gcm": return .aes128gcm
    case "aes256gcm": return .aes256gcm
    case "chacha20poly1305": return .chacha20poly1305
    default: return nil
    }
}

private func safeKDFError(_ vm: VM, iterations: Int = 0, memoryKiB: Int = 0,
                          parallelism: Int = 0, outputLength: Int) -> String? {
    guard vm.policy.safe else { return nil }
    if outputLength < 0 || outputLength > vm.policy.maxKDFOutputBytes {
        return "KDF output exceeds safe-mode limit"
    }
    if iterations < 0 || iterations > vm.policy.maxKDFIterations {
        return "KDF iteration count exceeds safe-mode limit"
    }
    if memoryKiB < 0 || memoryKiB > vm.policy.maxKDFMemoryKiB {
        return "KDF memory exceeds safe-mode limit"
    }
    if parallelism < 0 || parallelism > vm.policy.maxKDFParallelism {
        return "KDF parallelism exceeds safe-mode limit"
    }
    return nil
}

extension VM {
    func registerCryptoPrimitives() {
        registerModule(namespace: "crypto", [
            ("backend", { _, _, _ in (.done, .obj(StrObj(cryptoBackendName()))) }),
            ("random", { task, argc, argv in
                guard argc == 1 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/random expects (count)"))
                }
                let count = Int(argv[0].asI64)
                guard count >= 0 else {
                    return (.done, task.vm.makeErr("bounds-error", "crypto/random count must be non-negative"))
                }
                if task.vm.policy.safe && count > task.vm.policy.maxRandomBytes {
                    return (.done, task.vm.makeErr("bounds-error", "crypto/random count exceeds safe-mode limit"))
                }
                guard let bytes = cryptoRandom(count: count) else {
                    return (.done, task.vm.makeErr("rng-error", "CSPRNG failed"))
                }
                return (.done, .obj(byteBuf(bytes)))
            }),
            ("sha1", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/sha1 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.sha1, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "SHA-1 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("sha256", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/sha256 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.sha256, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "SHA-256 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("sha512", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/sha512 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.sha512, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "SHA-512 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("sha3-256", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/sha3-256 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.sha3_256, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "SHA3-256 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("sha3-512", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/sha3-512 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.sha3_512, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "SHA3-512 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("blake2b-512", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/blake2b-512 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.blake2b512, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "BLAKE2b backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("blake2s-256", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/blake2s-256 expects a u8 buffer"))
                }
                guard let out = cryptoDigest(.blake2s256, input) else {
                    return (.done, task.vm.makeErr("crypto-error", "BLAKE2s backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("hmac-sha1", { task, argc, argv in
                guard argc == 2, let key = u8Bytes(argv[0]), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/hmac-sha1 expects (key, message)"))
                }
                guard let out = cryptoHMAC(.sha1, key: key, message: msg) else {
                    return (.done, task.vm.makeErr("crypto-error", "HMAC-SHA1 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("hmac-sha256", { task, argc, argv in
                guard argc == 2, let key = u8Bytes(argv[0]), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/hmac-sha256 expects (key, message)"))
                }
                guard let out = cryptoHMAC(.sha256, key: key, message: msg) else {
                    return (.done, task.vm.makeErr("crypto-error", "HMAC-SHA256 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("hmac-sha512", { task, argc, argv in
                guard argc == 2, let key = u8Bytes(argv[0]), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/hmac-sha512 expects (key, message)"))
                }
                guard let out = cryptoHMAC(.sha512, key: key, message: msg) else {
                    return (.done, task.vm.makeErr("crypto-error", "HMAC-SHA512 backend failed"))
                }
                return (.done, .obj(byteBuf(out)))
            }),
            ("hex", { task, argc, argv in
                guard argc == 1, let input = u8Bytes(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/hex expects a u8 buffer"))
                }
                return (.done, .obj(StrObj(hexEncode(input))))
            }),
            ("unhex", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/unhex expects a string"))
                }
                guard let bytes = hexDecode(s.str) else {
                    return (.done, task.vm.makeErr("hex-error", "invalid hexadecimal string"))
                }
                return (.done, .obj(byteBuf(bytes)))
            }),
            ("equal", { task, argc, argv in
                guard argc == 2, let a = u8Bytes(argv[0]), let b = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/equal expects two u8 buffers"))
                }
                guard a.count == b.count else { return (.done, .bool(false)) }
                var diff: UInt8 = 0
                for i in 0..<a.count { diff |= a[i] ^ b[i] }
                return (.done, .bool(diff == 0))
            }),
            ("hkdf-sha256", { task, argc, argv in
                guard argc == 4, let ikm = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]),
                      let info = u8Bytes(argv[2]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/hkdf-sha256 expects (ikm, salt, info, length)"))
                }
                if let deny = safeKDFError(task.vm, outputLength: Int(argv[3].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let (out, err) = hkdf(.sha256, inputKeyMaterial: ikm, salt: salt, info: info,
                                      outputLength: Int(argv[3].asI64))
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "HKDF failed"))
            }),
            ("hkdf-sha512", { task, argc, argv in
                guard argc == 4, let ikm = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]),
                      let info = u8Bytes(argv[2]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/hkdf-sha512 expects (ikm, salt, info, length)"))
                }
                if let deny = safeKDFError(task.vm, outputLength: Int(argv[3].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let (out, err) = hkdf(.sha512, inputKeyMaterial: ikm, salt: salt, info: info,
                                      outputLength: Int(argv[3].asI64))
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "HKDF failed"))
            }),
            ("pbkdf2-sha1", { task, argc, argv in
                guard argc == 4, let password = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/pbkdf2-sha1 expects (password, salt, iterations, length)"))
                }
                if let deny = safeKDFError(task.vm, iterations: Int(argv[2].asI64),
                                           outputLength: Int(argv[3].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let (out, err) = pbkdf2(.sha1, password: password, salt: salt,
                                        iterations: Int(argv[2].asI64), outputLength: Int(argv[3].asI64))
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "PBKDF2 failed"))
            }),
            ("pbkdf2-sha256", { task, argc, argv in
                guard argc == 4, let password = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/pbkdf2-sha256 expects (password, salt, iterations, length)"))
                }
                if let deny = safeKDFError(task.vm, iterations: Int(argv[2].asI64),
                                           outputLength: Int(argv[3].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let (out, err) = pbkdf2(.sha256, password: password, salt: salt,
                                        iterations: Int(argv[2].asI64), outputLength: Int(argv[3].asI64))
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "PBKDF2 failed"))
            }),
            ("aead-seal", { task, argc, argv in
                guard argc == 5, let kind = aeadKind(argv[0], task.vm),
                      let key = u8Bytes(argv[1]), let nonce = u8Bytes(argv[2]),
                      let plaintext = u8Bytes(argv[3]), let aad = u8Bytes(argv[4]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/aead-seal expects (algo, key, nonce, plaintext, aad)"))
                }
                let (out, err) = aeadSeal(kind, key: key, nonce: nonce, plaintext: plaintext,
                                          authenticatedData: aad)
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("aead-error", err ?? "AEAD seal failed"))
            }),
            ("aead-open", { task, argc, argv in
                guard argc == 5, let kind = aeadKind(argv[0], task.vm),
                      let key = u8Bytes(argv[1]), let nonce = u8Bytes(argv[2]),
                      let ciphertext = u8Bytes(argv[3]), let aad = u8Bytes(argv[4]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/aead-open expects (algo, key, nonce, ciphertext, aad)"))
                }
                let (out, err) = aeadOpen(kind, key: key, nonce: nonce, ciphertext: ciphertext,
                                          authenticatedData: aad)
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("aead-error", err ?? "AEAD open failed"))
            }),
            ("scrypt", { task, argc, argv in
                guard argc == 6, let password = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/scrypt expects (password, salt, N, r, p, length)"))
                }
                if let deny = safeKDFError(task.vm, outputLength: Int(argv[5].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let scryptN = argv[2].asU64
                let scryptR = argv[3].asU64
                let scryptP = argv[4].asU64
                if task.vm.policy.safe && (scryptN > (1 << 20) || scryptR > 16 || scryptP > 16) {
                    return (.done, task.vm.makeErr("bounds-error", "scrypt parameters exceed safe-mode limit"))
                }
                let (out, err) = scryptKDF(
                    password: password, salt: salt,
                    n: scryptN, r: scryptR, p: scryptP,
                    outputLength: Int(argv[5].asI64)
                )
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "scrypt failed"))
            }),
            ("argon2id", { task, argc, argv in
                guard argc == 6, let password = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/argon2id expects (password, salt, iterations, memoryKiB, parallelism, length)"))
                }
                if let deny = safeKDFError(task.vm, iterations: Int(argv[2].asI64),
                                           memoryKiB: Int(argv[3].asI64),
                                           parallelism: Int(argv[4].asI64),
                                           outputLength: Int(argv[5].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let (_, out, err) = argon2id(
                    password: password, salt: salt,
                    iterations: Int(argv[2].asI64), memoryKiB: Int(argv[3].asI64),
                    parallelism: Int(argv[4].asI64), outputLength: Int(argv[5].asI64),
                    encoded: false
                )
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "Argon2id failed"))
            }),
            ("argon2id-encoded", { task, argc, argv in
                guard argc == 6, let password = u8Bytes(argv[0]), let salt = u8Bytes(argv[1]) else {
                    let message = "crypto/argon2id-encoded expects " +
                        "(password, salt, iterations, memoryKiB, parallelism, length)"
                    return (.done, task.vm.makeErr("type-error", message))
                }
                if let deny = safeKDFError(task.vm, iterations: Int(argv[2].asI64),
                                           memoryKiB: Int(argv[3].asI64),
                                           parallelism: Int(argv[4].asI64),
                                           outputLength: Int(argv[5].asI64)) {
                    return (.done, task.vm.makeErr("bounds-error", deny))
                }
                let (encoded, _, err) = argon2id(
                    password: password, salt: salt,
                    iterations: Int(argv[2].asI64), memoryKiB: Int(argv[3].asI64),
                    parallelism: Int(argv[4].asI64), outputLength: Int(argv[5].asI64),
                    encoded: true
                )
                if let encoded { return (.done, .obj(StrObj(encoded))) }
                return (.done, task.vm.makeErr("kdf-error", err ?? "Argon2id failed"))
            }),
            ("ed25519-keygen", { task, argc, argv in
                guard argc == 0 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/ed25519-keygen expects no arguments"))
                }
                let (priv, pub, err) = opensslGenerateRawKey(EVP_PKEY_ED25519)
                guard let priv, let pub else {
                    return (.done, task.vm.makeErr("keygen-error", err ?? "Ed25519 keygen failed"))
                }
                let map = MapObj(uniquePairs: [
                    (key: .kw(task.vm.intern("private")), value: .obj(byteBuf(priv))),
                    (key: .kw(task.vm.intern("public")), value: .obj(byteBuf(pub)))
                ])
                return (.done, .obj(map))
            }),
            ("ed25519-sign", { task, argc, argv in
                guard argc == 2, let key = rawKeyValue(argv[0], private: true), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/ed25519-sign expects (private-key, message); key is a u8 buffer or key object"))
                }
                let (sig, err) = ed25519Sign(privateKey: key, message: msg)
                if let sig { return (.done, .obj(byteBuf(sig))) }
                return (.done, task.vm.makeErr("sign-error", err ?? "Ed25519 sign failed"))
            }),
            ("ed25519-verify", { task, argc, argv in
                guard argc == 3, let key = rawKeyValue(argv[0], private: false), let msg = u8Bytes(argv[1]),
                      let sig = u8Bytes(argv[2]) else {
                    let message = "crypto/ed25519-verify expects " +
                        "(public-key, message, signature); key is a u8 buffer or key object"
                    return (.done, task.vm.makeErr("type-error", message))
                }
                return (.done, .bool(ed25519Verify(publicKey: key, message: msg, signature: sig)))
            }),
            ("x25519-keygen", { task, argc, argv in
                guard argc == 0 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/x25519-keygen expects no arguments"))
                }
                let (priv, pub, err) = opensslGenerateRawKey(EVP_PKEY_X25519)
                guard let priv, let pub else {
                    return (.done, task.vm.makeErr("keygen-error", err ?? "X25519 keygen failed"))
                }
                let map = MapObj(uniquePairs: [
                    (key: .kw(task.vm.intern("private")), value: .obj(byteBuf(priv))),
                    (key: .kw(task.vm.intern("public")), value: .obj(byteBuf(pub)))
                ])
                return (.done, .obj(map))
            }),
            ("x25519", { task, argc, argv in
                guard argc == 2, let key = rawKeyValue(argv[0], private: true),
                      let peer = rawKeyValue(argv[1], private: false) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/x25519 expects (private-key, peer-public-key); keys are u8 buffers or key objects"))
                }
                let (secret, err) = x25519Shared(privateKey: key, peerPublic: peer)
                if let secret { return (.done, .obj(byteBuf(secret))) }
                return (.done, task.vm.makeErr("derive-error", err ?? "X25519 derive failed"))
            }),
            ("rsa-keygen", { task, argc, argv in
                guard argc == 1 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/rsa-keygen expects (bits)"))
                }
                let bits = Int(argv[0].asI64)
                guard bits >= 2048 else {
                    return (.done, task.vm.makeErr("bounds-error", "crypto/rsa-keygen bits must be >= 2048"))
                }
                if task.vm.policy.safe && bits > 8192 {
                    return (.done, task.vm.makeErr("bounds-error", "crypto/rsa-keygen bits exceeds safe-mode limit"))
                }
                let (privatePEM, publicPEM, err) = rsaGenerate(bits: bits)
                guard let privatePEM, let publicPEM else {
                    return (.done, task.vm.makeErr("keygen-error", err ?? "RSA keygen failed"))
                }
                let map = MapObj(uniquePairs: [
                    (key: .kw(task.vm.intern("private")), value: .obj(StrObj(privatePEM))),
                    (key: .kw(task.vm.intern("public")), value: .obj(StrObj(publicPEM)))
                ])
                return (.done, .obj(map))
            }),
            ("rsa-sign", { task, argc, argv in
                guard argc == 2, let pem = privatePEMValue(argv[0]), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/rsa-sign expects (private-pem or key, message)"))
                }
                let (sig, err) = rsaSign(privatePEM: pem, message: msg)
                if let sig { return (.done, .obj(byteBuf(sig))) }
                return (.done, task.vm.makeErr("sign-error", err ?? "RSA sign failed"))
            }),
            ("rsa-verify", { task, argc, argv in
                guard argc == 3, let pem = publicPEMValue(argv[0]), let msg = u8Bytes(argv[1]),
                      let sig = u8Bytes(argv[2]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/rsa-verify expects (public-pem or key, message, signature)"))
                }
                return (.done, .bool(rsaVerify(publicPEM: pem, message: msg, signature: sig)))
            }),
            ("rsa-encrypt", { task, argc, argv in
                guard argc == 2, let pem = publicPEMValue(argv[0]), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/rsa-encrypt expects (public-pem or key, message)"))
                }
                let (out, err) = rsaEncrypt(publicPEM: pem, message: msg)
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("encrypt-error", err ?? "RSA encrypt failed"))
            }),
            ("rsa-decrypt", { task, argc, argv in
                guard argc == 2, let pem = privatePEMValue(argv[0]), let ct = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/rsa-decrypt expects (private-pem or key, ciphertext)"))
                }
                let (out, err) = rsaDecrypt(privatePEM: pem, ciphertext: ct)
                if let out { return (.done, .obj(byteBuf(out))) }
                return (.done, task.vm.makeErr("decrypt-error", err ?? "RSA decrypt failed"))
            }),
            ("p256-keygen", { task, argc, argv in
                guard argc == 0 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/p256-keygen expects no arguments"))
                }
                let (privatePEM, publicPEM, err) = ecP256Generate()
                guard let privatePEM, let publicPEM else {
                    return (.done, task.vm.makeErr("keygen-error", err ?? "P-256 keygen failed"))
                }
                let map = MapObj(uniquePairs: [
                    (key: .kw(task.vm.intern("private")), value: .obj(StrObj(privatePEM))),
                    (key: .kw(task.vm.intern("public")), value: .obj(StrObj(publicPEM)))
                ])
                return (.done, .obj(map))
            }),
            ("p256-sign", { task, argc, argv in
                guard argc == 2, let pem = privatePEMValue(argv[0]), let msg = u8Bytes(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/p256-sign expects (private-pem or key, message)"))
                }
                let (sig, err) = rsaSign(privatePEM: pem, message: msg)
                if let sig { return (.done, .obj(byteBuf(sig))) }
                return (.done, task.vm.makeErr("sign-error", err ?? "P-256 sign failed"))
            }),
            ("p256-verify", { task, argc, argv in
                guard argc == 3, let pem = publicPEMValue(argv[0]), let msg = u8Bytes(argv[1]),
                      let sig = u8Bytes(argv[2]) else {
                    return (.done, task.vm.makeErr("type-error", "crypto/p256-verify expects (public-pem or key, message, signature)"))
                }
                return (.done, .bool(rsaVerify(publicPEM: pem, message: msg, signature: sig)))
            }),
            ("key-from-pem", { task, argc, argv in
                guard argc == 1, let text = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-from-pem expects (pem)"))
                }
                let (key, failure) = KeyStorage.keyObject(fromPEM: text.str)
                if let key {
                    if let rejection = ed25519ImportRejection(key) {
                        return (.done, keyFailureVal(task, rejection, "Ed25519 public key rejected"))
                    }
                    return (.done, .obj(key))
                }
                return (.done, keyFailureVal(task, failure, "invalid PEM"))
            }),
            ("key-public", { task, argc, argv in
                guard argc == 1 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-public expects (key)"))
                }
                var source: KeyObj?
                if let key = keyObjValue(argv[0]) {
                    source = key
                } else if let text = argv[0].obj as? StrObj {
                    let (key, failure) = KeyStorage.keyObject(fromPEM: text.str)
                    guard let key else {
                        return (.done, keyFailureVal(task, failure, "invalid PEM"))
                    }
                    source = key
                }
                guard let source else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-public expects a key object or PEM string"))
                }
                let (publicKey, failure) = KeyStorage.publicKeyObject(from: source)
                if let publicKey {
                    if let rejection = ed25519ImportRejection(publicKey) {
                        return (.done, keyFailureVal(task, rejection, "Ed25519 public key rejected"))
                    }
                    return (.done, .obj(publicKey))
                }
                return (.done, keyFailureVal(task, failure, "could not derive public key"))
            }),
            ("pem-export-private", { task, argc, argv in
                guard argc == 2, let passphrase = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/pem-export-private expects (key-or-pem, passphrase)"))
                }
                var source: KeyObj?
                if let key = keyObjValue(argv[0]) {
                    source = key
                } else if let text = argv[0].obj as? StrObj {
                    let (key, failure) = KeyStorage.keyObject(fromPEM: text.str)
                    guard let key else {
                        return (.done, keyFailureVal(task, failure, "invalid PEM"))
                    }
                    source = key
                }
                guard let source else {
                    return (.done, task.vm.makeErr("type-error", "crypto/pem-export-private expects a key object or PEM string"))
                }
                let (encrypted, failure) = KeyStorage.encryptedPrivatePEM(
                    from: source,
                    passphrase: passphrase.str
                )
                if let encrypted { return (.done, .obj(StrObj(encrypted))) }
                return (.done, keyFailureVal(task, failure, "encrypted PEM export failed"))
            }),
            ("pem-import-private", { task, argc, argv in
                guard argc == 2, let pem = argv[0].obj as? StrObj,
                      let passphrase = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/pem-import-private expects (encrypted-pem, passphrase)"))
                }
                let (key, failure) = KeyStorage.importEncryptedPrivatePEM(
                    pem.str,
                    passphrase: passphrase.str
                )
                if let key { return (.done, .obj(key)) }
                return (.done, keyFailureVal(task, failure, "encrypted PEM import failed"))
            }),
            ("key-save", { task, argc, argv in
                guard argc == 3, let passphrase = argv[2].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-save expects (name, key-or-pem, passphrase)"))
                }
                var source: KeyObj?
                if let key = keyObjValue(argv[1]) {
                    source = key
                } else if let text = argv[1].obj as? StrObj {
                    let (key, failure) = KeyStorage.keyObject(fromPEM: text.str)
                    guard let key else {
                        return (.done, keyFailureVal(task, failure, "invalid PEM"))
                    }
                    source = key
                }
                guard let source, source.hasPrivate else {
                    return (.done, task.vm.makeErr("key-error", "crypto/key-save requires a private key"))
                }
                guard let name = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-save name must be a string"))
                }
                if let failure = KeyStorage.save(
                    name: name.str,
                    key: source,
                    passphrase: passphrase.str
                ) {
                    return (.done, keyFailureVal(task, failure, "could not save key"))
                }
                return (.done, .bool(true))
            }),
            ("key-rotate", { task, argc, argv in
                guard argc == 3, let name = argv[0].obj as? StrObj,
                      let oldPass = argv[1].obj as? StrObj,
                      let newPass = argv[2].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-rotate expects (name, old-passphrase, new-passphrase)"))
                }
                if let failure = KeyStorage.rotate(name: name.str,
                                                   oldPassphrase: oldPass.str,
                                                   newPassphrase: newPass.str) {
                    return (.done, task.vm.makeErr(failure.code, failure.message))
                }
                return (.done, .bool(true))
            }),
            ("key-load", { task, argc, argv in
                guard argc == 2, let name = argv[0].obj as? StrObj,
                      let passphrase = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-load expects (name, passphrase)"))
                }
                let (key, failure) = KeyStorage.load(name: name.str, passphrase: passphrase.str)
                if let key { return (.done, .obj(key)) }
                return (.done, keyFailureVal(task, failure, "could not load key"))
            }),
            ("key-list", { task, argc, argv in
                guard argc == 0 else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-list expects no arguments"))
                }
                let (names, failure) = KeyStorage.list()
                guard let names else {
                    return (.done, keyFailureVal(task, failure, "could not list keys"))
                }
                let items = names.map { Val.obj(StrObj($0)) }
                return (.done, .obj(ArrayObj(items)))
            }),
            ("key-delete", { task, argc, argv in
                guard argc == 1, let name = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/key-delete expects (name)"))
                }
                let (deleted, failure) = KeyStorage.delete(name: name.str)
                if let deleted { return (.done, .bool(deleted)) }
                return (.done, keyFailureVal(task, failure, "could not delete key"))
            }),
            ("keychain-save", { task, argc, argv in
                guard argc == 2, let name = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/keychain-save expects (name, key-or-pem)"))
                }
                var source: KeyObj?
                if let key = keyObjValue(argv[1]) {
                    source = key
                } else if let text = argv[1].obj as? StrObj {
                    let (key, failure) = KeyStorage.keyObject(fromPEM: text.str)
                    guard let key else {
                        return (.done, keyFailureVal(task, failure, "invalid PEM"))
                    }
                    source = key
                }
                guard let source, source.hasPrivate else {
                    return (.done, task.vm.makeErr("key-error", "crypto/keychain-save requires a private key"))
                }
                if let failure = KeyStorage.keychainSave(name: name.str, key: source) {
                    return (.done, keyFailureVal(task, failure, "could not save key"))
                }
                return (.done, .bool(true))
            }),
            ("keychain-load", { task, argc, argv in
                guard argc == 1, let name = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/keychain-load expects (name)"))
                }
                let (key, failure) = KeyStorage.keychainLoad(name: name.str)
                if let key { return (.done, .obj(key)) }
                return (.done, keyFailureVal(task, failure, "could not load key"))
            }),
            ("keychain-delete", { task, argc, argv in
                guard argc == 1, let name = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "crypto/keychain-delete expects (name)"))
                }
                let (deleted, failure) = KeyStorage.keychainDelete(name: name.str)
                if let deleted { return (.done, .bool(deleted)) }
                return (.done, keyFailureVal(task, failure, "could not delete key"))
            })
        ])
    }
}
