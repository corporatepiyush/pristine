import Foundation
import Testing
@testable import PristineCore

@Suite("authenticated key envelope")
struct KeyStorageEnvelopeTests {
    private func makeP256PEM() -> String {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let value = vm.evalSource("(get (crypto/p256-keygen) :private)")
        return (value.obj as? StrObj)?.str ?? ""
    }

    private func temporaryDirectory() -> String {
        let path = NSTemporaryDirectory() + "pristine-envelope-test-" + UUID().uuidString
        try? FileManager.default.createDirectory(
            atPath: path,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return path
    }

    private func write(_ text: String, to path: String, mode: Int = 0o600) throws {
        try Data(text.utf8).write(to: URL(fileURLWithPath: path))
        try FileManager.default.setAttributes(
            [.posixPermissions: mode],
            ofItemAtPath: path
        )
    }

    private func decodeArmor(_ text: String) -> [UInt8]? {
        let lines = text.split(whereSeparator: \.isNewline).map(String.init)
        guard lines.count >= 3,
              lines.first == KeyEnvelope.Format.armorBegin,
              lines.last == KeyEnvelope.Format.armorEnd else { return nil }
        let payload = lines[1..<(lines.count - 1)].joined()
        guard let data = Data(base64Encoded: payload) else { return nil }
        return [UInt8](data)
    }

    private func sealedEnvelope(
        _ pem: String,
        _ passphrase: String
    ) -> (String?, [UInt8]?) {
        let (armored, _) = KeyEnvelope.seal(pem: pem, passphrase: passphrase)
        guard let armored else { return (nil, nil) }
        return (armored, decodeArmor(armored))
    }

    @Test("v2 envelope round-trips, hides PEM, and carries a clear magic/version")
    func v2RoundTrip() {
        let pem = makeP256PEM()
        #expect(!pem.isEmpty)
        let passphrase = "envelope round trip passphrase"
        let (armored, binary) = sealedEnvelope(pem, passphrase)
        guard let armored, let binary else {
            Issue.record("v2 seal failed")
            return
        }
        #expect(armored.hasPrefix(KeyEnvelope.Format.armorBegin + "\n"))
        #expect(armored.hasSuffix(KeyEnvelope.Format.armorEnd + "\n"))
        #expect(!armored.contains("PRIVATE KEY"))
        #expect(!armored.contains(pem))
        #expect(binary.count > KeyEnvelope.Format.headerLength)
        #expect(Array(binary[0..<8]) == Array("PRISTIN2".utf8))
        #expect(binary[8] == 2)
        #expect(binary[9] == 1)
        #expect(binary[10] == 1)

        let (opened, failure) = KeyEnvelope.openEnvelope(armored: armored, passphrase: passphrase)
        #expect(failure == nil)
        #expect(opened == pem)

        let (wrong, wrongFailure) = KeyEnvelope.openEnvelope(armored: armored, passphrase: "wrong passphrase")
        #expect(wrong == nil)
        #expect(wrongFailure?.code == "keystore-error")
        #expect(wrongFailure?.message.contains(passphrase) == false)
        #expect(wrongFailure?.message.contains("PRIVATE KEY") == false)
        #expect(wrongFailure?.message.contains(pem) == false)

        // A v2 envelope is not PEM; the interoperability import path must not
        // silently accept it as one.
        let (pemImported, pemImportFailure) = KeyStorage.importEncryptedPrivatePEM(
            armored, passphrase: passphrase
        )
        #expect(pemImported == nil)
        #expect(pemImportFailure?.message.contains("not encrypted") == true)

        // Fresh salt/nonce per write: identical inputs must not produce the
        // same ciphertext.
        let (second, _) = sealedEnvelope(pem, passphrase)
        #expect(second != nil)
        #expect(second != armored)
    }

    @Test("every header, salt, nonce, ciphertext, and tag byte is authenticated")
    func v2TamperEveryRegion() {
        let pem = makeP256PEM()
        let passphrase = "tamper test passphrase"
        let (armored, binary) = sealedEnvelope(pem, passphrase)
        guard let armored, var binary, binary.count > KeyEnvelope.Format.headerLength + 32 else {
            Issue.record("v2 seal failed")
            return
        }

        var indices = Array(0..<KeyEnvelope.Format.headerLength)
        indices.append(contentsOf: Array(26..<42))
        indices.append(contentsOf: Array(42..<54))
        indices.append(54)
        indices.append(55)
        indices.append(binary.count - KeyEnvelope.Format.tagLength - 1)
        indices.append(contentsOf: Array((binary.count - KeyEnvelope.Format.tagLength)..<binary.count))

        for index in indices {
            let original = binary[index]
            binary[index] ^= 0x01
            let mutated = KeyEnvelope.armor(binary)
            let (plaintext, failure) = KeyEnvelope.openEnvelope(armored: mutated, passphrase: passphrase)
            #expect(plaintext == nil, "tampered byte \(index) decrypted")
            #expect(failure?.code == "keystore-error", "tampered byte \(index) failed with \(failure?.code ?? "nil")")
            binary[index] = original
        }

        let (plaintext, failure) = KeyEnvelope.openEnvelope(armored: armored, passphrase: passphrase)
        #expect(failure == nil)
        #expect(plaintext == pem)
    }

    @Test("truncated, trailing, empty, and unknown-version envelopes fail cleanly")
    func v2MalformedEnvelopes() {
        let pem = makeP256PEM()
        let passphrase = "malformed test passphrase"
        let (armored, _) = sealedEnvelope(pem, passphrase)
        guard let armored else {
            Issue.record("v2 seal failed")
            return
        }

        let cases: [(String, String)] = [
            ("truncated", String(armored.prefix(armored.count / 2))),
            ("trailing data", armored + "junk after the end marker\n"),
            ("leading whitespace", "\n" + armored),
            ("empty", ""),
            ("wrong end marker", armored.replacingOccurrences(of: KeyEnvelope.Format.armorEnd,
                                                              with: "-----END PRISTINE KEY V9----- ")),
            ("unknown version", armored.replacingOccurrences(of: "V2", with: "V9")),
            ("bad base64", armored.replacingOccurrences(
                of: KeyEnvelope.Format.armorBegin + "\n",
                with: KeyEnvelope.Format.armorBegin + "\n!"
            ))
        ]
        for (label, text) in cases {
            let (plaintext, failure) = KeyEnvelope.openEnvelope(armored: text, passphrase: passphrase)
            #expect(plaintext == nil, "\(label) decrypted")
            #expect(failure?.code == "keystore-error", "\(label) returned \(failure?.code ?? "nil")")
            #expect(failure?.message.contains(passphrase) == false)
        }
    }

    @Test("hostile KDF parameters are rejected before any expensive derivation")
    func v2KDFBounds() {
        let pem = makeP256PEM()
        let passphrase = "kdf bounds passphrase"
        let (_, binaryOpt) = sealedEnvelope(pem, passphrase)
        guard var binary = binaryOpt, binary.count > KeyEnvelope.Format.headerLength else {
            Issue.record("v2 seal failed")
            return
        }
        // 0xFFFF0000 KiB is 4 TiB. parseHeader must reject it before Argon2id
        // allocates anything.
        binary[15] = 0xFF
        binary[16] = 0xFF
        binary[17] = 0x00
        binary[18] = 0x00
        let (plaintext, failure) = KeyEnvelope.openEnvelope(
            armored: KeyEnvelope.armor(binary),
            passphrase: passphrase
        )
        #expect(plaintext == nil)
        #expect(failure?.message.contains("KDF parameters") == true)
    }

    @Test("v1 PKCS#8 files load and migrate to v2 on rotation")
    func v1Migration() throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let pem = makeP256PEM()
        let oldPassphrase = "legacy v1 passphrase"
        let newPassphrase = "migrated v2 passphrase"
        let (v1, v1Failure) = KeyStorage.encryptPEM(pem, passphrase: oldPassphrase)
        #expect(v1Failure == nil)
        guard let v1 else {
            Issue.record("v1 encrypted PEM export failed")
            return
        }
        #expect(v1.hasPrefix("-----BEGIN ENCRYPTED PRIVATE KEY-----"))

        let path = directory + "/legacy" + KeyStorageLimits.keyFileSuffix
        try write(v1, to: path)

        let (loaded, loadFailure) = KeyStorage.load(
            name: "legacy", passphrase: oldPassphrase, directory: directory
        )
        #expect(loadFailure == nil)
        #expect(loaded?.hasPrivate == true)

        let before = String(decoding: try Data(contentsOf: URL(fileURLWithPath: path)), as: UTF8.self)
        #expect(before.hasPrefix("-----BEGIN ENCRYPTED PRIVATE KEY-----"))

        let rotationFailure = KeyStorage.rotate(
            name: "legacy",
            oldPassphrase: oldPassphrase,
            newPassphrase: newPassphrase,
            directory: directory
        )
        #expect(rotationFailure == nil)

        let after = String(decoding: try Data(contentsOf: URL(fileURLWithPath: path)), as: UTF8.self)
        #expect(after.hasPrefix(KeyEnvelope.Format.armorBegin))
        #expect(!after.contains("BEGIN ENCRYPTED PRIVATE KEY"))
        #expect(!after.contains("BEGIN PRIVATE KEY"))

        let (migrated, migratedFailure) = KeyStorage.load(
            name: "legacy", passphrase: newPassphrase, directory: directory
        )
        #expect(migratedFailure == nil)
        #expect(migrated?.hasPrivate == true)

        let (oldAgain, _) = KeyStorage.load(
            name: "legacy", passphrase: oldPassphrase, directory: directory
        )
        #expect(oldAgain == nil)
    }

    @Test("store load rejects oversized, non-UTF-8, and unknown-version files")
    func storeFailureModes() throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let oversized = directory + "/huge" + KeyStorageLimits.keyFileSuffix
        let big = Data(repeating: 0x41, count: KeyStorageLimits.maxStoredFileBytes + 1)
        try big.write(to: URL(fileURLWithPath: oversized))
        let (hugeKey, hugeFailure) = KeyStorage.load(
            name: "huge", passphrase: "x", directory: directory
        )
        #expect(hugeKey == nil)
        #expect(hugeFailure?.code == "keystore-error")

        let invalid = directory + "/binary" + KeyStorageLimits.keyFileSuffix
        try Data([0xFF, 0xFE, 0xFD, 0xFC]).write(to: URL(fileURLWithPath: invalid))
        let (binaryKey, binaryFailure) = KeyStorage.load(
            name: "binary", passphrase: "x", directory: directory
        )
        #expect(binaryKey == nil)
        #expect(binaryFailure?.message.contains("UTF-8") == true)

        let (armored, _) = sealedEnvelope(makeP256PEM(), "version passphrase")
        guard let armored else {
            Issue.record("v2 seal failed")
            return
        }
        let unknown = directory + "/future" + KeyStorageLimits.keyFileSuffix
        try write(armored.replacingOccurrences(of: "V2", with: "V9"), to: unknown)
        let (futureKey, futureFailure) = KeyStorage.load(
            name: "future", passphrase: "version passphrase", directory: directory
        )
        #expect(futureKey == nil)
        #expect(futureFailure?.message.contains("unsupported key envelope version") == true)
    }

    @Test("failed rotation leaves the old key readable")
    func failedRotationKeepsOldFile() throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let (key, failure) = KeyStorage.keyObject(fromPEM: makeP256PEM())
        #expect(failure == nil)
        guard let key else {
            Issue.record("key parse failed")
            return
        }
        #expect(KeyStorage.save(
            name: "rotate", key: key, passphrase: "old pass", directory: directory
        ) == nil)

        let wrongRotation = KeyStorage.rotate(
            name: "rotate",
            oldPassphrase: "not the passphrase",
            newPassphrase: "new pass",
            directory: directory
        )
        #expect(wrongRotation != nil)

        let (stillOld, stillFailure) = KeyStorage.load(
            name: "rotate", passphrase: "old pass", directory: directory
        )
        #expect(stillFailure == nil)
        #expect(stillOld?.hasPrivate == true)
    }

    @Test("system keyring probe is explicit and the file store remains the fallback")
    func systemKeyringProbe() {
        let kind = KeyStorage.systemKeyringKind()
        #if canImport(Security)
        #expect(kind == .keychain)
        #else
        #expect(kind == .unavailable || kind == .secretService)
        #endif
    }

    @Test("macOS Keychain round-trip uses a unique service and skips when unavailable")
    func keychainIntegration() {
        let (key, parseFailure) = KeyStorage.keyObject(fromPEM: makeP256PEM())
        #expect(parseFailure == nil)
        guard let key else {
            Issue.record("key parse failed")
            return
        }
        // Unique service and account: no shared application item is read or
        // written, and cleanup is scoped to this test.
        let service = "pristine.keys.test." + UUID().uuidString
        let name = "key-" + UUID().uuidString

        let saveFailure = KeyStorage.keychainSave(name: name, key: key, service: service)
        if let saveFailure {
            // Headless CI, a locked session, or Linux without Security. The
            // test is intentionally not a CI requirement.
            if saveFailure.code == "keychain-unavailable" || saveFailure.code == "keychain-unsupported" {
                return
            }
            Issue.record("keychain save failed: \(saveFailure.code)")
            return
        }
        defer { _ = KeyStorage.keychainDelete(name: name, service: service) }

        let (loaded, loadFailure) = KeyStorage.keychainLoad(name: name, service: service)
        if let loadFailure, loadFailure.code == "keychain-unavailable" {
            return
        }
        #expect(loadFailure == nil)
        #expect(loaded?.hasPrivate == true)

        let (missing, _) = KeyStorage.keychainLoad(
            name: "missing-" + UUID().uuidString,
            service: service
        )
        #expect(missing == nil)

        let (deleted, deleteFailure) = KeyStorage.keychainDelete(name: name, service: service)
        #expect(deleted == true)
        #expect(deleteFailure == nil)
    }

    @Test("best-effort wipe clears buffers owned by the store")
    func zeroizeOwnedBuffer() {
        var bytes: [UInt8] = [0x01, 0x02, 0x03, 0x04]
        KeyStorage.zeroize(&bytes)
        #expect(bytes == [0, 0, 0, 0])
    }
}
