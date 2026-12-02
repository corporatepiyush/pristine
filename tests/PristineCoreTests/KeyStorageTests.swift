import Foundation
import Testing
@testable import PristineCore

@Suite("key storage and redaction")
struct KeyStorageTests {
    /// Generates a real P-256 private PEM through the public Lisp surface.
    private func makeP256PEM() -> String {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let value = vm.evalSource("(get (crypto/p256-keygen) :private)")
        return (value.obj as? StrObj)?.str ?? ""
    }

    private func temporaryDirectory() -> String {
        let path = NSTemporaryDirectory() + "pristine-keystore-test-" + UUID().uuidString
        try? FileManager.default.createDirectory(
            atPath: path,
            withIntermediateDirectories: true,
            attributes: [.posixPermissions: 0o700]
        )
        return path
    }

    @Test("key objects format as redacted and never expose PEM")
    func keyObjectRedaction() {
        let pem = makeP256PEM()
        #expect(!pem.isEmpty)
        let (key, failure) = KeyStorage.keyObject(fromPEM: pem)
        #expect(failure == nil)
        guard let key else {
            Issue.record("key-from-pem failed")
            return
        }
        #expect(key.hasPrivate)

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let formatted = vm.formatVal(.obj(key))
        #expect(formatted == "#<key p256 private redacted>")
        #expect(!formatted.contains("PRIVATE KEY"))
        #expect(!formatted.contains("BEGIN"))

        let (publicKey, publicFailure) = KeyStorage.publicKeyObject(from: key)
        #expect(publicFailure == nil)
        guard let publicKey else {
            Issue.record("key-public failed")
            return
        }
        #expect(!publicKey.hasPrivate)
        #expect(vm.formatVal(.obj(publicKey)) == "#<key p256 public redacted>")
    }

    @Test("Ed25519 PEM key objects drive the existing raw-key builtins")
    func ed25519KeyObjectIntegration() {
        // Fixed test key generated with OpenSSL; never used outside tests.
        let pem = """
        -----BEGIN PRIVATE KEY-----
        MC4CAQAwBQYDK2VwBCIEIIgGYVxydSFpSmomjRum4QQcq4+6GSpxS81iZ3Q2DIs2
        -----END PRIVATE KEY-----
        """
        let (key, failure) = KeyStorage.keyObject(fromPEM: pem)
        #expect(failure == nil)
        guard let key else {
            Issue.record("Ed25519 key-from-pem failed")
            return
        }
        #expect(key.algorithm == "ed25519")
        #expect(key.privateRaw?.count == 32)
        #expect(key.publicRaw?.count == 32)

        let (publicKey, publicFailure) = KeyStorage.publicKeyObject(from: key)
        #expect(publicFailure == nil)
        guard let publicKey else {
            Issue.record("Ed25519 key-public failed")
            return
        }

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        vm.setGlobal(vm.intern("test-ed-key"), .obj(key))
        vm.setGlobal(vm.intern("test-ed-public"), .obj(publicKey))
        let signature = vm.evalSource("(crypto/ed25519-sign test-ed-key (str->u8 \"ed25519 key object\"))")
        #expect(!signature.isErr)
        vm.setGlobal(vm.intern("test-ed-signature"), signature)
        let verified = vm.evalSource("(crypto/ed25519-verify test-ed-public (str->u8 \"ed25519 key object\") test-ed-signature)")
        #expect(vm.formatVal(verified) == "true")
        let tampered = vm.evalSource("(crypto/ed25519-verify test-ed-public (str->u8 \"different\") test-ed-signature)")
        #expect(vm.formatVal(tampered) == "false")
    }

    @Test("encrypted PEM round-trips and rejects wrong/empty passphrases")
    func encryptedPEMRoundTrip() {
        let pem = makeP256PEM()
        let passphrase = "correct horse battery staple"
        let (encrypted, encryptFailure) = KeyStorage.encryptPEM(pem, passphrase: passphrase)
        #expect(encryptFailure == nil)
        guard let encrypted else {
            Issue.record("encrypted PEM export failed")
            return
        }
        #expect(encrypted.hasPrefix("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        #expect(!encrypted.contains("-----BEGIN PRIVATE KEY-----"))
        #expect(!encrypted.contains(pem))

        let (key, importFailure) = KeyStorage.importEncryptedPrivatePEM(encrypted, passphrase: passphrase)
        #expect(importFailure == nil)
        #expect(key?.hasPrivate == true)

        let (wrongKey, wrongFailure) = KeyStorage.importEncryptedPrivatePEM(encrypted, passphrase: "wrong")
        #expect(wrongKey == nil)
        #expect(wrongFailure?.code == "pem-error")
        #expect(wrongFailure?.message.contains("PRIVATE KEY") == false)

        let (emptyExport, emptyExportFailure) = KeyStorage.encryptPEM(pem, passphrase: "")
        #expect(emptyExport == nil)
        #expect(emptyExportFailure?.code == "passphrase-error")

        let (emptyImport, emptyImportFailure) = KeyStorage.importEncryptedPrivatePEM(encrypted, passphrase: "")
        #expect(emptyImport == nil)
        #expect(emptyImportFailure?.code == "passphrase-error")
    }

    @Test("key names reject traversal, hidden names, and oversized input")
    func nameValidation() {
        #expect(KeyStorage.validateKeyName("service-account_1.2") == nil)
        #expect(KeyStorage.validateKeyName("A") == nil)

        for bad in ["", ".", "..", "../escape", "a/b", "a\\b", ".hidden", "a b", "a\0b"] {
            #expect(KeyStorage.validateKeyName(bad) != nil, "accepted invalid name \(bad)")
        }
        let tooLong = String(repeating: "a", count: KeyStorageLimits.maxKeyNameBytes + 1)
        #expect(KeyStorage.validateKeyName(tooLong) != nil)
        #expect(KeyStorage.validateKeyName(String(repeating: "a", count: KeyStorageLimits.maxKeyNameBytes)) == nil)
    }

    @Test("file store is 0600/0700, encrypted at rest, sorted, and rejects traversal")
    func fileStore() throws {
        let directory = temporaryDirectory()
        defer { try? FileManager.default.removeItem(atPath: directory) }

        let pem = makeP256PEM()
        #expect(!pem.isEmpty)
        let (key, failure) = KeyStorage.keyObject(fromPEM: pem)
        #expect(failure == nil)
        guard let key else {
            Issue.record("key-from-pem failed")
            return
        }
        let passphrase = "file store passphrase"

        for name in ["zeta", "alpha", "beta"] {
            #expect(KeyStorage.save(
                name: name,
                key: key,
                passphrase: passphrase,
                directory: directory
            ) == nil)
        }

        let (names, listFailure) = KeyStorage.list(directory: directory)
        #expect(listFailure == nil)
        #expect(names == ["alpha", "beta", "zeta"])

        let filePath = directory + "/alpha" + KeyStorageLimits.keyFileSuffix
        let attributes = try FileManager.default.attributesOfItem(atPath: filePath)
        let fileMode = (attributes[.posixPermissions] as? NSNumber)?.intValue
        #expect(fileMode == 0o600)

        let directoryAttributes = try FileManager.default.attributesOfItem(atPath: directory)
        let directoryMode = (directoryAttributes[.posixPermissions] as? NSNumber)?.intValue
        #expect(directoryMode == 0o700)

        let onDisk = try Data(contentsOf: URL(fileURLWithPath: filePath))
        let onDiskText = String(decoding: onDisk, as: UTF8.self)
        #expect(onDiskText.hasPrefix("-----BEGIN PRISTINE KEY V2-----"))
        #expect(onDiskText.contains("-----END PRISTINE KEY V2-----"))
        #expect(!onDiskText.contains("-----BEGIN ENCRYPTED PRIVATE KEY-----"))
        #expect(!onDiskText.contains("-----BEGIN PRIVATE KEY-----"))
        #expect(!onDiskText.contains("-----BEGIN EC PRIVATE KEY-----"))
        #expect(!onDiskText.contains(pem))

        let (loaded, loadFailure) = KeyStorage.load(
            name: "alpha",
            passphrase: passphrase,
            directory: directory
        )
        #expect(loadFailure == nil)
        #expect(loaded?.hasPrivate == true)

        let (wrong, wrongFailure) = KeyStorage.load(
            name: "alpha",
            passphrase: "not the passphrase",
            directory: directory
        )
        #expect(wrong == nil)
        #expect(wrongFailure != nil)

        let (deleted, deleteFailure) = KeyStorage.delete(name: "alpha", directory: directory)
        #expect(deleteFailure == nil)
        #expect(deleted == true)
        let (again, _) = KeyStorage.delete(name: "alpha", directory: directory)
        #expect(again == false)

        let (traversalDeleted, traversalFailure) = KeyStorage.delete(
            name: "../outside",
            directory: directory
        )
        #expect(traversalDeleted == nil)
        #expect(traversalFailure != nil)

        let traversalSaveFailure = KeyStorage.save(
            name: "../escape",
            key: key,
            passphrase: passphrase,
            directory: directory
        )
        #expect(traversalSaveFailure != nil)
        #expect(!FileManager.default.fileExists(atPath: directory + "/../escape.pem"))
    }
}
