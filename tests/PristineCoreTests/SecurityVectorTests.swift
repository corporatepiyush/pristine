import Foundation
import Testing
@testable import PristineCore

/// S3 first slice: offline, pinned Wycheproof vectors executed through the
/// public Lisp crypto builtins (`crypto/aead-open`, `crypto/aead-seal`,
/// `crypto/hmac-sha256`, `crypto/hkdf-sha256`, `crypto/ed25519-verify`).
///
/// S4a adds Ed25519 public-key validation: the eight small-order/identity
/// encodings and non-canonical `y >= p` keys are rejected before OpenSSL.
/// The 29 Wycheproof `acceptable` cases split into 8 small-order keys
/// (rejected) and 21 mixed-order keys (still accepted; see docs/ED25519.md).
///
/// The vendored files and `SecurityVectors/PINS.json` are the only inputs.
/// Nothing here downloads data or invokes `SecurityVectors/refresh.sh`.
@Suite("Wycheproof pinned external vectors (S3)", .serialized)
struct SecurityVectorTests {
    private let expectedCommit = "c0cfeee0654850a5f407628a00381e6e685227cd"
    private let expectedCommitDate = "2026-11-29"

    /// The eight canonical small-order (torsion) Ed25519 public keys:
    /// identity, order 2, both order-4 points, and the four order-8 points.
    /// This is the documented S4a policy list (docs/ED25519.md); the product
    /// code has its own copy, so a drift is visible here.
    private let smallOrderPublicKeys = [
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
    ]

    /// y >= p, p = 2^255 - 19: p, p + 1, and 2^255 - 1 in compressed form.
    private let nonCanonicalPublicKeys = [
        "ed" + String(repeating: "ff", count: 30) + "7f",
        "ee" + String(repeating: "ff", count: 30) + "7f",
        "ff" + String(repeating: "ff", count: 30) + "7f",
    ]

    /// x = 0 with bit 255 set: y = 1 and y = p - 1 with the sign bit on.
    private let invalidSignPublicKeys = [
        "01" + String(repeating: "00", count: 30) + "80",
        "ec" + String(repeating: "ff", count: 30) + "ff",
    ]

    // MARK: - Manifest and pin checks

    @Test("PINS.json pins the commit, license, file hashes, and counts")
    func pinnedManifest() throws {
        let root = try securityVectorsRoot()
        let pins = try jsonObject(Data(contentsOf: root.appendingPathComponent("PINS.json")))

        #expect(pins["suite"] as? String == "C2SP/wycheproof")
        #expect(pins["commit"] as? String == expectedCommit)
        #expect(pins["commitDate"] as? String == expectedCommitDate)
        #expect(pins["license"] as? String == "Apache-2.0")
        #expect((pins["refreshed"] as? String)?.isEmpty == false)
        #expect((pins["licenseNote"] as? String)?.contains("Apache") == true)

        let files = try #require(pins["files"] as? [[String: Any]])
        #expect(files.count == 5)
        #expect(files.contains { ($0["kind"] as? String) == "license" })

        var totalCases = 0
        for entry in files {
            let path = try #require(entry["path"] as? String)
            let expectedHash = try #require(entry["sha256"] as? String)
            #expect(expectedHash.count == 64, "\(path): hash is not SHA-256 hex")

            let url = try #require(entry["url"] as? String)
            #expect(url.contains(expectedCommit), "\(path): URL is not commit-pinned")

            let fileURL = root.appendingPathComponent(path)
            #expect(FileManager.default.fileExists(atPath: fileURL.path), "\(path): missing")
            let digest = TestSHA256.hex(try Data(contentsOf: fileURL))
            #expect(digest == expectedHash, "\(path): SHA-256 mismatch")

            guard (entry["kind"] as? String) == "vectors" else { continue }
            let doc = try jsonObject(try Data(contentsOf: fileURL))
            let groups = try #require(doc["testGroups"] as? [[String: Any]])
            var counts = ["valid": 0, "invalid": 0, "acceptable": 0]
            for group in groups {
                for test in try #require(group["tests"] as? [[String: Any]]) {
                    let result = try #require(test["result"] as? String)
                    guard counts[result] != nil else {
                        Issue.record("\(path): unexpected result \(result)")
                        continue
                    }
                    counts[result, default: 0] += 1
                }
            }
            let cases = counts.values.reduce(0, +)
            totalCases += cases
            #expect(entry["groups"] as? Int == groups.count,
                    "\(path): group count differs from PINS")
            #expect(entry["cases"] as? Int == cases, "\(path): case count differs from PINS")
            for key in ["valid", "invalid", "acceptable"] {
                #expect(entry[key] as? Int == counts[key],
                        "\(path): \(key) count differs from PINS")
            }
        }
        #expect(totalCases == 449, "unexpected total vendored case count")
    }

    // MARK: - AES-256-GCM

    @Test("AES-256-GCM: valid decrypt/encrypt, invalid and tampered tags fail")
    func aesGCMVectors() throws {
        let (entry, data) = try loadVerifiedVectors("wycheproof/aes_gcm_256_test.json")
        let groups = try vectorGroups(data)
        let reactor = Reactor()
        let vm = VM(reactor: reactor)

        var checked = 0
        var results = ["valid": 0, "invalid": 0, "acceptable": 0]
        var failures: [String] = []

        for group in groups {
            for test in try #require(group["tests"] as? [[String: Any]]) {
                let tcId = try #require(test["tcId"] as? Int)
                let result = try #require(test["result"] as? String)
                results[result, default: 0] += 1
                checked += 1

                let key = try #require(test["key"] as? String)
                let iv = try #require(test["iv"] as? String)
                let aad = try #require(test["aad"] as? String)
                let msg = try #require(test["msg"] as? String)
                let ct = try #require(test["ct"] as? String)
                let tag = try #require(test["tag"] as? String)
                let sealed = ct + tag

                switch result {
                case "valid":
                    let decrypted = evalHex(vm,
                        "(crypto/hex (crypto/aead-open :aes256gcm \(hex(key)) \(hex(iv)) \(hex(sealed)) \(hex(aad))))")
                    if decrypted != msg {
                        failures.append("tcId \(tcId): valid ciphertext did not decrypt to msg")
                    }
                    let encrypted = evalHex(vm,
                        "(crypto/hex (crypto/aead-seal :aes256gcm \(hex(key)) \(hex(iv)) \(hex(msg)) \(hex(aad))))")
                    if encrypted != sealed {
                        failures.append("tcId \(tcId): valid plaintext did not seal to ct||tag")
                    }
                case "invalid", "acceptable":
                    // Policy: both invalid and acceptable AES cases must be
                    // rejected (no "acceptable" case is present in this group).
                    let rejected = evalBool(vm,
                        "(is-err? (crypto/aead-open :aes256gcm \(hex(key)) \(hex(iv)) \(hex(sealed)) \(hex(aad))))")
                    if rejected != true {
                        failures.append("tcId \(tcId): \(result) ciphertext was accepted")
                    }
                default:
                    failures.append("tcId \(tcId): unknown result \(result)")
                }
            }
        }

        #expect(checked == entry["cases"] as? Int)
        for key in ["valid", "invalid", "acceptable"] {
            #expect(results[key] == entry[key] as? Int, "AES \(key) count differs")
        }
        #expect(failures.isEmpty, "\(failures.count) AES-256-GCM failures:\n\(failures.prefix(20).joined(separator: "\n"))")
    }

    // MARK: - HMAC-SHA256

    @Test("HMAC-SHA256: valid tags match, modified tags do not")
    func hmacSHA256Vectors() throws {
        let (entry, data) = try loadVerifiedVectors("wycheproof/hmac_sha256_test.json")
        let groups = try vectorGroups(data)
        let reactor = Reactor()
        let vm = VM(reactor: reactor)

        var checked = 0
        var results = ["valid": 0, "invalid": 0, "acceptable": 0]
        var failures: [String] = []

        for group in groups {
            for test in try #require(group["tests"] as? [[String: Any]]) {
                let tcId = try #require(test["tcId"] as? Int)
                let result = try #require(test["result"] as? String)
                results[result, default: 0] += 1
                checked += 1

                let key = try #require(test["key"] as? String)
                let msg = try #require(test["msg"] as? String)
                let tag = try #require(test["tag"] as? String)
                let mac = evalHex(vm,
                    "(crypto/hex (crypto/hmac-sha256 \(hex(key)) \(hex(msg))))")
                guard let mac else {
                    failures.append("tcId \(tcId): HMAC builtin returned an error")
                    continue
                }
                switch result {
                case "valid":
                    if mac != tag {
                        failures.append("tcId \(tcId): valid tag did not match")
                    }
                case "invalid", "acceptable":
                    // There is no tag-verification builtin; "reject" means the
                    // computed MAC must not equal the supplied tag.
                    if mac == tag {
                        failures.append("tcId \(tcId): \(result) tag matched the computed MAC")
                    }
                default:
                    failures.append("tcId \(tcId): unknown result \(result)")
                }
            }
        }

        #expect(checked == entry["cases"] as? Int)
        for key in ["valid", "invalid", "acceptable"] {
            #expect(results[key] == entry[key] as? Int, "HMAC \(key) count differs")
        }
        #expect(failures.isEmpty, "\(failures.count) HMAC-SHA256 failures:\n\(failures.prefix(20).joined(separator: "\n"))")
    }

    // MARK: - HKDF-SHA256

    @Test("HKDF-SHA256: valid OKM matches, oversized output is rejected")
    func hkdfSHA256Vectors() throws {
        let (entry, data) = try loadVerifiedVectors("wycheproof/hkdf_sha256_test.json")
        let groups = try vectorGroups(data)
        let reactor = Reactor()
        let vm = VM(reactor: reactor)

        var checked = 0
        var results = ["valid": 0, "invalid": 0, "acceptable": 0]
        var failures: [String] = []

        for group in groups {
            for test in try #require(group["tests"] as? [[String: Any]]) {
                let tcId = try #require(test["tcId"] as? Int)
                let result = try #require(test["result"] as? String)
                results[result, default: 0] += 1
                checked += 1

                let ikm = try #require(test["ikm"] as? String)
                let salt = try #require(test["salt"] as? String)
                let info = try #require(test["info"] as? String)
                let size = try #require(test["size"] as? Int)

                switch result {
                case "valid":
                    let okm = try #require(test["okm"] as? String)
                    let derived = evalHex(vm,
                        "(crypto/hex (crypto/hkdf-sha256 \(hex(ikm)) \(hex(salt)) \(hex(info)) \(size)))")
                    if derived != okm {
                        failures.append("tcId \(tcId): valid OKM did not match")
                    }
                case "invalid", "acceptable":
                    let rejected = evalBool(vm,
                        "(is-err? (crypto/hkdf-sha256 \(hex(ikm)) \(hex(salt)) \(hex(info)) \(size)))")
                    if rejected != true {
                        failures.append("tcId \(tcId): \(result) output length was accepted")
                    }
                default:
                    failures.append("tcId \(tcId): unknown result \(result)")
                }
            }
        }

        #expect(checked == entry["cases"] as? Int)
        for key in ["valid", "invalid", "acceptable"] {
            #expect(results[key] == entry[key] as? Int, "HKDF \(key) count differs")
        }
        #expect(failures.isEmpty, "\(failures.count) HKDF-SHA256 failures:\n\(failures.prefix(20).joined(separator: "\n"))")
    }

    // MARK: - Ed25519

    @Test("Ed25519: valid signatures verify, invalid encodings fail")
    func ed25519Vectors() throws {
        let (entry, data) = try loadVerifiedVectors("wycheproof/ed25519_test.json")
        let groups = try vectorGroups(data)
        let reactor = Reactor()
        let vm = VM(reactor: reactor)

        var checked = 0
        var results = ["valid": 0, "invalid": 0, "acceptable": 0]
        var smallOrderRejected = 0
        var mixedOrderAccepted = 0
        var failures: [String] = []

        for group in groups {
            let publicKey = try #require(group["publicKey"] as? [String: Any])
            let pk = try #require(publicKey["pk"] as? String)
            for test in try #require(group["tests"] as? [[String: Any]]) {
                let tcId = try #require(test["tcId"] as? Int)
                let result = try #require(test["result"] as? String)
                results[result, default: 0] += 1
                checked += 1

                let msg = try #require(test["msg"] as? String)
                let sig = try #require(test["sig"] as? String)
                let accepted = evalBool(vm,
                    "(crypto/ed25519-verify \(hex(pk)) \(hex(msg)) \(hex(sig)))")
                guard let accepted else {
                    failures.append("tcId \(tcId): verify builtin returned a non-boolean")
                    continue
                }
                switch result {
                case "valid":
                    if !accepted {
                        failures.append("tcId \(tcId): valid signature was rejected")
                    }
                case "invalid":
                    if accepted {
                        failures.append("tcId \(tcId): invalid signature was accepted")
                    }
                case "acceptable":
                    // S4a policy: the eight small-order/identity public keys
                    // are rejected before OpenSSL. Mixed-order keys (a
                    // prime-order point plus a torsion point) still verify
                    // because rejecting them needs subgroup arithmetic; the
                    // split is recorded in PINS.json and docs/ED25519.md.
                    if smallOrderPublicKeys.contains(pk) {
                        if accepted {
                            failures.append("tcId \(tcId): small-order/identity key was accepted")
                        } else {
                            smallOrderRejected += 1
                        }
                    } else if accepted {
                        mixedOrderAccepted += 1
                    } else {
                        failures.append(
                            "tcId \(tcId): mixed-order key was rejected; update the recorded policy if subgroup validation landed")
                    }
                default:
                    failures.append("tcId \(tcId): unknown result \(result)")
                }
            }
        }

        #expect(checked == entry["cases"] as? Int)
        for key in ["valid", "invalid", "acceptable"] {
            #expect(results[key] == entry[key] as? Int, "Ed25519 \(key) count differs")
        }
        #expect(smallOrderRejected == 8,
                "expected all eight small-order/identity acceptable vectors rejected")
        #expect(mixedOrderAccepted == 21,
                "expected the 21 mixed-order acceptable vectors to remain accepted")
        #expect(failures.isEmpty, "\(failures.count) Ed25519 failures:\n\(failures.prefix(20).joined(separator: "\n"))")
    }

    @Test("Ed25519: identity key and every small-order encoding are rejected")
    func ed25519SmallOrderKeysRejected() throws {
        let (_, data) = try loadVerifiedVectors("wycheproof/ed25519_test.json")
        let groups = try vectorGroups(data)
        let reactor = Reactor()
        let vm = VM(reactor: reactor)

        // Each of these vendored vectors verified under the unhardened
        // OpenSSL verifier (S3 baseline), so a rejection here can only come
        // from the S4a public-key policy, not from a bad signature.
        var cases = 0
        var identityCaseRejected = false
        for group in groups {
            let publicKey = try #require(group["publicKey"] as? [String: Any])
            let pk = try #require(publicKey["pk"] as? String)
            guard smallOrderPublicKeys.contains(pk) else { continue }
            for test in try #require(group["tests"] as? [[String: Any]]) {
                let tcId = try #require(test["tcId"] as? Int)
                let msg = try #require(test["msg"] as? String)
                let sig = try #require(test["sig"] as? String)
                let accepted = evalBool(vm,
                    "(crypto/ed25519-verify \(hex(pk)) \(hex(msg)) \(hex(sig)))")
                #expect(accepted == false,
                        "tcId \(tcId): small-order key \(pk.prefix(16))... was accepted")
                if tcId == 152 {
                    // Identity public key plus identity signature: the
                    // universal forgery that S4a closes.
                    identityCaseRejected = true
                    #expect(accepted == false, "identity-key universal forgery was accepted")
                }
                cases += 1
            }
        }
        #expect(cases == 8, "expected every small-order encoding to have a vendored case")
        #expect(identityCaseRejected, "tcId 152 (identity public key) is missing")
    }

    @Test("Ed25519: non-canonical and invalid sign-bit public keys are rejected")
    func ed25519NonCanonicalKeysRejected() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let message = "00"
        let signature = String(repeating: "00", count: 64)

        // y >= p is not a canonical field-element encoding (RFC 8032 §5.1.3).
        for pk in nonCanonicalPublicKeys {
            #expect(evalBool(vm,
                "(crypto/ed25519-verify \(hex(pk)) \(hex(message)) \(hex(signature)))") == false,
                "non-canonical key \(pk.prefix(16))... was accepted")
        }
        // x = 0 requires the sign bit to be clear (RFC 8032 §5.1.3).
        for pk in invalidSignPublicKeys {
            #expect(evalBool(vm,
                "(crypto/ed25519-verify \(hex(pk)) \(hex(message)) \(hex(signature)))") == false,
                "invalid sign-bit key \(pk.prefix(16))... was accepted")
        }
    }

    @Test("Ed25519: valid keys still verify, tampered signatures still fail")
    func ed25519ValidKeysStillVerify() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        _ = vm.evalSource("(def test-ed-kp (crypto/ed25519-keygen))")

        #expect(evalBool(vm,
            "(crypto/ed25519-verify (get test-ed-kp :public) (str->u8 \"s4a message\") " +
            "(crypto/ed25519-sign (get test-ed-kp :private) (str->u8 \"s4a message\")))") == true)
        #expect(evalBool(vm,
            "(crypto/ed25519-verify (get test-ed-kp :public) (str->u8 \"different message\") " +
            "(crypto/ed25519-sign (get test-ed-kp :private) (str->u8 \"s4a message\")))") == false)

        // A 64-byte signature with one bit flipped must fail.
        let signature = vm.evalSource(
            "(crypto/ed25519-sign (get test-ed-kp :private) (str->u8 \"s4a message\"))")
        guard let bytes = signature.obj as? ByteBufObj, bytes.len == 64 else {
            Issue.record("ed25519-sign did not return a 64-byte signature")
            return
        }
        var tampered = Array(UnsafeBufferPointer(
            start: bytes.ptr.assumingMemoryBound(to: UInt8.self), count: bytes.len))
        tampered[0] ^= 0x01
        let tamperedBuf = ByteBufObj(elemType: .u8, count: tampered.count)
        tampered.withUnsafeBytes { raw in
            if let base = raw.baseAddress { tamperedBuf.ptr.copyMemory(from: base, byteCount: tampered.count) }
        }
        vm.setGlobal(vm.intern("test-ed-tampered-sig"), .obj(tamperedBuf))
        #expect(evalBool(vm,
            "(crypto/ed25519-verify (get test-ed-kp :public) (str->u8 \"s4a message\") test-ed-tampered-sig)") == false)

        // Wrong-length signature material is rejected.
        #expect(evalBool(vm,
            "(crypto/ed25519-verify (get test-ed-kp :public) (str->u8 \"s4a message\") (u8-array 0))") == false)
    }

    @Test("Ed25519: PEM import applies the same public-key policy")
    func ed25519PEMImportPolicy() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)

        // A canonical SPKI PEM wrapping the identity key is refused at import.
        vm.setGlobal(vm.intern("test-ed-small-pem"),
                     .obj(StrObj(ed25519PublicPEM(smallOrderPublicKeys[0]))))
        #expect(evalBool(vm, "(is-err? (crypto/key-from-pem test-ed-small-pem))") == true)

        // A generated key imports and verifies through the KeyObj path.
        _ = vm.evalSource("(def test-ed-kp (crypto/ed25519-keygen))")
        let publicHex = try #require(evalString(vm, "(crypto/hex (get test-ed-kp :public))"))
        #expect(publicHex.count == 64)
        vm.setGlobal(vm.intern("test-ed-valid-pem"), .obj(StrObj(ed25519PublicPEM(publicHex))))
        _ = vm.evalSource("(def test-ed-imported (crypto/key-from-pem test-ed-valid-pem))")
        #expect(evalBool(vm,
            "(crypto/ed25519-verify test-ed-imported (str->u8 \"pem path\") " +
            "(crypto/ed25519-sign (get test-ed-kp :private) (str->u8 \"pem path\")))") == true)
        #expect(evalBool(vm,
            "(crypto/ed25519-verify test-ed-imported (str->u8 \"other\") " +
            "(crypto/ed25519-sign (get test-ed-kp :private) (str->u8 \"pem path\")))") == false)
    }

    // MARK: - Trimmed-contract checks

    @Test("AEAD contract rejects non-12-byte nonces and short tags")
    func aeadContractLimits() throws {
        // These assertions document why the AES subset trims non-96-bit IV
        // groups: the shipped builtin requires a 12-byte nonce and a full tag.
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let key = String(repeating: "00", count: 32)
        let ct = String(repeating: "00", count: 32)
        let shortNonce = evalBool(vm,
            "(is-err? (crypto/aead-open :aes256gcm \(hex(key)) \(hex("00000000")) \(hex(ct)) \(hex(""))))")
        #expect(shortNonce == true)
        let longNonce = evalBool(vm,
            "(is-err? (crypto/aead-open :aes256gcm \(hex(key)) \(hex(String(repeating: "00", count: 16))) \(hex(ct)) \(hex(""))))")
        #expect(longNonce == true)
        let shortTag = evalBool(vm,
            "(is-err? (crypto/aead-open :aes256gcm \(hex(key)) \(hex(String(repeating: "00", count: 12))) \(hex(String(repeating: "00", count: 15))) \(hex(""))))")
        #expect(shortTag == true)
    }

    // MARK: - Helpers

    private func securityVectorsRoot() throws -> URL {
        // #filePath is <repo>/tests/PristineCoreTests/SecurityVectorTests.swift.
        let source = URL(fileURLWithPath: #filePath)
        let root = source
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
        let directory = root.appendingPathComponent("SecurityVectors", isDirectory: true)
        var isDirectory: ObjCBool = false
        guard FileManager.default.fileExists(atPath: directory.path, isDirectory: &isDirectory),
              isDirectory.boolValue else {
            throw VectorHarnessError("SecurityVectors directory not found at \(directory.path)")
        }
        return directory
    }

    private func pinnedEntry(_ relativePath: String) throws -> (entry: [String: Any], fileURL: URL) {
        let root = try securityVectorsRoot()
        let pins = try jsonObject(Data(contentsOf: root.appendingPathComponent("PINS.json")))
        let files = try #require(pins["files"] as? [[String: Any]])
        guard let entry = files.first(where: { ($0["path"] as? String) == relativePath }) else {
            throw VectorHarnessError("\(relativePath) is not listed in PINS.json")
        }
        let fileURL = root.appendingPathComponent(relativePath)
        guard FileManager.default.fileExists(atPath: fileURL.path) else {
            throw VectorHarnessError("\(relativePath) is missing")
        }
        return (entry, fileURL)
    }

    private func loadVerifiedVectors(_ relativePath: String) throws -> (entry: [String: Any], data: Data) {
        let (entry, fileURL) = try pinnedEntry(relativePath)
        let expected = try #require(entry["sha256"] as? String)
        guard expected.count == 64 else {
            throw VectorHarnessError("\(relativePath): PINS hash is not SHA-256 hex")
        }
        let data = try Data(contentsOf: fileURL)
        let actual = TestSHA256.hex(data)
        guard actual == expected else {
            throw VectorHarnessError(
                "\(relativePath): SHA-256 mismatch (pinned \(expected), got \(actual))")
        }
        return (entry, data)
    }

    private func vectorGroups(_ data: Data) throws -> [[String: Any]] {
        let doc = try jsonObject(data)
        return try #require(doc["testGroups"] as? [[String: Any]])
    }

    private func jsonObject(_ data: Data) throws -> [String: Any] {
        let object = try JSONSerialization.jsonObject(with: data, options: [])
        guard let dictionary = object as? [String: Any] else {
            throw VectorHarnessError("JSON root is not an object")
        }
        return dictionary
    }

    private func hex(_ value: String) -> String {
        "(crypto/unhex \"\(value)\")"
    }

    private func evalHex(_ vm: VM, _ source: String) -> String? {
        let value = vm.evalSource(source)
        guard !value.isErr else { return nil }
        return (value.obj as? StrObj)?.str
    }

    private func evalBool(_ vm: VM, _ source: String) -> Bool? {
        switch vm.formatVal(vm.evalSource(source)) {
        case "true": return true
        case "false": return false
        default: return nil
        }
    }

    private func evalString(_ vm: VM, _ source: String) -> String? {
        let value = vm.evalSource(source)
        guard !value.isErr else { return nil }
        return (value.obj as? StrObj)?.str
    }

    /// Builds a SubjectPublicKeyInfo PEM for a raw 32-byte Ed25519 public key:
    /// `SEQUENCE { SEQUENCE { OID 1.3.101.112 }, BIT STRING }`.
    private func ed25519PublicPEM(_ rawHex: String) -> String {
        var der: [UInt8] = [
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70,
            0x03, 0x21, 0x00,
        ]
        var index = rawHex.startIndex
        while index < rawHex.endIndex {
            let next = rawHex.index(index, offsetBy: 2)
            if let byte = UInt8(rawHex[index..<next], radix: 16) {
                der.append(byte)
            }
            index = next
        }
        let body = Data(der).base64EncodedString()
        return "-----BEGIN PUBLIC KEY-----\n\(body)\n-----END PUBLIC KEY-----\n"
    }
}

private struct VectorHarnessError: Error, CustomStringConvertible {
    let message: String
    init(_ message: String) { self.message = message }
    var description: String { message }
}

/// Test-only SHA-256 for pin verification. Keeping it here avoids a platform
/// dependency on CryptoKit/OpenSSL (the test target links only PristineCore).
private enum TestSHA256 {
    private static let k: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    static func hex(_ data: Data) -> String {
        var message = [UInt8](data)
        let bitLength = UInt64(message.count) * 8
        message.append(0x80)
        while message.count % 64 != 56 { message.append(0) }
        for shift in stride(from: 56, through: 0, by: -8) {
            message.append(UInt8(truncatingIfNeeded: bitLength >> UInt64(shift)))
        }

        var h: [UInt32] = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
        ]
        var w = [UInt32](repeating: 0, count: 64)
        var offset = 0
        while offset < message.count {
            for i in 0..<16 {
                let j = offset + i * 4
                w[i] = (UInt32(message[j]) << 24)
                    | (UInt32(message[j + 1]) << 16)
                    | (UInt32(message[j + 2]) << 8)
                    | UInt32(message[j + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }

            var a = h[0], b = h[1], c = h[2], d = h[3]
            var e = h[4], f = h[5], g = h[6], hh = h[7]
            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ (~e & g)
                let temp1 = hh &+ s1 &+ ch &+ k[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = s0 &+ maj
                hh = g
                g = f
                f = e
                e = d &+ temp1
                d = c
                c = b
                b = a
                a = temp1 &+ temp2
            }
            h[0] &+= a; h[1] &+= b; h[2] &+= c; h[3] &+= d
            h[4] &+= e; h[5] &+= f; h[6] &+= g; h[7] &+= hh
            offset += 64
        }
        return h.map { String(format: "%08x", $0) }.joined()
    }

    private static func rotr(_ value: UInt32, _ amount: UInt32) -> UInt32 {
        (value >> amount) | (value << (32 - amount))
    }
}
