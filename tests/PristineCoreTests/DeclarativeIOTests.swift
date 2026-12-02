import Foundation
import Testing
@testable import PristineCore

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Declarative I/O ownership tests (REDESIGN_PLAN §11). Descriptor accounting
/// is per-file: `/dev/fd` symlinks are resolved and only descriptors pointing
/// at this test's unique temp file are counted, so a parallel test cannot
/// perturb the assertion.
@Suite("Declarative I/O lifecycle")
struct DeclarativeIOTests {
    private func makeTempDir() throws -> URL {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("pristine-declarative-\(UUID().uuidString)", isDirectory: true)
        try FileManager.default.createDirectory(at: url, withIntermediateDirectories: true)
        return url
    }

    private func write(_ bytes: [UInt8], to url: URL) throws {
        guard FileManager.default.createFile(atPath: url.path, contents: Data(bytes)) else {
            throw CocoaError(.fileWriteUnknown)
        }
    }

    /// Resolves an open descriptor to its path. `/dev/fd` entries are not
    /// symlinks on Darwin, so the kernel path query is used there.
    private func descriptorTarget(_ fd: Int32) -> String? {
        var buffer = [CChar](repeating: 0, count: Int(PATH_MAX) + 1)
        #if canImport(Darwin)
        guard fcntl(fd, F_GETPATH, &buffer) == 0 else { return nil }
        #else
        let count = readlink("/proc/self/fd/\(fd)", &buffer, buffer.count - 1)
        guard count > 0 else { return nil }
        buffer[Int(count)] = 0
        #endif
        let bytes = buffer.prefix { $0 != 0 }.map { UInt8(bitPattern: $0) }
        return String(decoding: bytes, as: UTF8.self)
    }

    /// Counts open descriptors whose target is `url`. Returns -1 when the
    /// platform has no `/dev/fd`, which skips the fd assertions.
    private func descriptorCount(for url: URL) -> Int {
        let canonical = url.resolvingSymlinksInPath().path
        let directory = "/dev/fd"
        guard let entries = try? FileManager.default.contentsOfDirectory(atPath: directory) else {
            return -1
        }
        var count = 0
        for entry in entries {
            guard let fd = Int32(entry), let target = descriptorTarget(fd) else { continue }
            if URL(fileURLWithPath: target).resolvingSymlinksInPath().path == canonical {
                count += 1
            }
        }
        return count
    }

    private func evaluate(_ vm: VM, _ source: String) -> String {
        vm.formatVal(vm.evalSource(source))
    }

    @Test("read returns a UTF-8 string and rejects invalid bytes")
    func readWholeFile() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let text = dir.appendingPathComponent("text.txt")
        try write(Array("alpha\nbeta\n".utf8), to: text)
        let binary = dir.appendingPathComponent("bad.txt")
        try write([0x61, 0xFF, 0x0A], to: binary)

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        #expect(evaluate(vm, "(read \"file://\(text.path)\")") == "\"alpha\nbeta\n\"")
        #expect(evaluate(vm, "(len (read \"file://\(text.path)\"))") == "11u64")
        #expect(evaluate(vm, "(is-err? (read \"file://\(binary.path)\"))") == "true")
        #expect(evaluate(vm, "(is-err? (read \"file://\(dir.path)/missing.txt\"))") == "true")
        #expect(evaluate(vm, "(is-err? (read \"mem://scratch\"))") == "true")
    }

    @Test("read-bytes returns a u8 buffer")
    func readWholeFileBytes() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("bytes.bin")
        try write([0x00, 0x01, 0xFE, 0xFF], to: file)
        let ascii = dir.appendingPathComponent("ascii.bin")
        try write(Array("hi!".utf8), to: ascii)

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        #expect(evaluate(vm, "(len (read-bytes \"file://\(file.path)\"))") == "4u64")
        #expect(evaluate(vm, "(= (u8->str (read-bytes \"file://\(ascii.path)\") 2u64) \"hi\")") == "true")
    }

    @Test("lines handles LF, CRLF, final line, empty file, and blank lines")
    func lineSemantics() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        try write(Array("alpha\nbeta\n".utf8), to: dir.appendingPathComponent("lf.txt"))
        try write(Array("one\r\ntwo\r\n".utf8), to: dir.appendingPathComponent("crlf.txt"))
        try write(Array("a\nb".utf8), to: dir.appendingPathComponent("tail.txt"))
        try write([], to: dir.appendingPathComponent("empty.txt"))
        try write(Array("\n\nx\n".utf8), to: dir.appendingPathComponent("blank.txt"))

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let base = "file://\(dir.path)"
        #expect(evaluate(vm, "(iter/into-array (lines \"\(base)/lf.txt\"))") == "[\"alpha\" \"beta\"]")
        #expect(evaluate(vm, "(iter/into-array (lines \"\(base)/crlf.txt\"))") == "[\"one\" \"two\"]")
        #expect(evaluate(vm, "(iter/into-array (lines \"\(base)/tail.txt\"))") == "[\"a\" \"b\"]")
        #expect(evaluate(vm, "(iter/into-array (lines \"\(base)/empty.txt\"))") == "[]")
        #expect(evaluate(vm, "(iter/into-array (lines \"\(base)/blank.txt\"))") == "[\"\" \"\" \"x\"]")
    }

    @Test("EOF closes the lines descriptor even while the iterator is retained")
    func eofClosesDescriptor() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("eof.txt")
        try write(Array("one\ntwo\n".utf8), to: file)

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let before = descriptorCount(for: file)
        guard before >= 0 else { return }

        #expect(evaluate(vm, "(do (def kept (lines \"file://\(file.path)\")) :ok)") == ":ok")
        #expect(descriptorCount(for: file) == before + 1)
        _ = evaluate(vm, "(def kept-lines (iter/into-array kept))")
        #expect(evaluate(vm, "(len kept-lines)") == "2u64")
        #expect(descriptorCount(for: file) == before)
    }

    @Test("dropping a partially consumed iterator closes its descriptor")
    func earlyDropClosesDescriptor() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("drop.txt")
        try write(Array("one\ntwo\nthree\n".utf8), to: file)

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let before = descriptorCount(for: file)
        guard before >= 0 else { return }

        _ = evaluate(vm, "(def partial (lines \"file://\(file.path)\"))")
        #expect(descriptorCount(for: file) == before + 1)
        #expect(evaluate(vm, "(iter/into-array (iter/take 1u64 partial))") == "[\"one\"]")
        #expect(descriptorCount(for: file) == before + 1)
        _ = evaluate(vm, "(def partial nil)")
        #expect(descriptorCount(for: file) == before)
    }

    @Test("repeated read/read-bytes/lines loops do not grow descriptor count")
    func noDescriptorGrowth() throws {
        let dir = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: dir) }
        let file = dir.appendingPathComponent("soak.txt")
        try write(Array("a\nb\nc\n".utf8), to: file)

        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let before = descriptorCount(for: file)
        guard before >= 0 else { return }
        let source = """
        (defn soak [n]
          (loop [i 0]
            (if (< i n)
              (do (len (read "file://\(file.path)"))
                  (len (read-bytes "file://\(file.path)"))
                  (len (iter/into-array (lines "file://\(file.path)")))
                  (recur (+ i 1)))
              :done)))
        (soak 200u64)
        """
        #expect(evaluate(vm, source) == ":done")
        #expect(descriptorCount(for: file) == before)
    }

    @Test("safe mode applies read roots, symlink denial, and the byte cap")
    func safeModePolicy() throws {
        let parent = try makeTempDir()
        defer { try? FileManager.default.removeItem(at: parent) }
        let allowed = parent.appendingPathComponent("allowed", isDirectory: true)
        let outside = parent.appendingPathComponent("outside", isDirectory: true)
        try FileManager.default.createDirectory(at: allowed, withIntermediateDirectories: true)
        try FileManager.default.createDirectory(at: outside, withIntermediateDirectories: true)
        let insideSmall = allowed.appendingPathComponent("small.txt")
        try write(Array("abc".utf8), to: insideSmall)
        let insideLarge = allowed.appendingPathComponent("large.txt")
        try write(Array("hello world".utf8), to: insideLarge)
        let outsideFile = outside.appendingPathComponent("secret.txt")
        try write(Array("secret".utf8), to: outsideFile)
        let escape = allowed.appendingPathComponent("escape.txt")
        try FileManager.default.createSymbolicLink(at: escape, withDestinationURL: outsideFile)

        let root = SecurityPolicy.canonicalRoot(allowed.path) ?? allowed.path
        let policy = SecurityPolicy(safe: true, readRoots: [root], maxStreamReadBytes: 4)
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        vm.policy = policy

        #expect(evaluate(vm, "(is-err? (read \"file://\(insideSmall.path)\"))") == "false")
        #expect(evaluate(vm, "(is-err? (read \"file://\(outsideFile.path)\"))") == "true")
        #expect(evaluate(vm, "(is-err? (lines \"file://\(escape.path)\"))") == "true")

        // Safe mode only reads regular files: a FIFO inside an allowed root is
        // rejected instead of blocking the reactor in open(2)/read(2).
        let fifo = allowed.appendingPathComponent("pipe")
        if mkfifo(fifo.path, 0o600) == 0 {
            #expect(evaluate(vm, "(is-err? (read \"file://\(fifo.path)\"))") == "true")
            #expect(evaluate(vm, "(is-err? (read-bytes \"file://\(fifo.path)\"))") == "true")
            #expect(evaluate(vm, "(is-err? (lines \"file://\(fifo.path)\"))") == "true")
        }
        // The explicit limit can only lower the policy cap: an 11-byte file is
        // rejected even with {:limit 100} because the safe cap is 4 bytes.
        #expect(evaluate(vm, "(is-err? (read \"file://\(insideLarge.path)\" {:limit 100}))") == "true")
        #expect(evaluate(vm, "(is-err? (read \"file://\(insideLarge.path)\" {:limit 2}))") == "true")
        #expect(evaluate(vm, "(is-err? (lines \"file://\(insideLarge.path)\" {:limit 100}))") == "true")
        #expect(evaluate(vm, "(is-err? (connect \"tcp://127.0.0.1:9\"))") == "true")
    }

    @Test("connect rejects unknown schemes and tcp option maps")
    func connectValidation() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        #expect(evaluate(vm, "(is-err? (connect \"http://example.com\"))") == "true")
        #expect(evaluate(vm, "(is-err? (connect \"tcp://127.0.0.1:9\" {:limit 1}))") == "true")
    }
}
