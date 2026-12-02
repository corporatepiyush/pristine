//
//  DeclarativeIO.swift
//  Pristine
//
//  Declarative resource acquisition for REDESIGN_PLAN §11. The runtime owns
//  the descriptor for `read`, `read-bytes`, and `lines`; callers receive
//  values, not handles. `connect` returns a stream whose lifetime is the
//  value's lifetime (or the enclosing `with`). The imperative
//  `sys.io/open`/`sys.io/close`, `net/accept`, and `tls/connect` surface is
//  unchanged and remains the trusted escape hatch.
//
//  Ownership rules implemented here:
//  - `read`/`read-bytes` open, consume, and close on every path (including
//    policy, stat, limit, and read errors) before returning.
//  - `lines` wraps its descriptor in a `StreamObj` held by a line source that
//    is retained by the returned iterator's `CFuncBox`. EOF and errors close
//    the descriptor immediately; dropping the iterator releases the source
//    and `StreamObj.deinit` closes the descriptor if it is still open.
//  - `connect` performs no extra retention: the returned stream is the value
//    the caller keeps, so `with` or ARC release closes it.
//

import Foundation

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

// MARK: - Options

/// Positive integer conversion used by `{:limit N}`. Zero and negatives are
/// rejected so a limit always means "at most N bytes".
private func declarativePositiveInt(_ value: Val) -> Int? {
    if value.isUnsignedInt {
        let raw = value.asU64
        guard raw > 0, raw <= UInt64(Int.max) else { return nil }
        return Int(raw)
    }
    if value.isSignedInt {
        let raw = value.asI64
        guard raw > 0, Int64(Int.max) >= raw else { return nil }
        return Int(raw)
    }
    return nil
}

/// Parses the optional `{:limit N}` map shared by `read`, `read-bytes`, and
/// `lines`. Unknown keys are rejected so typos do not silently change policy.
private func declarativeReadOptions(_ vm: VM, _ value: Val?) -> (limit: Int?, error: Val?) {
    guard let value, value.tag != .nilVal else { return (nil, nil) }
    guard let map = value.obj as? MapObj else { // scan:allow DOD04,DOD07 cold connect option parsing; one cast
        return (nil, vm.makeErr("invalid-option", "options must be a map"))
    }
    let limitKey = vm.intern("limit")
    var limit: Int?
    for entry in map.pairs {
        guard entry.key.tag == .kw else {
            return (nil, vm.makeErr("invalid-option", "option keys must be keywords"))
        }
        if entry.key.aux == limitKey {
            guard let parsed = declarativePositiveInt(entry.value) else {
                return (nil, vm.makeErr("invalid-option", ":limit must be a positive integer"))
            }
            limit = parsed
        } else {
            return (nil, vm.makeErr("invalid-option", "unknown option :\(vm.symName(entry.key.aux))")) // scan:allow DOD06 invalid-option error path; at most one entry
        }
    }
    return (limit, nil)
}

/// 0 means unbounded (trusted default). Safe mode always returns a positive
/// cap; an explicit limit can only lower it, never raise it.
private func declarativeByteLimit(_ policy: SecurityPolicy, _ explicit: Int?) -> Int {
    if policy.safe {
        guard let explicit else { return policy.maxStreamReadBytes }
        return min(explicit, policy.maxStreamReadBytes)
    }
    return explicit ?? 0
}

// MARK: - Opening files

private struct DeclarativeFileHandle {
    let fd: Int32
    let size: Int
}

/// Resolves a `file://` URI through the active policy. In trusted mode the
/// path is used as given; in safe mode `checkFile` canonicalizes it and
/// applies the `--allow-read` roots.
private func declarativeFilePath(_ vm: VM, _ uri: String) -> (path: String?, error: Val?) {
    guard uri.hasPrefix("file://") else {
        return (nil, vm.makeErr("unsupported-scheme", "expected file:// URI: \(uri)"))
    }
    let raw = String(uri.dropFirst(7))
    guard !raw.isEmpty else {
        return (nil, vm.makeErr("invalid-uri", "empty file:// path"))
    }
    guard !raw.utf8.contains(0) else {
        return (nil, vm.makeErr("invalid-uri", "file:// path contains NUL"))
    }
    let (checked, deny) = vm.policy.checkFile(raw, needRead: true, needWrite: false)
    if let deny { return (nil, vm.makeErr("policy-denied", deny)) }
    guard let path = checked else {
        return (nil, vm.makeErr("policy-denied", "path denied"))
    }
    return (path, nil)
}

/// Opens a regular file for reading and applies the size policy. The caller
/// owns the descriptor on success; every failure path closes it here.
private func declarativeOpenReadOnly(_ vm: VM, _ path: String) -> (DeclarativeFileHandle?, Val?) {
    var flags: Int32 = O_RDONLY
    // O_NONBLOCK is always set: the declarative surface only accepts regular
    // files, and a FIFO/device must not block open(2) before fstat can reject
    // it. Regular-file reads are unaffected by the flag. O_NOFOLLOW closes
    // the final-component symlink gap in safe mode.
    flags |= O_NONBLOCK
    if vm.policy.safe { flags |= O_NOFOLLOW }
    let fd = path.withCString { open($0, flags, 0) }
    guard fd >= 0 else {
        return (nil, vm.makeErr("open-file", swiftString(cString: strerror(errno))))
    }
    var info = stat()
    guard fstat(fd, &info) == 0 else {
        let message = swiftString(cString: strerror(errno))
        close(fd)
        return (nil, vm.makeErr("io-stat", message))
    }
    // 0170000 is S_IFMT, 0040000 is S_IFDIR, and 0100000 is S_IFREG; the C
    // macros are not imported portably into Swift, so the octal values are
    // stated directly.
    let fileType = info.st_mode & mode_t(0o170000)
    if fileType == mode_t(0o040000) {
        close(fd)
        return (nil, vm.makeErr("io-read", "is a directory"))
    }
    // Whole-file/line input is defined over regular files in every mode.
    // FIFOs and devices stay available through the explicit `sys.io/open`
    // escape hatch, which does not claim whole-file semantics.
    if fileType != mode_t(0o100000) {
        close(fd)
        return (nil, vm.makeErr("io-read", "not a regular file"))
    }
    if vm.policy.safe && info.st_size > off_t(vm.policy.maxFileBytes) {
        close(fd)
        return (nil, vm.makeErr("policy-denied", "file exceeds safe-mode size limit"))
    }
    let size = info.st_size > 0 ? Int(min(info.st_size, off_t(Int.max))) : 0
    return (DeclarativeFileHandle(fd: fd, size: size), nil)
}

// MARK: - Whole-file reads

/// Reads the descriptor to EOF. `limit == 0` is unbounded. The descriptor is
/// not owned here; the caller closes it.
private func declarativeReadAll(_ vm: VM, _ handle: DeclarativeFileHandle,
                                _ limit: Int) -> ([UInt8]?, Val?) {
    if limit > 0 && handle.size > limit {
        return (nil, vm.makeErr("limit-exceeded", "file exceeds \(limit)-byte limit"))
    }
    var out: [UInt8] = []
    out.reserveCapacity(limit > 0 ? min(handle.size, limit) : handle.size)
    var chunk = [UInt8](repeating: 0, count: 64 * 1024)
    var total = 0
    var failure: Val?
    var eof = false
    while !eof {
        let readCount = chunk.withUnsafeMutableBytes { raw -> Int in // scan:allow DOD21 one unsafe view per read(2); cold whole-file I/O
            guard let base = raw.baseAddress else { return 0 }
            return read(handle.fd, base, raw.count)
        }
        if readCount < 0 {
            if errno == EINTR { continue }
            failure = vm.makeErr("io-read", swiftString(cString: strerror(errno)))
            break
        }
        if readCount == 0 {
            eof = true
            break
        }
        if limit > 0 && total + readCount > limit {
            failure = vm.makeErr("limit-exceeded", "file exceeds \(limit)-byte limit")
            break
        }
        out.append(contentsOf: chunk[0..<readCount])
        total += readCount
    }
    if let failure { return (nil, failure) }
    return (out, nil)
}

/// Opens, reads, and closes a file. Every path closes the descriptor.
private func declarativeReadFile(_ vm: VM, _ path: String, _ limit: Int) -> ([UInt8]?, Val?) {
    let (handle, openError) = declarativeOpenReadOnly(vm, path)
    if let openError { return (nil, openError) }
    guard let handle else { return (nil, vm.makeErr("io-read", "file unavailable")) }
    defer { close(handle.fd) }
    return declarativeReadAll(vm, handle, limit)
}

// MARK: - Lazy lines

/// Incremental line reader that owns its `StreamObj`. Lines are UTF-8 strings;
/// a `\r\n` pair loses the `\r`, a final line without a newline is returned,
/// and an empty file produces no items. The source closes the stream at EOF,
/// on a read error, and on an invalid UTF-8 line; retaining the source is the
/// only thing that keeps the descriptor open.
private final class LineSource {
    private let stream: StreamObj
    private let limit: Int
    private var buffer: [UInt8] = []
    private var start = 0
    private var offset: UInt64 = 0
    private var eof = false
    private var finished = false
    private var readBuf: [UInt8]
    private static let chunkSize = 64 * 1024

    init(stream: StreamObj, limit: Int) {
        self.stream = stream
        self.limit = limit
        self.readBuf = [UInt8](repeating: 0, count: LineSource.chunkSize)
        buffer.reserveCapacity(LineSource.chunkSize)
    }

    func next(_ vm: VM) -> Val {
        if finished { return .kw(vm.kwIterDone) }
        while !finished {
            if let line = takeLine() {
                return emit(line, vm)
            }
            if eof {
                finished = true
                stream.closeSafely()
                guard let tail = takeRemainder() else { return .kw(vm.kwIterDone) }
                return emit(tail, vm)
            }
            let (count, readError) = fill(vm)
            if let readError {
                finished = true
                stream.closeSafely()
                return readError
            }
            if count == 0 { eof = true }
        }
        return .kw(vm.kwIterDone)
    }

    /// Extracts a complete `\n`-terminated line without its terminator. A
    /// preceding `\r` is dropped only as part of the CRLF pair.
    private func takeLine() -> [UInt8]? {
        guard start < buffer.count,
              let newline = buffer[start...].firstIndex(of: 0x0A) else { return nil }
        var end = newline
        if end > start && buffer[end - 1] == 0x0D { end -= 1 }
        let line = Array(buffer[start..<end])
        start = newline + 1
        compact()
        return line
    }

    /// Returns the unterminated final line, if the file did not end in `\n`.
    private func takeRemainder() -> [UInt8]? {
        guard start < buffer.count else { return nil }
        let tail = Array(buffer[start..<buffer.count])
        start = buffer.count
        return tail
    }

    private func compact() {
        if start > 4 * LineSource.chunkSize {
            buffer.removeFirst(start)
            start = 0
        }
    }

    /// Appends up to one chunk. A growing file that passes `limit` yields the
    /// error instead of silently truncating; regular files are rejected at
    /// open time using their stat size.
    private func fill(_ vm: VM) -> (Int, Val?) {
        var count: Int
        repeat {
            count = readBuf.withUnsafeMutableBytes { raw -> Int in // scan:allow DOD21 one unsafe view per pread(2); cold line-reader I/O
                guard let base = raw.baseAddress else { return 0 }
                return pread(stream.fd, base, raw.count, off_t(offset))
            }
        } while count < 0 && errno == EINTR
        if count < 0 {
            return (0, vm.makeErr("io-read", swiftString(cString: strerror(errno))))
        }
        if count == 0 { return (0, nil) }
        if limit > 0 && offset + UInt64(count) > UInt64(limit) {
            return (0, vm.makeErr("limit-exceeded", "file exceeds \(limit)-byte limit")) // scan:allow DOD06 limit error path only
        }
        offset += UInt64(count)
        buffer.append(contentsOf: readBuf[0..<count])
        return (count, nil)
    }

    /// Emits one line. A UTF-8 error is yielded as a single error value and
    /// ends the iterator; the descriptor is closed before the value escapes.
    private func emit(_ bytes: [UInt8], _ vm: VM) -> Val {
        if let text = String(bytes: bytes, encoding: .utf8) { // scan:allow DOD03 one String per emitted line is the output value
            return .obj(StrObj(text)) // scan:allow DOD04 one StrObj per emitted line is the output value
        }
        finished = true
        stream.closeSafely()
        return vm.makeErr("invalid-utf8", "line is not valid UTF-8")
    }
}

// MARK: - Builtins

/// Calls a registered global builtin. Used by `connect` so `tls/connect` and
/// `sys.io/open` stay the single implementations of their policies. The
/// callee may yield; that status is returned unchanged and the VM parks the
/// current task.
private func declarativeCallBuiltin(_ task: VMTask, _ name: String,
                                    _ argv: [Val]) -> (VMStatus, Val) {
    let vm = task.vm
    vm.ensureLazyModule(for: name)
    let index = Int(vm.intern(name)) // scan:allow DOD22 connect is a cold connection path; name is builtin API
    guard index < vm.globalSlots.count, vm.globalBound[index],
          let box = vm.globalSlots[index].obj as? CFuncBox else { // scan:allow DOD04,DOD07 cold connect dispatch; one cast
        return (.done, vm.makeErr("missing-builtin", name))
    }
    return argv.withUnsafeBufferPointer { box.fn(task, argv.count, $0) }
}

/// `:sni` is accepted as an alias for the TLS builtin's `:server-name` option.
/// This keeps the declarative endpoint option map independent of the handle
/// API's spelling without touching the TLS parser.
private func declarativeTLSConnectOptions(_ vm: VM, _ value: Val) -> (Val?, String?) {
    guard let map = value.obj as? MapObj else { // scan:allow DOD04,DOD07 cold connect option parsing; one cast
        return (nil, "connect options must be a map")
    }
    let sniKey = Val.kw(vm.intern("sni")) // scan:allow DOD22 cold connect option parsing; two fixed symbols
    let serverNameKey = Val.kw(vm.intern("server-name")) // scan:allow DOD22 cold connect option parsing; two fixed symbols
    guard map.get(sniKey) != nil else { return (value, nil) }
    if map.get(serverNameKey) != nil {
        return (nil, ":sni and :server-name are mutually exclusive")
    }
    var pairs: [(key: Val, value: Val)] = []
    pairs.reserveCapacity(map.count)
    for entry in map.pairs {
        pairs.append((key: entry.key == sniKey ? serverNameKey : entry.key, value: entry.value))
    }
    return (.obj(MapObj(uniquePairs: pairs)), nil)
}

extension VM {
    /// Registers the declarative surface at VM construction. These are core
    /// language names, not a lazily loaded feature namespace.
    func registerDeclarativeIOBuiltins() {
        registerModule(namespace: "", [
            ("read", { task, argc, argv in
                let (bytes, error) = self.declarativeLoadFile(task.vm, argc, argv, "read")
                if let error { return (.done, error) }
                guard let bytes else { return (.done, task.vm.makeErr("io-read", "file unavailable")) }
                guard let text = String(bytes: bytes, encoding: .utf8) else {
                    return (.done, task.vm.makeErr("invalid-utf8", "file is not valid UTF-8"))
                }
                return (.done, .obj(StrObj(text)))
            }),

            ("read-bytes", { task, argc, argv in
                let (bytes, error) = self.declarativeLoadFile(task.vm, argc, argv, "read-bytes")
                if let error { return (.done, error) }
                guard let bytes else { return (.done, task.vm.makeErr("io-read", "file unavailable")) }
                let buf = ByteBufObj(elemType: .u8, count: bytes.count)
                bytes.withUnsafeBytes { raw in
                    guard let base = raw.baseAddress, !bytes.isEmpty else { return }
                    buf.ptr.copyMemory(from: base, byteCount: bytes.count)
                }
                return (.done, .obj(buf))
            }),

            ("lines", { task, argc, argv in
                self.declarativeLines(task, argc, argv)
            }),

            ("connect", { task, argc, argv in
                self.declarativeConnect(task, argc, argv)
            })
        ])
    }

    private func declarativeLoadFile(_ vm: VM, _ argc: Int,
                                     _ argv: UnsafeBufferPointer<Val>,
                                     _ name: String) -> ([UInt8]?, Val?) {
        guard (argc == 1 || argc == 2), let uri = argv[0].obj as? StrObj else {
            return (nil, vm.makeErr("type-error", "\(name) expects (file://uri [, options])"))
        }
        let (explicit, optionError) = declarativeReadOptions(vm, argc == 2 ? argv[1] : nil)
        if let optionError { return (nil, optionError) }
        let (path, pathError) = declarativeFilePath(vm, uri.str)
        if let pathError { return (nil, pathError) }
        guard let path else { return (nil, vm.makeErr("invalid-uri", "file path unavailable")) }
        let limit = declarativeByteLimit(vm.policy, explicit)
        return declarativeReadFile(vm, path, limit)
    }

    private func declarativeLines(_ task: VMTask, _ argc: Int,
                                  _ argv: UnsafeBufferPointer<Val>) -> (VMStatus, Val) {
        let vm = task.vm
        guard (argc == 1 || argc == 2), let uri = argv[0].obj as? StrObj else {
            return (.done, vm.makeErr("type-error", "lines expects (file://uri [, options])"))
        }
        let (explicit, optionError) = declarativeReadOptions(vm, argc == 2 ? argv[1] : nil)
        if let optionError { return (.done, optionError) }
        let (path, pathError) = declarativeFilePath(vm, uri.str)
        if let pathError { return (.done, pathError) }
        guard let path else { return (.done, vm.makeErr("invalid-uri", "file path unavailable")) }
        let limit = declarativeByteLimit(vm.policy, explicit)
        let (handle, openError) = declarativeOpenReadOnly(vm, path)
        if let openError { return (.done, openError) }
        guard let handle else { return (.done, vm.makeErr("io-read", "file unavailable")) }
        if limit > 0 && handle.size > limit {
            close(handle.fd)
            return (.done, vm.makeErr("limit-exceeded", "file exceeds \(limit)-byte limit"))
        }
        // The iterator owns the stream through the source captured by fnBox.
        // It is deliberately not cycle-tracked: it cannot form a container
        // cycle, so the collector never needs to clear it.
        let stream = StreamObj(kind: .file, fd: handle.fd,
                               caps: [.readable, .isFile, .seekable, .zeroCopy],
                               reactor: task.reactor)
        let source = LineSource(stream: stream, limit: limit)
        let iterator = IterObj(kind: .fnSource)
        iterator.fnBox = CFuncBox { _, _, _ in (.done, source.next(vm)) }
        return (.done, .obj(iterator))
    }

    private func declarativeConnect(_ task: VMTask, _ argc: Int,
                                    _ argv: UnsafeBufferPointer<Val>) -> (VMStatus, Val) {
        let vm = task.vm
        guard (argc == 1 || argc == 2), let uri = argv[0].obj as? StrObj else {
            return (.done, vm.makeErr("type-error", "connect expects (uri:str [, options:map])"))
        }
        if uri.str.hasPrefix("tls://") {
            var args: [Val] = [argv[0]]
            if argc == 2 && argv[1].tag != .nilVal {
                let (options, optionError) = declarativeTLSConnectOptions(vm, argv[1])
                guard let options else {
                    return (.done, vm.makeErr("invalid-option", optionError ?? "invalid options"))
                }
                args.append(options)
            }
            return declarativeCallBuiltin(task, "tls/connect", args)
        }
        if uri.str.hasPrefix("tcp://") {
            // Plain TCP options are parsed and applied by `sys.io/open`, so
            // there is exactly one implementation of the deadline policy.
            // `{}` and `nil` both mean "no options".
            if argc == 2, argv[1].tag != .nilVal {
                guard argv[1].obj is MapObj else {
                    return (.done, vm.makeErr("invalid-option", "connect options must be a map"))
                }
                return declarativeCallBuiltin(task, "sys.io/open",
                                              [argv[0], .u32(3), argv[1]])
            }
            return declarativeCallBuiltin(task, "sys.io/open", [argv[0], .u32(3)])
        }
        return (.done, vm.makeErr("invalid-uri", "connect expects tcp:// or tls://: \(uri.str)"))
    }
}
