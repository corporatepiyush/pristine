/*
 * ============================================================================
 * PRISTINE (Swift 6.4 Native Pure-ARC) — Register-VM LISP, C FFI & Async Reactor
 * ============================================================================
 * Build & Run:
 *   macOS (kqueue): swiftc -O -parse-as-library -swift-version 6 lisp.swift -o pristine && ./pristine
 *   Linux (epoll):  swiftc -O -parse-as-library -swift-version 6 -I linux/CLinuxExtras lisp.swift -o pristine && ./pristine
 *
 *   The Linux build needs the in-tree C shim (linux/CLinuxExtras) because
 *   Swift's Glibc modulemap omits <sys/epoll.h>, <sys/eventfd.h> and
 *   <sys/sendfile.h>. The provided Dockerfile.linux bakes the shim into the
 *   image so the shorter `swiftc -O -parse-as-library ...` command also works.
 *
 * Performance work in this revision:
 *   - Manually managed register file + frame stack; dispatch loop keeps
 *     pc/base/instruction pointers in locals and indexes raw memory.
 *   - callGlobal/tailCallGlobal fused global call opcodes (async-safe tail
 *     calls drop the caller frame before invoking a native function).
 *   - Fused compare+branch opcodes; recur assignments scheduled directly into
 *     loop registers (no temporary move dance for the common case).
 *   - Scalar fast paths read tag/bits through UnsafeMutablePointer instead of
 *     copying 24-byte Val values (removes ARC traffic from integer loops).
 *   - Table-driven CRC32; open-addressing ValSet; memoized graph traversals.
 *   - Compiler uses cached symbol IDs/static op tables instead of per-call
 *     string dictionaries; constant pool preserves exact scalar tags.
 *   - Linux portability: CLinuxExtras, conditional pthread signatures,
 *     fflush(nil), write(2) for stderr.
 *
 * CLI Modes:
 *   ./pristine                  Run full 8-part verification & benchmark suite
 *   ./pristine script.lisp      Execute a Lisp source file
 *   ./pristine -e "(+ 1 2)"     Evaluate an expression and print result
 *   ./pristine --repl           Start interactive REPL
 *
 * Why Swift 6.4 Gives Us Pure ARC for Free:
 *   1. Native Swift ARC on Every Heap Object:
 *      - All heap objects (StrObj, ArrayObj, ByteBufObj, MapObj, SetObj,
 *        TreeObj, GraphObj, StructObj, ClosureObj, StreamObj, IterObj) are
 *        Swift `final class` instances. Swift's compiler & runtime manage
 *        reference counts automatically with zero manual retain/release calls.
 *   2. Deterministic `deinit` Resource Disposal:
 *      - File descriptors & sockets in `StreamObj`, C-ABI raw buffers in
 *        `StructObj`, and root buffers in `ByteBufObj` clean up deterministically
 *        the instant their reference count reaches zero.
 *   3. Built-in Zeroing Weak References (`weak` / `deref`):
 *      - `WeakRefObj` wraps a native Swift `weak var target: AnyObject?`,
 *        automatically zeroing to `nil` when the referent is deallocated.
 *   4. Cycle-Free Recursive Closures (`OP_SELF`) & Indexed Graphs:
 *      - Named lambdas `(fn self-fn [x] ...)` resolve self-calls via `OP_SELF`
 *        instead of capturing themselves in `upvalues`, and `GraphObj` uses
 *        integer vertex indices (`UInt32`) rather than cyclic object references.
 * ============================================================================
 */

#if canImport(Darwin)
import Darwin
typealias KEvent = kevent
#elseif canImport(Glibc)
import Glibc
// Swift's Linux `Glibc` modulemap omits <sys/epoll.h>, <sys/eventfd.h> and
// <sys/sendfile.h>; this in-tree C shim re-exports them (build with
// `-I linux/CLinuxExtras`, or rely on the image's /usr/local/include copy).
// See linux/CLinuxExtras/include/shim.h.
import CLinuxExtras
#elseif canImport(Musl)
import Musl
#else
#error("Unsupported OS: requires Darwin (kqueue) or Glibc/Musl (epoll)")
#endif
import COpenSSL

@inline(__always)
func swiftString(cString ptr: UnsafePointer<CChar>) -> String {
    let len = strlen(ptr)
    let raw = UnsafeRawBufferPointer(start: ptr, count: len)
    return String(decoding: raw, as: UTF8.self)
}

// Portable stderr writer for debug/opt-in diagnostics. Glibc's `stderr` is a
// mutable global FILE* that Swift 6 rejects in escaping closure contexts.
@inline(__always)
private func fputsStderr(_ s: String) {
    #if canImport(Darwin)
    fputs(s, stderr)
    #else
    s.withCString { _ = write(2, $0, strlen($0)) }
    #endif
}

/// Open a dynamic library only when the VM policy permits FFI. The gate lives
/// here so every dlopen call site is one short, auditable step.
private func dlopenChecked(_ path: String?, _ vm: VM) -> UnsafeMutableRawPointer? { // scan:allow dlopen caller appends every handle to vm.dlHandles; VM.deinit closes it
    guard !(vm.policy.safe && !vm.policy.allowFFI) else { return nil }
    if let path {
        return path.withCString { dlopen($0, RTLD_LAZY | RTLD_LOCAL) } // scan:allow dlopen caller appends the handle to vm.dlHandles; VM.deinit closes it
    }
    return dlopen(nil, RTLD_LAZY | RTLD_LOCAL) // scan:allow dlopen caller appends the handle to vm.dlHandles; VM.deinit closes it
}

/* ============================================================================
 * 1. CROSS-PLATFORM SYNCHRONIZATION & THREAD HELPERS
 * ============================================================================ */

// SAFETY: the mutex is only accessed through the lock/unlock/withLock
// methods. Sharing the handle is the point of the wrapper.
final class PosixLock: @unchecked Sendable { // scan:allow concurrency-escape mutex wrapper; access is only via lock/unlock
    fileprivate var mtx = pthread_mutex_t()

    init() {
        pthread_mutex_init(&mtx, nil)
    }

    deinit {
        pthread_mutex_destroy(&mtx)
    }

    @inline(__always)
    func lock() {
        pthread_mutex_lock(&mtx)
    }

    @inline(__always)
    func unlock() {
        pthread_mutex_unlock(&mtx)
    }

    @inline(__always)
    func withLock<T>(_ body: () throws -> T) rethrows -> T {
        pthread_mutex_lock(&mtx)
        defer { pthread_mutex_unlock(&mtx) }
        return try body()
    }
}

private final class ThreadBox {
    let body: () -> Void
    init(_ body: @escaping () -> Void) {
        self.body = body
    }
}

// PORTABILITY: Darwin's pthread_create expects a non-optional
// `(UnsafeMutableRawPointer) -> UnsafeMutableRawPointer?` callback, while
// Glibc's expects `(UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer?`.
#if canImport(Darwin)
private func pthreadEntry(_ raw: UnsafeMutableRawPointer) -> UnsafeMutableRawPointer? {
    // SAFETY: spawnBackgroundThread passes a retained ThreadBox and transfers
    // that retain here; takeRetainedValue balances it exactly once.
    let box = Unmanaged<ThreadBox>.fromOpaque(raw).takeRetainedValue()
    box.body()
    return nil
}
#else
private func pthreadEntry(_ raw: UnsafeMutableRawPointer?) -> UnsafeMutableRawPointer? {
    guard let raw else { return nil }
    // SAFETY: see the Darwin overload; the retained ThreadBox is consumed once.
    let box = Unmanaged<ThreadBox>.fromOpaque(raw).takeRetainedValue()
    box.body()
    return nil
}
#endif

private func spawnBackgroundThread(_ body: @escaping () -> Void) {
    let raw = Unmanaged.passRetained(ThreadBox(body)).toOpaque() // scan:allow unsafe-cast retained ThreadBox handoff to pthreadEntry
    #if canImport(Darwin)
    var tid: pthread_t?
    #else
    // PORTABILITY: Glibc's pthread_t is a non-optional UInt.
    var tid = pthread_t()
    #endif
    let rc = pthread_create(&tid, nil, pthreadEntry, raw)
    #if canImport(Darwin)
    if rc == 0, let tid {
        pthread_detach(tid)
    }
    #else
    if rc == 0 {
        pthread_detach(tid)
    }
    #endif
}

@inline(__always)
func monotonicNowMs() -> UInt64 {
    var ts = timespec()
    #if canImport(Darwin)
    clock_gettime(CLOCK_MONOTONIC, &ts)
    #else
    clock_gettime(CLOCK_MONOTONIC, &ts)
    #endif
    return UInt64(ts.tv_sec) &* 1000 &+ UInt64(ts.tv_nsec) / 1_000_000
}

/// Converts a relative millisecond timeout into an absolute monotonic
/// deadline for `PendingIo.deadlineMs`. Zero means "no deadline". The
/// addition saturates so an absurd user-supplied value cannot trap.
@inline(__always)
func deadlineFromNowMs(_ ms: UInt64) -> UInt64 {
    guard ms > 0 else { return 0 }
    let now = monotonicNowMs()
    return ms > UInt64.max - now ? UInt64.max : now + ms
}

func setNonBlocking(_ fd: Int32) {
    let flags = fcntl(fd, F_GETFL, 0)
    if flags >= 0 {
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
    }
}

/* ============================================================================
 * 2. TAGGED VALUE REPRESENTATION & GO/C/ZIG NUMERIC SEMANTICS
 * ============================================================================ */

enum ValTag: UInt8 {
    case nilVal = 0
    case bool
    case i8
    case i16
    case i32
    case i64
    case u8
    case u16
    case u32
    case u64
    case f32
    case f64
    case ptr      // Unmanaged raw C pointer
    case obj      // Swift ARC-managed heap object
    case cfunc    // Direct Swift/C module function
    case sym      // Interned symbol ID (stored in aux)
    case kw       // Interned keyword ID (stored in aux)
}

enum ValFlags {
    static let err: UInt8 = 1 << 0
    static let closure: UInt8 = 1 << 1
    static let ffi: UInt8 = 1 << 2
}

enum VMStatus {
    case done
    case yielded
    case err
}

typealias LispCFn = (_ task: VMTask, _ argc: Int, _ argv: UnsafeBufferPointer<Val>) -> (VMStatus, Val)

/// CRC-32 (IEEE 802.3, reflected polynomial 0xEDB88320) lookup table.
/// One table lookup per byte instead of eight bitwise iterations.
private let crc32Table: [UInt32] = {
    var t = [UInt32](repeating: 0, count: 256)
    for i in 0..<256 {
        var c = UInt32(i)
        for _ in 0..<8 {
            c = (c >> 1) ^ (0xEDB8_8320 & (0 &- (c & 1)))
        }
        t[i] = c
    }
    return t
}()

final class CFuncBox {
    let fn: LispCFn
    init(_ fn: @escaping LispCFn) {
        self.fn = fn
    }
}

// SAFETY: Val is a value type. Its AnyObject payload is either immutable or
// owned by the single VM/reactor thread; the disk queue synchronizes publication.
extension Val: @unchecked Sendable {} // scan:allow concurrency-escape value type owned by one VM/reactor; disk queue synchronizes

struct Val: Hashable {
    var tag: ValTag
    var flags: UInt8
    var aux: UInt32
    var bits: UInt64
    var obj: AnyObject?

    init(tag: ValTag = .nilVal, flags: UInt8 = 0, aux: UInt32 = 0, bits: UInt64 = 0, obj: AnyObject? = nil) {
        self.tag = tag
        self.flags = flags
        self.aux = aux
        self.bits = bits
        self.obj = obj
    }

    static let `nil` = Val(tag: .nilVal)

    @inline(__always) static func bool(_ b: Bool) -> Val { Val(tag: .bool, bits: b ? 1 : 0) }
    @inline(__always) static func i8(_ x: Int8) -> Val { Val(tag: .i8, bits: UInt64(bitPattern: Int64(x))) }
    @inline(__always) static func i16(_ x: Int16) -> Val { Val(tag: .i16, bits: UInt64(bitPattern: Int64(x))) }
    @inline(__always) static func i32(_ x: Int32) -> Val { Val(tag: .i32, bits: UInt64(bitPattern: Int64(x))) }
    @inline(__always) static func i64(_ x: Int64) -> Val { Val(tag: .i64, bits: UInt64(bitPattern: x)) }

    @inline(__always) static func u8(_ x: UInt8) -> Val { Val(tag: .u8, bits: UInt64(x)) }
    @inline(__always) static func u16(_ x: UInt16) -> Val { Val(tag: .u16, bits: UInt64(x)) }
    @inline(__always) static func u32(_ x: UInt32) -> Val { Val(tag: .u32, bits: UInt64(x)) }
    @inline(__always) static func u64(_ x: UInt64) -> Val { Val(tag: .u64, bits: x) }

    @inline(__always) static func f32(_ x: Float) -> Val { Val(tag: .f32, bits: Double(x).bitPattern) }
    @inline(__always) static func f64(_ x: Double) -> Val { Val(tag: .f64, bits: x.bitPattern) }

    @inline(__always) static func ptr(_ p: UnsafeMutableRawPointer?) -> Val {
        Val(tag: .ptr, bits: UInt64(UInt(bitPattern: p)))
    }
    @inline(__always) static func obj(_ o: AnyObject) -> Val {
        Val(tag: .obj, obj: o)
    }
    @inline(__always) static func closureVal(_ c: ClosureObj) -> Val {
        Val(tag: .obj, flags: ValFlags.closure, obj: c)
    }
    @inline(__always) static func ffiVal(_ f: CFfiObj) -> Val {
        Val(tag: .obj, flags: ValFlags.ffi, obj: f)
    }
    @inline(__always) static func cfunc(_ fn: @escaping LispCFn) -> Val {
        Val(tag: .cfunc, obj: CFuncBox(fn))
    }
    @inline(__always) static func sym(_ id: UInt32) -> Val {
        Val(tag: .sym, aux: id)
    }
    @inline(__always) static func kw(_ id: UInt32) -> Val {
        Val(tag: .kw, aux: id)
    }

    @inline(__always) var isErr: Bool { (flags & ValFlags.err) != 0 }
    @inline(__always) var isSignedInt: Bool { tag.rawValue >= ValTag.i8.rawValue && tag.rawValue <= ValTag.i64.rawValue }
    @inline(__always) var isUnsignedInt: Bool { tag.rawValue >= ValTag.u8.rawValue && tag.rawValue <= ValTag.u64.rawValue }
    @inline(__always) var isInt: Bool { isSignedInt || isUnsignedInt }
    @inline(__always) var isFloat: Bool { tag == .f32 || tag == .f64 }
    @inline(__always) var isNumber: Bool { isInt || isFloat }

    @inline(__always) var isTruthy: Bool {
        if isErr || tag == .nilVal { return false }
        if tag == .bool { return bits != 0 }
        return true
    }

    @inline(__always) var asI64: Int64 {
        if isSignedInt { return Int64(bitPattern: bits) }
        if isUnsignedInt { return Int64(truncatingIfNeeded: bits) }
        if isFloat { return Int64(Double(bitPattern: bits)) }
        if tag == .bool { return bits != 0 ? 1 : 0 }
        return 0
    }

    @inline(__always) var asU64: UInt64 {
        if isUnsignedInt { return bits }
        if isSignedInt { return UInt64(bitPattern: Int64(bitPattern: bits)) }
        if isFloat { return UInt64(max(0.0, Double(bitPattern: bits))) }
        if tag == .bool { return bits != 0 ? 1 : 0 }
        return 0
    }

    @inline(__always) var asF64: Double {
        if isFloat { return Double(bitPattern: bits) }
        if isSignedInt { return Double(Int64(bitPattern: bits)) }
        if isUnsignedInt { return Double(bits) }
        return 0.0
    }

    @inline(__always) var asRawPtr: UnsafeMutableRawPointer? {
        if tag == .ptr { return UnsafeMutableRawPointer(bitPattern: UInt(truncatingIfNeeded: bits)) }
        return nil
    }

    static func == (lhs: Val, rhs: Val) -> Bool {
        if lhs.flags != rhs.flags { return false }
        if lhs.isInt && rhs.isInt {
            if lhs.isUnsignedInt && rhs.isUnsignedInt { return lhs.bits == rhs.bits }
            if lhs.isSignedInt && rhs.isSignedInt { return lhs.asI64 == rhs.asI64 }
            let signed = lhs.isSignedInt ? lhs.asI64 : rhs.asI64
            let unsigned = lhs.isUnsignedInt ? lhs.asU64 : rhs.asU64
            if signed < 0 { return false }
            return UInt64(signed) == unsigned
        }
        if lhs.isNumber && rhs.isNumber {
            // Exact numeric equality. This keeps `==` consistent with the
            // hasher (required by Dictionary/Set); epsilon equality is not a
            // valid equivalence relation for keys.
            return lhs.asF64 == rhs.asF64
        }
        if lhs.tag != rhs.tag { return false }
        switch lhs.tag {
        case .nilVal:
            return true
        case .bool, .ptr:
            return lhs.bits == rhs.bits
        case .sym, .kw:
            return lhs.aux == rhs.aux
        case .cfunc:
            return lhs.obj === rhs.obj
        case .obj:
            if lhs.obj === rhs.obj { return true }
            if let sa = lhs.obj as? StrObj, let sb = rhs.obj as? StrObj {
                return sa.str == sb.str
            }
            return false
        default:
            return false
        }
    }

    func hash(into hasher: inout Hasher) {
        hasher.combine(flags)
        if isNumber {
            hasher.combine(ValTag.f64)
            hasher.combine(valCanonicalNumericBits(self))
            return
        }
        hasher.combine(tag)
        switch tag {
        case .nilVal:
            break
        case .bool, .ptr:
            hasher.combine(bits)
        case .sym, .kw:
            hasher.combine(aux)
        case .cfunc:
            if let o = obj { hasher.combine(ObjectIdentifier(o)) }
        case .obj:
            if let s = obj as? StrObj {
                hasher.combine(s.str)
            } else if let o = obj {
                hasher.combine(ObjectIdentifier(o))
            }
        default:
            break
        }
    }
}

/* ============================================================================
 * 3. PURE-ARC HEAP OBJECTS & BUILT-IN DATA STRUCTURES
 * ============================================================================ */

final class WeakRefObj {
    weak var target: AnyObject?
    init(_ target: AnyObject) {
        self.target = target
    }
}

final class StrObj {
    let str: String
    init(_ str: String) {
        self.str = str
    }
}

final class ArrayObj {
    var items: [Val]
    /// Set when this array has been registered with the VM cycle registry.
    /// Mutable containers only become cycle candidates when an edge to a
    /// heap object is added after construction; see `CycleCollector.swift`.
    var gcTracked: Bool = false
    init(_ items: [Val] = []) {
        self.items = items
    }
}

final class ByteBufObj {
    enum ElemType { case u8, i64, f64 }
    let elemType: ElemType
    let len: Int
    let cap: Int
    let byteLen: Int
    let ptr: UnsafeMutableRawPointer
    let backing: ByteBufObj? // Native Swift ARC keeps parent buffer alive for zero-copy views

    init(elemType: ElemType, count: Int) {
        self.elemType = elemType
        self.len = count
        let actualCap = max(count, 64)
        self.cap = actualCap
        let elemSize = (elemType == .u8) ? 1 : 8
        self.byteLen = count * elemSize
        let totalBytes = actualCap * elemSize
        let p = UnsafeMutableRawPointer.allocate(byteCount: totalBytes, alignment: 8)
        p.initializeMemory(as: UInt8.self, repeating: 0, count: totalBytes)
        self.ptr = p
        self.backing = nil
    }

    init(viewOf parent: ByteBufObj, start: Int, count: Int) {
        let root = parent.backing ?? parent
        let elemSize = (parent.elemType == .u8) ? 1 : 8
        let clampedStart = min(max(0, start), parent.len)
        let clampedCount = min(max(0, count), parent.len - clampedStart)
        self.elemType = parent.elemType
        self.len = clampedCount
        self.cap = clampedCount
        self.byteLen = clampedCount * elemSize
        self.ptr = parent.ptr.advanced(by: clampedStart * elemSize)
        self.backing = root
    }

    deinit {
        if backing == nil {
            ptr.deallocate()
        }
    }
}

final class MapObj {
    struct Entry {
        var key: Val
        var value: Val
    }

    /// Small maps stay as a linear array: lookup/insertion is faster than
    /// allocating a hash table for the 1–8 entry maps that dominate graph
    /// results, listener metadata, and option bags. The index is built once
    /// the map grows past the threshold, and insertion order is preserved by
    /// the array in both representations.
    private static let smallMapLimit = 8
    private var entries: [Entry]
    private var index: [Val: Int]?
    /// Set when this map has been registered with the VM cycle registry.
    var gcTracked: Bool = false

    init(_ dict: [Val: Val] = [:]) {
        self.entries = []
        self.entries.reserveCapacity(dict.count)
        for (key, value) in dict { self.entries.append(Entry(key: key, value: value)) } // scan:allow DOD04,DOD09 MapObj init copies entries; the buffer is uniquely owned
        self.index = nil
        if entries.count > Self.smallMapLimit { rebuildIndex() }
    }

    init(pairs: [(key: Val, value: Val)]) {
        self.entries = []
        self.index = nil
        entries.reserveCapacity(pairs.count)
        for (k, v) in pairs { set(k, v) }
    }

    /// Fast path for callers that know every key is unique (graph results,
    /// listener metadata). Duplicate keys trap here by design; `pairs:` is the
    /// duplicate-tolerant initializer.
    init(uniquePairs: [(key: Val, value: Val)]) {
        self.entries = uniquePairs.map { Entry(key: $0.key, value: $0.value) }
        self.index = nil
        if entries.count > Self.smallMapLimit { rebuildIndex() }
    }

    func reserveCapacity(_ n: Int) {
        entries.reserveCapacity(n)
        if n > Self.smallMapLimit { index?.reserveCapacity(n) }
    }

    var count: Int { entries.count }

    func get(_ key: Val) -> Val? {
        if let index {
            guard let i = index[key] else { return nil }
            return entries[i].value
        }
        for entry in entries where entry.key == key { return entry.value }
        return nil
    }

    @discardableResult
    func set(_ key: Val, _ value: Val) -> Val? {
        if index != nil {
            if let i = index![key] {
                let old = entries[i].value
                entries[i].value = value
                return old
            }
            index![key] = entries.count
            entries.append(Entry(key: key, value: value))
            return nil
        }
        for i in entries.indices where entries[i].key == key {
            let old = entries[i].value
            entries[i].value = value
            return old
        }
        entries.append(Entry(key: key, value: value))
        if entries.count > Self.smallMapLimit { rebuildIndex() }
        return nil
    }

    /// Stable iteration order (first insertion for duplicate keys).
    var pairs: [(key: Val, value: Val)] {
        var out: [(key: Val, value: Val)] = []
        out.reserveCapacity(entries.count)
        for entry in entries { out.append((entry.key, entry.value)) }
        return out
    }

    private func rebuildIndex() {
        var newIndex: [Val: Int] = [:]
        newIndex.reserveCapacity(entries.count)
        for (i, entry) in entries.enumerated() { newIndex[entry.key] = i } // scan:allow DOD05 index rebuild hashes each key once; required for the ordered map
        index = newIndex
    }

    /// Cycle-collector read access. Entries are normally private so user code
    /// cannot mutate the ordered representation behind the API.
    var gcEntryCount: Int { entries.count }

    func gcEntry(at index: Int) -> (key: Val, value: Val) {
        let entry = entries[index]
        return (entry.key, entry.value)
    }

    /// Break every strong reference owned by this map. Used only by the cycle
    /// collector after the map is proven unreachable from all roots.
    func gcClearStorage() {
        entries.removeAll(keepingCapacity: false)
        index = nil
    }
}

@inline(__always)
private func valCanonicalNumericBits(_ v: Val) -> UInt64 {
    let d = v.asF64
    if d.isNaN { return 0x7FF8_0000_0000_0000 }
    if d == 0 { return 0 }
    return d.bitPattern
}

@inline(__always)
private func valHash(_ v: Val) -> UInt64 {
    var h: UInt64
    if v.isNumber {
        h = valCanonicalNumericBits(v) ^ 0x6E75_6D00_0000_0000
    } else {
        switch v.tag {
        case .nilVal:
            h = 0x9E37_79B9_7F4A_7C15
        case .bool, .ptr:
            h = v.bits ^ 0xB492_B66F_BE6D_8CB5
        case .sym, .kw:
            h = UInt64(v.aux) ^ (UInt64(v.tag.rawValue) << 56)
        case .cfunc:
            if let o = v.obj {
                // SAFETY: pointer identity only; the object is not dereferenced
                // and passUnretained does not extend its lifetime.
                h = UInt64(UInt(bitPattern: Unmanaged.passUnretained(o).toOpaque())) // scan:allow unsafe-cast pointer identity only; no dereference
            } else { h = 0xD6E8_FEB8_6659_FD93 }
        case .obj:
            if let s = v.obj as? StrObj {
                // String equality in Swift is Unicode canonical equivalence,
                // so hashing raw UTF-8 bytes would violate the Hashable
                // contract for canonically equivalent strings. String's own
                // Hasher is canonical-equivalence aware.
                h = UInt64(bitPattern: Int64(s.str.hashValue))
            } else if let o = v.obj {
                // SAFETY: pointer identity only; the object is not dereferenced
                // and passUnretained does not extend its lifetime.
                h = UInt64(UInt(bitPattern: Unmanaged.passUnretained(o).toOpaque())) // scan:allow unsafe-cast pointer identity only; no dereference
            } else { h = 0xD6E8_FEB8_6659_FD93 }
        default:
            h = v.bits
        }
    }
    // splitmix64 finalizer
    h ^= h >> 30
    h = h &* 0xBF58_476D_1CE4_E5B9
    h ^= h >> 27
    h = h &* 0x94D0_49BB_1331_11EB
    h ^= h >> 31
    return h
}

/// Open-addressing, linear-probing set for Val keys. No deletion is exposed
/// by the language, so this avoids tombstones entirely.
final class ValSet: Sequence {
    private var tab: [Int] = Array(repeating: 0, count: 16)
    private var keys: [Val] = []
    private var hashes: [UInt64] = []
    private var mask: Int = 15

    init() {
        keys.reserveCapacity(16)
        hashes.reserveCapacity(16)
    }

    init(_ values: [Val]) {
        keys.reserveCapacity(Swift.max(16, values.count))
        hashes.reserveCapacity(Swift.max(16, values.count))
        for v in values { _ = insert(v) }
    }

    var count: Int { keys.count }

    func reserveCapacity(_ n: Int) {
        keys.reserveCapacity(n)
        hashes.reserveCapacity(n)
    }

    @discardableResult
    func insert(_ v: Val) -> Bool {
        let h = valHash(v)
        var idx = Int(h & UInt64(mask))
        while tab[idx] != 0 {
            let e = tab[idx] - 1
            if hashes[e] == h && keys[e] == v { return false }
            idx = (idx + 1) & mask
        }
        keys.append(v)
        hashes.append(h)
        tab[idx] = keys.count
        if keys.count * 10 >= (mask + 1) * 7 { grow() }
        return true
    }

    func contains(_ v: Val) -> Bool {
        let h = valHash(v)
        var idx = Int(h & UInt64(mask))
        while tab[idx] != 0 {
            let e = tab[idx] - 1
            if hashes[e] == h && keys[e] == v { return true }
            idx = (idx + 1) & mask
        }
        return false
    }

    private func grow() {
        let newCap = (mask + 1) * 2
        var newTab = [Int](repeating: 0, count: newCap)
        let newMask = newCap - 1
        for (i, h) in hashes.enumerated() {
            var idx = Int(h & UInt64(newMask))
            while newTab[idx] != 0 { idx = (idx + 1) & newMask }
            newTab[idx] = i + 1
        }
        tab = newTab
        mask = newMask
    }

    struct Iterator: IteratorProtocol {
        let keys: [Val]
        var index: Int = 0
        mutating func next() -> Val? {
            guard index < keys.count else { return nil }
            let v = keys[index]
            index += 1
            return v
        }
    }

    func makeIterator() -> Iterator { Iterator(keys: keys) }
}

final class SetObj {
    var set: ValSet
    var gcTracked: Bool = false
    init(_ set: ValSet = ValSet()) {
        self.set = set
    }

    func gcClearStorage() {
        set = ValSet()
    }
}


/* Self-Balancing AVL Tree */
final class AVLNode {
    var key: Val
    var val: Val
    var height: Int32 = 1
    var left: AVLNode?
    var right: AVLNode?

    init(key: Val, val: Val) {
        self.key = key
        self.val = val
    }
}

final class TreeObj {
    var root: AVLNode?
    var count: Int = 0
    var gcTracked: Bool = false

    private func height(_ n: AVLNode?) -> Int32 { n?.height ?? 0 }

    private func updateHeight(_ n: AVLNode) {
        n.height = 1 + max(height(n.left), height(n.right))
    }

    private func balanceFactor(_ n: AVLNode?) -> Int32 {
        guard let n else { return 0 }
        return height(n.left) - height(n.right)
    }

    private func rotateRight(_ y: AVLNode) -> AVLNode {
        let x = y.left!
        let t2 = x.right
        x.right = y
        y.left = t2
        updateHeight(y)
        updateHeight(x)
        return x
    }

    private func rotateLeft(_ x: AVLNode) -> AVLNode {
        let y = x.right!
        let t2 = y.left
        y.left = x
        x.right = t2
        updateHeight(x)
        updateHeight(y)
        return y
    }

    func insert(_ k: Val, _ v: Val) {
        root = insertRec(root, k, v)
    }

    private func insertRec(_ node: AVLNode?, _ k: Val, _ v: Val) -> AVLNode {
        guard let n = node else {
            count += 1
            return AVLNode(key: k, val: v)
        }
        let cmp = valCompare(k, n.key)
        if cmp < 0 {
            n.left = insertRec(n.left, k, v) // scan:allow self-recursion AVL height is bounded by tree balance
        } else if cmp > 0 {
            n.right = insertRec(n.right, k, v)
        } else {
            n.val = v
            return n
        }

        updateHeight(n)
        let bf = balanceFactor(n)
        if bf > 1 && valCompare(k, n.left!.key) < 0 { return rotateRight(n) }
        if bf < -1 && valCompare(k, n.right!.key) > 0 { return rotateLeft(n) }
        if bf > 1 && valCompare(k, n.left!.key) > 0 {
            n.left = rotateLeft(n.left!)
            return rotateRight(n)
        }
        if bf < -1 && valCompare(k, n.right!.key) < 0 {
            n.right = rotateRight(n.right!)
            return rotateLeft(n)
        }
        return n
    }

    func inOrderPairs() -> [Val] {
        var out: [Val] = []
        out.reserveCapacity(count)
        func walk(_ n: AVLNode?) {
            guard let n else { return }
            walk(n.left)
            out.append(.obj(ArrayObj([n.key, n.val])))
            walk(n.right)
        }
        walk(root)
        return out
    }

    /// Break the tree's strong references (root node and therefore every key
    /// and value below it). Used only for proven-unreachable trees.
    func gcClearStorage() {
        root = nil
        count = 0
    }
}

/* Integer-Indexed Weighted Directed Graph (Naturally Cycle-Free under ARC) */
final class GraphObj {
    struct Edge {
        let toIdx: Int
        let weight: UInt64
    }
    struct Vertex {
        let node: Val
        var edges: [Edge] = []
    }

    var vertices: [Vertex] = []
    var indexMap: [Val: Int] = [:]
    var gcTracked: Bool = false
    // The language exposes no post-construction graph mutation, so traversal
    // results can be memoized. Each call still returns a fresh ArrayObj/MapObj
    // so user-level mutation cannot corrupt the cache.
    var bfsCache: [Int: [Val]] = [:]
    var spCache: [Int64: (path: [Val], cost: UInt64)] = [:]

    func invalidateCaches() {
        if !bfsCache.isEmpty { bfsCache.removeAll(keepingCapacity: true) }
        if !spCache.isEmpty { spCache.removeAll(keepingCapacity: true) }
    }

    func findOrAdd(_ node: Val) -> Int {
        if let idx = indexMap[node] { return idx }
        let idx = vertices.count
        vertices.append(Vertex(node: node))
        indexMap[node] = idx
        invalidateCaches()
        return idx
    }

    func addEdge(from: Val, to: Val, weight: UInt64) {
        let u = findOrAdd(from)
        let v = findOrAdd(to)
        vertices[u].edges.append(Edge(toIdx: v, weight: weight))
        invalidateCaches()
    }

    func gcClearStorage() {
        vertices.removeAll(keepingCapacity: false)
        indexMap.removeAll(keepingCapacity: false)
        bfsCache.removeAll(keepingCapacity: false)
        spCache.removeAll(keepingCapacity: false)
    }
}

/* C-ABI Compatible Struct Descriptor & Heap Instance (`def-struct`) */
struct StructFieldDesc {
    let nameSym: UInt32
    let expectedTag: ValTag
    let offset: Int
    let size: Int
}

final class StructDesc {
    let typeSym: UInt32
    let byteSize: Int
    let alignment: Int
    let fields: [StructFieldDesc]
    let fieldLookup: [UInt32: Int]

    init(typeSym: UInt32, byteSize: Int, alignment: Int, fields: [StructFieldDesc]) {
        self.typeSym = typeSym
        self.byteSize = byteSize
        self.alignment = alignment
        self.fields = fields
        var map: [UInt32: Int] = [:]
        for (i, f) in fields.enumerated() { map[f.nameSym] = i } // scan:allow DOD05 struct field lookup builds a symbol-id index once
        self.fieldLookup = map
    }
}

final class StructObj {
    let desc: StructDesc
    var slots: [Val]
    let rawLayout: UnsafeMutableRawPointer
    var gcTracked: Bool = false

    init(desc: StructDesc) {
        self.desc = desc
        self.slots = Array(repeating: .nil, count: desc.fields.count)
        let allocSize = max(desc.byteSize, 8)
        let p = UnsafeMutableRawPointer.allocate(byteCount: allocSize, alignment: max(desc.alignment, 8))
        p.initializeMemory(as: UInt8.self, repeating: 0, count: allocSize)
        self.rawLayout = p
    }

    deinit {
        rawLayout.deallocate()
    }

    /// Drop the ARC-managed field slots. The raw C layout is left intact; it
    /// stores scalar bits only and owns no references, so breaking it is not
    /// needed to release a cycle and zeroing it could surprise a surviving
    /// (conservatively retained) object.
    func gcClearStorage() {
        for i in slots.indices { slots[i] = .nil }
    }
}

/* Bytecode Prototype & Closure */
final class FnProto {
    let nameSym: UInt32
    var arity: UInt8 = 0
    var maxRegs: Int = 16
    var code: [UInt32] = []
    var consts: [Val] = []
    var upvalIsLocal: [Bool] = []
    var upvalIdx: [UInt8] = []
    /// Register holding this function's spill array (`spillInit`). Only used
    /// when the function has more locals than the 250-register window allows.
    var spillReg: UInt8 = 250
    /// Number of spill slots; 0 means the function does not spill.
    var spillCount: Int = 0

    init(nameSym: UInt32) {
        self.nameSym = nameSym
    }

    private func constEqual(_ a: Val, _ b: Val) -> Bool {
        // Constant-pool identity must preserve the exact scalar representation
        // (42u16 and 42i16 are numerically == but print/store differently).
        if a.tag != b.tag || a.flags != b.flags { return false }
        switch a.tag {
        case .nilVal:
            return true
        case .sym, .kw:
            return a.aux == b.aux
        case .cfunc, .obj:
            return a.obj === b.obj
        default:
            return a.bits == b.bits && a.aux == b.aux
        }
    }

    func addConst(_ v: Val) -> UInt16 {
        for (i, c) in consts.enumerated() where constEqual(c, v) {
            return UInt16(i)
        }
        let idx = UInt16(consts.count)
        consts.append(v)
        return idx
    }

    @discardableResult
    func emit(_ ins: UInt32) -> Int {
        let pc = code.count
        code.append(ins)
        return pc
    }
}

final class ClosureObj {
    let proto: FnProto
    var upvalues: [Val]
    var gcTracked: Bool = false

    init(proto: FnProto, upvalues: [Val] = []) {
        self.proto = proto
        self.upvalues = upvalues
    }

    /// Break captured references. `proto` is immutable, potentially shared by
    /// many closures, and its constant pool is therefore never cleared.
    func gcClearStorage() {
        upvalues.removeAll(keepingCapacity: false)
    }
}

/* Dynamic C FFI Callable (`def-c-lib` via dlopen / dlsym) */
enum FfiType {
    case voidType, i32, i64, u32, u64, f64, ptr, cstr
}

final class CFfiObj {
    let symAddr: UnsafeMutableRawPointer
    let retType: FfiType
    let argTypes: [FfiType]

    init(symAddr: UnsafeMutableRawPointer, retType: FfiType, argTypes: [FfiType]) {
        self.symAddr = symAddr
        self.retType = retType
        self.argTypes = argTypes
    }
}

/* Stackless State-Machine Pull-Iterator (`IterObj`) */
final class IterObj {
    enum Kind {
        case slice
        case fnSource
        case map
        case filter
        case take
        case drop
        case chain
        case enumerate
        case zip
        case stepBy
        case dedupe
        case range
    }

    let kind: Kind
    var stepState: UInt8 = 0
    var fnVal: Val = .nil
    var fnBox: CFuncBox?
    var fnClosure: ClosureObj?
    var inner: IterObj?
    var inner2: IterObj?
    var snapshot: [Val] = []
    var index: Int = 0
    var stride: Int = 1
    var rangeEnd: Int64 = 0
    var rangeStep: Int64 = 1
    var tempItem: Val = .nil
    var gcTracked: Bool = false

    init(kind: Kind) {
        self.kind = kind
    }

    func setFunction(_ value: Val) {
        fnVal = value
        fnBox = value.obj as? CFuncBox
        fnClosure = value.obj as? ClosureObj
    }

    /// Break retained sources/function references. Scalar iterator state
    /// (index/stride/range) is harmless and is left intact.
    func gcClearStorage() {
        fnVal = .nil
        fnBox = nil
        fnClosure = nil
        inner = nil
        inner2 = nil
        snapshot.removeAll(keepingCapacity: false)
        tempItem = .nil
    }
}

/* Error Payload Object (`ValFlags.err`) */
final class ErrObj {
    let codeKw: UInt32
    let message: String

    init(codeKw: UInt32, message: String) {
        self.codeKw = codeKw
        self.message = message
    }
}

/* ============================================================================
 * 4. ARITHMETIC, COMPARISON & FORMATTING HELPERS
 * ============================================================================ */

func valCompare(_ a: Val, _ b: Val) -> Int {
    if a.isNumber && b.isNumber {
        let da = a.asF64, db = b.asF64
        return da < db ? -1 : (da > db ? 1 : 0)
    }
    if a.tag == .kw && b.tag == .kw {
        return a.aux < b.aux ? -1 : (a.aux > b.aux ? 1 : 0)
    }
    if let sa = a.obj as? StrObj, let sb = b.obj as? StrObj {
        return sa.str < sb.str ? -1 : (sa.str > sb.str ? 1 : 0)
    }
    let ha = a.hashValue, hb = b.hashValue
    return ha < hb ? -1 : (ha > hb ? 1 : 0)
}

@inline(__always)
private func vmArithAdd(_ a: Val, _ b: Val) -> Val {
    if a.tag == .i64 && b.tag == .i64 { return .i64(a.asI64 &+ b.asI64) }
    if a.tag == .u64 && b.tag == .u64 { return .u64(a.asU64 &+ b.asU64) }
    if a.isFloat || b.isFloat { return .f64(a.asF64 + b.asF64) }
    if a.tag == .u8  || b.tag == .u8  { return .u8(UInt8(truncatingIfNeeded: a.asU64 &+ b.asU64)) }
    if a.tag == .u16 || b.tag == .u16 { return .u16(UInt16(truncatingIfNeeded: a.asU64 &+ b.asU64)) }
    if a.tag == .u32 || b.tag == .u32 { return .u32(UInt32(truncatingIfNeeded: a.asU64 &+ b.asU64)) }
    if a.tag == .u64 || b.tag == .u64 { return .u64(a.asU64 &+ b.asU64) }
    if a.tag == .i8  || b.tag == .i8  { return .i8(Int8(truncatingIfNeeded: a.asI64 &+ b.asI64)) }
    if a.tag == .i16 || b.tag == .i16 { return .i16(Int16(truncatingIfNeeded: a.asI64 &+ b.asI64)) }
    if a.tag == .i32 || b.tag == .i32 { return .i32(Int32(truncatingIfNeeded: a.asI64 &+ b.asI64)) }
    return .i64(a.asI64 &+ b.asI64)
}

@inline(__always)
private func vmArithSub(_ a: Val, _ b: Val) -> Val {
    if a.tag == .i64 && b.tag == .i64 { return .i64(a.asI64 &- b.asI64) }
    if a.tag == .u64 && b.tag == .u64 { return .u64(a.asU64 &- b.asU64) }
    if a.isFloat || b.isFloat { return .f64(a.asF64 - b.asF64) }
    if a.tag == .u8  || b.tag == .u8  { return .u8(UInt8(truncatingIfNeeded: a.asU64 &- b.asU64)) }
    if a.tag == .u16 || b.tag == .u16 { return .u16(UInt16(truncatingIfNeeded: a.asU64 &- b.asU64)) }
    if a.tag == .u32 || b.tag == .u32 { return .u32(UInt32(truncatingIfNeeded: a.asU64 &- b.asU64)) }
    if a.tag == .u64 || b.tag == .u64 { return .u64(a.asU64 &- b.asU64) }
    if a.tag == .i8  || b.tag == .i8  { return .i8(Int8(truncatingIfNeeded: a.asI64 &- b.asI64)) }
    if a.tag == .i16 || b.tag == .i16 { return .i16(Int16(truncatingIfNeeded: a.asI64 &- b.asI64)) }
    if a.tag == .i32 || b.tag == .i32 { return .i32(Int32(truncatingIfNeeded: a.asI64 &- b.asI64)) }
    return .i64(a.asI64 &- b.asI64)
}

@inline(__always)
private func vmArithMul(_ a: Val, _ b: Val) -> Val {
    if a.tag == .i64 && b.tag == .i64 { return .i64(a.asI64 &* b.asI64) }
    if a.tag == .u64 && b.tag == .u64 { return .u64(a.asU64 &* b.asU64) }
    if a.isFloat || b.isFloat { return .f64(a.asF64 * b.asF64) }
    if a.tag == .u8  || b.tag == .u8  { return .u8(UInt8(truncatingIfNeeded: a.asU64 &* b.asU64)) }
    if a.tag == .u16 || b.tag == .u16 { return .u16(UInt16(truncatingIfNeeded: a.asU64 &* b.asU64)) }
    if a.tag == .u32 || b.tag == .u32 { return .u32(UInt32(truncatingIfNeeded: a.asU64 &* b.asU64)) }
    if a.tag == .u64 || b.tag == .u64 { return .u64(a.asU64 &* b.asU64) }
    return .i64(a.asI64 &* b.asI64)
}

private func vmArithDiv(_ vm: VM, _ a: Val, _ b: Val) -> Val {
    if a.isFloat || b.isFloat {
        let d = b.asF64
        if d == 0.0 { return vm.makeErr("div-by-zero", "division by zero") }
        return .f64(a.asF64 / d)
    }
    if a.isUnsignedInt || b.isUnsignedInt {
        let d = b.asU64
        if d == 0 { return vm.makeErr("div-by-zero", "division by zero") }
        return .u64(a.asU64 / d)
    }
    let d = b.asI64
    if d == 0 { return vm.makeErr("div-by-zero", "division by zero") }
    return .i64(a.asI64 / d)
}

private func vmArithMod(_ vm: VM, _ a: Val, _ b: Val) -> Val {
    if a.isUnsignedInt || b.isUnsignedInt {
        let d = b.asU64
        if d == 0 { return vm.makeErr("div-by-zero", "modulo by zero") }
        return .u64(a.asU64 % d)
    }
    let d = b.asI64
    if d == 0 { return vm.makeErr("div-by-zero", "modulo by zero") }
    return .i64(a.asI64 % d)
}

/* ============================================================================
 * 5. REGISTER-BASED BYTECODE VM (`OpCode`, `VMTask` & `vmExec`)
 * ============================================================================ */

enum OpCode: UInt8 {
    case nop = 0
    case loadConst
    case loadNil
    case loadTrue
    case loadFalse
    case move
    case add
    case sub
    case mul
    case div
    case mod
    case eq
    case lt
    case le
    case gt
    case ge
    case not
    case jmp
    case jmpIfFalse
    case call
    case tailCall
    case ret
    case retIfErr
    case loadErr
    case closure
    case selfFn
    case getUpval
    case setUpval
    case getGlobal
    case defGlobal
    case dispose
    case makeOk
    case makeErr
    case isErr
    case getField
    case setField
    case iterNext
    case halt
    case callGlobal
    case eqJmp
    case ltJmp
    case leJmp
    case gtJmp
    case geJmp
    case tailCallGlobal
    case argc
    case restArgs
    case jmpIfArgcNe
    case jmpIfArgcLt
    // Spilled-local access. `spillInit` creates a fresh ArrayObj in
    // `proto.spillReg`; `spillGet`/`spillSet` use the ABx operand as the slot
    // index and the `dst` byte as the value register. The instruction encoding
    // (ABC/ABx with UInt8 register operands) is unchanged.
    case spillInit
    case spillGet
    case spillSet
}

@inline(__always)
private func insABC(_ op: OpCode, _ dst: UInt8, _ a: UInt8, _ b: UInt8) -> UInt32 {
    UInt32(op.rawValue) | (UInt32(dst) << 8) | (UInt32(a) << 16) | (UInt32(b) << 24)
}

@inline(__always)
private func insABx(_ op: OpCode, _ dst: UInt8, _ bx: UInt16) -> UInt32 {
    UInt32(op.rawValue) | (UInt32(dst) << 8) | (UInt32(bx & 0xFF) << 16) | (UInt32(bx >> 8) << 24)
}

struct CallFrame {
    var closure: ClosureObj
    var pc: Int
    var baseReg: Int
    var retReg: Int
    /// Number of arguments supplied by the caller. Used by multi-arity
    /// dispatch and variadic rest-argument construction.
    var argc: Int
}

/// Manually managed register file. Avoids Array's per-subscript uniqueness
/// checks on the hottest path in the interpreter. All slots in [0, capacity)
/// are initialized Val.nil; `count` is the logical visible length.
final class RegFile {
    private(set) var ptr: UnsafeMutablePointer<Val>
    private(set) var count: Int
    private(set) var capacity: Int

    init(count: Int) {
        let cap = max(count, 16)
        self.capacity = cap
        self.ptr = UnsafeMutablePointer<Val>.allocate(capacity: cap)
        self.ptr.initialize(repeating: .nil, count: cap)
        self.count = count
    }

    deinit {
        ptr.deinitialize(count: capacity)
        ptr.deallocate()
    }

    @inline(__always)
    subscript(_ index: Int) -> Val {
        get { ptr[index] }
        set { ptr[index] = newValue }
    }

    @inline(__always)
    func ensure(_ needed: Int) {
        guard needed > count else { return }
        let newCount = max(needed + 64, count * 2)
        if newCount > capacity {
            var newCap = max(newCount, capacity * 2)
            if newCap < 64 { newCap = 64 }
            let newPtr = UnsafeMutablePointer<Val>.allocate(capacity: newCap)
            newPtr.initialize(repeating: .nil, count: newCap)
            for i in 0..<count { newPtr[i] = ptr[i] }
            ptr.deinitialize(count: capacity)
            ptr.deallocate()
            ptr = newPtr
            capacity = newCap
        }
        count = newCount
    }

    @inline(__always)
    func withUnsafeBufferPointer<R>(_ body: (UnsafeBufferPointer<Val>) throws -> R) rethrows -> R {
        try body(UnsafeBufferPointer(start: ptr, count: count))
    }

    /// Reuse this register file for another top-level task: release every live
    /// Val (including object references), then set the new logical length.
    func reset(count newCount: Int) {
        let oldCount = count
        if newCount > capacity {
            ensure(newCount)
        }
        let clearTo = max(oldCount, min(newCount, capacity))
        for i in 0..<clearTo { ptr[i] = .nil }
        count = newCount
    }
}


/// Manually managed call-frame stack. Removes Array CoW/exclusivity checks
/// from the call/return path; slots are initialized on push and deinitialized
/// on pop so closure references are released exactly once.
final class FrameStack {
    private(set) var ptr: UnsafeMutablePointer<CallFrame>
    private(set) var count: Int
    private(set) var capacity: Int

    init(capacity: Int = 64) {
        self.capacity = max(capacity, 4)
        self.ptr = UnsafeMutablePointer<CallFrame>.allocate(capacity: self.capacity)
        self.count = 0
    }

    deinit {
        ptr.deinitialize(count: count)
        ptr.deallocate()
    }

    @inline(__always)
    var isEmpty: Bool { count == 0 }

    @inline(__always)
    func reserveCapacity(_ n: Int) {
        guard n > capacity else { return }
        grow(to: n)
    }

    @inline(__always)
    private func grow(to minimum: Int) {
        var newCap = capacity * 2
        while newCap < minimum { newCap *= 2 }
        let newPtr = UnsafeMutablePointer<CallFrame>.allocate(capacity: newCap)
        newPtr.moveInitialize(from: ptr, count: count)
        ptr.deallocate()
        ptr = newPtr
        capacity = newCap
    }

    @inline(__always)
    func append(_ f: CallFrame) {
        if count == capacity { grow(to: count + 1) }
        ptr.advanced(by: count).initialize(to: f)
        count += 1
    }

    @inline(__always)
    func removeLast() {
        count -= 1
        ptr.advanced(by: count).deinitialize(count: 1)
    }

    @inline(__always)
    func removeAll() {
        ptr.deinitialize(count: count)
        count = 0
    }

    @inline(__always)
    subscript(_ index: Int) -> CallFrame {
        get { ptr[index] }
        set { ptr[index] = newValue }
    }
}

final class VMTask {
    unowned let vm: VM
    weak var reactor: Reactor?
    let frames = FrameStack(capacity: 64)
    let regs: RegFile
    var pendingDstReg: Int = 0
    var currentErr: Val = .nil
    var result: Val = .nil

    init(vm: VM, reactor: Reactor?, entry: ClosureObj) {
        self.vm = vm
        self.reactor = reactor
        self.regs = RegFile(count: max(entry.proto.maxRegs + 32, 256))
        self.frames.reserveCapacity(64)
        self.frames.append(CallFrame(closure: entry, pc: 0, baseReg: 0, retReg: 0, argc: 0))
    }

    @inline(__always)
    func ensureRegs(_ needed: Int) {
        regs.ensure(needed)
    }

    /// Reset a completed root task for the next top-level form, keeping the
    /// register/frame allocations instead of allocating a fresh task per form.
    func reset(entry: ClosureObj) {
        frames.removeAll()
        regs.reset(count: max(entry.proto.maxRegs + 32, 256))
        pendingDstReg = 0
        currentErr = .nil
        result = .nil
        frames.append(CallFrame(closure: entry, pc: 0, baseReg: 0, retReg: 0, argc: 0))
    }

    /// Release everything a completed top-level task retains. `evalSource`
    /// has already copied the result out; clearing here is what lets a cycle
    /// that was dropped inside the form be collected at the very next safe
    /// point instead of waiting for the next task reset.
    func releaseCompletedState() {
        frames.removeAll()
        regs.reset(count: 0)
        pendingDstReg = 0
        currentErr = .nil
        result = .nil
    }
}

/* ============================================================================
 * 6. UNIFIED STREAM ABSTRACTION & FULL-DUPLEX KQUEUE / EPOLL REACTOR
 * ============================================================================ */

struct StreamCaps: OptionSet {
    let rawValue: UInt32
    static let readable = StreamCaps(rawValue: 1 << 0)
    static let writable = StreamCaps(rawValue: 1 << 1)
    static let seekable = StreamCaps(rawValue: 1 << 2)
    static let isFile   = StreamCaps(rawValue: 1 << 3)
    static let zeroCopy = StreamCaps(rawValue: 1 << 4)
}

final class StreamObj {
    enum Kind { case tcp, listener, file, memory }

    let kind: Kind
    var fd: Int32
    let caps: StreamCaps
    var closed: Bool = false
    var offset: UInt64 = 0
    var memData: [UInt8] = []
    var memReadPos: Int = 0
    weak var reactor: Reactor?
    /// Non-nil for a TLS-wrapped connection. The SSL object owns a reference
    /// to its SSL_CTX, so a listener may be freed while connections survive.
    var ssl: OpaquePointer?
    /// Client-side contexts are per-stream and released here after SSL_free.
    var sslCtxOwned: OpaquePointer?
    /// Server listeners keep the context; accepted streams reference it.
    var sslCtx: OpaquePointer?
    /// Lowercase hex SHA-256 digests of the peer SPKI; empty means no pin.
    var tlsPins: [String] = []
    /// Per-stream timeout for TLS handshake/read/write; 0 means no timeout.
    /// Plain-socket operations use the three fields below instead; keeping
    /// them separate preserves the existing TLS deadline semantics.
    var ioTimeoutMs: UInt64 = 0
    /// Plain TCP deadlines in milliseconds; 0 means no deadline. The values
    /// are already resolved: `:timeout-ms` is the fallback for each
    /// operation-specific option (`:connect-timeout-ms`, `:read-timeout-ms`,
    /// `:write-timeout-ms`).
    var connectTimeoutMs: UInt64 = 0
    var readTimeoutMs: UInt64 = 0
    var writeTimeoutMs: UInt64 = 0
    /// 0=off, 1=soft (absent response allowed), 2=hard.
    var tlsOCSPMode: Int = 0

    init(kind: Kind, fd: Int32, caps: StreamCaps, reactor: Reactor?) {
        self.kind = kind
        self.fd = fd
        self.caps = caps
        self.reactor = reactor
    }

    func closeSafely() {
        if closed { return }
        closed = true
        if let ssl {
            _ = SSL_shutdown(ssl)
            SSL_free(ssl)
            self.ssl = nil
        }
        if let ctx = sslCtxOwned {
            SSL_CTX_free(ctx)
            sslCtxOwned = nil
        }
        if let ctx = sslCtx {
            SSL_CTX_free(ctx)
            sslCtx = nil
        }
        let oldFd = fd
        if let r = reactor {
            r.diskLock.withLock {
                fd = -1
            }
            r.cancelFd(oldFd)
        } else {
            fd = -1
        }
        if oldFd >= 0 {
            close(oldFd)
        }
    }

    deinit {
        closeSafely()
    }
}

final class PendingIo {
    enum Op { case accept, connect, read, write, timer, tlsHandshake, tlsRead, tlsWrite }

    let fd: Int32
    let op: Op
    let task: VMTask
    let stream: StreamObj?
    let buf: ByteBufObj?
    let off: Int
    let len: Int
    let deadlineMs: UInt64
    /// Explicit readiness direction: a TLS read can need writability and a
    /// TLS write can need readability. Non-TLS operations ignore it.
    var wantWrite: Bool
    let serverMode: Bool
    /// Position in `Reactor.timerHeap`, or -1 when this waiter owns no
    /// deadline entry. Maintained by the heap on every swap/removal so a
    /// completed or cancelled waiter can be deleted in O(log n). This is an
    /// integer, never a heap reference, so no retain cycle is possible.
    var timerIndex: Int = -1

    init(fd: Int32, op: Op, task: VMTask, stream: StreamObj? = nil,
         buf: ByteBufObj? = nil, off: Int = 0, len: Int = 0, deadlineMs: UInt64 = 0,
         wantWrite: Bool = false, serverMode: Bool = false) {
        self.fd = fd
        self.op = op
        self.task = task
        self.stream = stream
        self.buf = buf
        self.off = off
        self.len = len
        self.deadlineMs = deadlineMs
        self.wantWrite = wantWrite
        self.serverMode = serverMode
    }
}

struct FdSlot {
    var registered: Bool = false
    var readWaiter: PendingIo?
    var writeWaiter: PendingIo?
}

/// One reactor deadline. The heap entry owns a strong reference to the parked
/// waiter; the waiter owns only `timerIndex`, so there is no retain cycle.
struct TimerEntry {
    let deadlineMs: UInt64
    /// Monotonic insertion counter. Two entries with the same deadline fire in
    /// insertion order (FIFO tie-break), which keeps completion order stable.
    let sequence: UInt64
    let pio: PendingIo
}

/// Array-backed binary min-heap of reactor deadlines keyed by
/// `(deadlineMs, sequence)`. It is deliberately not a general-purpose
/// collection: it exists to give the single-owner reactor O(log n) insert,
/// arbitrary remove, and O(1) earliest-deadline peeking without retaining
/// cancelled waiters in a side list.
///
/// Every entry stores its position in `PendingIo.timerIndex`; every swap
/// rewrites both affected indices, so `remove(_:)` is O(log n) and never scans.
/// `nextSequence` increments once per insert; 2^64 insertions would trap, which
/// is unreachable for a process but keeps tie-breaking strictly monotonic.
struct TimerHeap {
    private(set) var entries: [TimerEntry] = []
    private var nextSequence: UInt64 = 0

    var count: Int { entries.count }
    var isEmpty: Bool { entries.isEmpty }
    var peek: TimerEntry? { entries.first }

    /// Inserts `pio` using its absolute deadline and returns its heap index.
    @discardableResult
    mutating func insert(_ pio: PendingIo) -> Int {
        let entry = TimerEntry(deadlineMs: pio.deadlineMs,
                               sequence: nextSequence, pio: pio)
        nextSequence += 1
        entries.append(entry)
        let index = entries.count - 1
        pio.timerIndex = index
        siftUp(from: index)
        return pio.timerIndex
    }

    /// Removes the entry at `index` in O(log n) and returns its waiter.
    @discardableResult
    mutating func removeAt(_ index: Int) -> PendingIo? {
        guard index >= 0, index < entries.count else { return nil }
        let removed = entries[index].pio
        let last = entries.removeLast()
        if index < entries.count {
            entries[index] = last
            last.pio.timerIndex = index
            repair(at: index)
        }
        removed.timerIndex = -1
        return removed
    }

    /// Removes the entry owned by `pio`, if it still points at that waiter.
    /// A stale index (already removed or reused) clears the marker and is a
    /// no-op, so completion paths can call this unconditionally.
    @discardableResult
    mutating func remove(_ pio: PendingIo) -> Bool {
        let index = pio.timerIndex
        guard index >= 0, index < entries.count, entries[index].pio === pio else {
            pio.timerIndex = -1
            return false
        }
        _ = removeAt(index)
        return true
    }

    /// Removes and returns the earliest deadline (FIFO among equal deadlines).
    @discardableResult
    mutating func popMin() -> PendingIo? {
        removeAt(0)
    }

    /// Restores the heap after replacing `index`: move up when the new entry
    /// is smaller than its parent, otherwise move down.
    private mutating func repair(at index: Int) {
        if index > 0 && less(entries[index], entries[(index - 1) / 2]) {
            siftUp(from: index)
        } else {
            siftDown(from: index)
        }
    }

    private mutating func siftUp(from start: Int) {
        var child = start
        while child > 0 {
            let parent = (child - 1) / 2
            if !less(entries[child], entries[parent]) { break }
            swapEntries(child, parent)
            child = parent
        }
    }

    private mutating func siftDown(from start: Int) {
        var parent = start
        let n = entries.count
        while true {
            let left = parent * 2 + 1
            if left >= n { break }
            let right = left + 1
            var best = left
            if right < n && less(entries[right], entries[left]) { best = right }
            if !less(entries[best], entries[parent]) { break }
            swapEntries(parent, best)
            parent = best
        }
    }

    private mutating func swapEntries(_ a: Int, _ b: Int) {
        entries.swapAt(a, b)
        entries[a].pio.timerIndex = a
        entries[b].pio.timerIndex = b
    }

    private func less(_ a: TimerEntry, _ b: TimerEntry) -> Bool {
        if a.deadlineMs != b.deadlineMs { return a.deadlineMs < b.deadlineMs }
        return a.sequence < b.sequence
    }
}

// SAFETY: the fd is a private dup(2) descriptor; the item is published through
// diskLock and only its owning worker writes ioRes/ioErrno before the done queue.
final class DiskWorkItem: @unchecked Sendable { // scan:allow concurrency-escape immutable item published through diskLock
    let isWrite: Bool
    let fdCopy: Int32
    let offsetCopy: off_t
    let task: VMTask
    let stream: StreamObj
    let buf: ByteBufObj
    let off: Int
    let len: Int
    var ioRes: Int = 0
    var ioErrno: Int32 = 0

    init(isWrite: Bool, fdCopy: Int32, offsetCopy: off_t, task: VMTask,
         stream: StreamObj, buf: ByteBufObj, off: Int, len: Int) {
        self.isWrite = isWrite
        self.fdCopy = fdCopy
        self.offsetCopy = offsetCopy
        self.task = task
        self.stream = stream
        self.buf = buf
        self.off = off
        self.len = len
    }
}

// SAFETY: the reactor loop is single-owner; cross-thread disk state is guarded
// by diskLock and wakeOS is the only event-loop handoff.
final class Reactor: @unchecked Sendable { // scan:allow concurrency-escape single-owner reactor loop; disk state is locked
    #if canImport(Darwin)
    let kqFd: Int32
    #else
    let epFd: Int32
    let wakeFd: Int32
    #endif

    var readyQueue: [VMTask] = []
    var readyHead: Int = 0
    var activeTasks: Int = 0

    var fdSlots: [FdSlot] = Array(repeating: FdSlot(), count: 256)
    /// Every deadline waiter (sleep timer, plain fd, TLS fd) owns exactly one
    /// entry. The heap is the source of truth for expiry, `nextTimerMs`, debug
    /// output, and cycle roots; the linear `timerList`/`fdSlots` scans are gone.
    var timerHeap = TimerHeap()
    var parkedIoCount: Int = 0

    let diskLock = PosixLock()
    private var diskCond = pthread_cond_t()
    private var diskReqQueue: [DiskWorkItem] = []
    private var diskReqHead: Int = 0
    private var diskDoneQueue: [DiskWorkItem] = []
    /// Items a worker has popped and is currently processing. They are no
    /// longer in `diskReqQueue` and not yet in `diskDoneQueue`, so the cycle
    /// collector must see their tasks here.
    private var diskInFlight: [ObjectIdentifier: DiskWorkItem] = [:]
    private var shutdownFlag: Bool = false

    init() {
        #if canImport(Darwin)
        self.kqFd = kqueue()
        var kev = kevent(
            ident: 1,
            filter: Int16(EVFILT_USER),
            flags: UInt16(EV_ADD | EV_CLEAR),
            fflags: 0,
            data: 0,
            udata: nil
        )
        kevent(kqFd, &kev, 1, nil, 0, nil)
        #else
        self.epFd = epoll_create1(Int32(EPOLL_CLOEXEC))
        self.wakeFd = eventfd(0, Int32(EFD_NONBLOCK | EFD_CLOEXEC))
        var ev = epoll_event(events: EPOLLIN.rawValue, data: epoll_data_t(fd: -1))
        epoll_ctl(epFd, EPOLL_CTL_ADD, wakeFd, &ev)
        #endif

        pthread_cond_init(&diskCond, nil)
        for _ in 0..<4 {
            spawnBackgroundThread { [weak self] in
                self?.diskWorkerLoop()
            }
        }
    }

    deinit {
        diskLock.withLock {
            shutdownFlag = true
            pthread_cond_broadcast(&diskCond)
        }
        pthread_cond_destroy(&diskCond)
        #if canImport(Darwin)
        close(kqFd)
        #else
        close(wakeFd)
        close(epFd)
        #endif
    }

    private func wakeOS() {
        #if canImport(Darwin)
        var trig = kevent(
            ident: 1,
            filter: Int16(EVFILT_USER),
            flags: 0,
            fflags: UInt32(NOTE_TRIGGER),
            data: 0,
            udata: nil
        )
        kevent(kqFd, &trig, 1, nil, 0, nil)
        #else
        var one: UInt64 = 1
        _ = write(wakeFd, &one, MemoryLayout<UInt64>.size)
        #endif
    }

    private func diskWorkerLoop() {
        while true {
            diskLock.lock() // scan:allow DOD24 lock guards only the condvar/queue pop; pread/pwrite runs unlocked
            while diskReqHead >= diskReqQueue.count && !shutdownFlag {
                pthread_cond_wait(&diskCond, &diskLock.mtx)
            }
            if shutdownFlag && diskReqHead >= diskReqQueue.count {
                diskLock.unlock()
                break
            }
            let item = diskReqQueue[diskReqHead]
            diskInFlight[ObjectIdentifier(item)] = item // scan:allow DOD05 one identity insert per disk request; in-flight tasks must remain collector roots
            diskReqHead += 1
            if diskReqHead >= diskReqQueue.count {
                diskReqQueue.removeAll(keepingCapacity: true)
                diskReqHead = 0
            } else if diskReqHead > 64 && diskReqHead * 2 >= diskReqQueue.count {
                diskReqQueue.removeFirst(diskReqHead)
                diskReqHead = 0
            }
            diskLock.unlock()

            if item.fdCopy < 0 {
                item.ioRes = -1
                item.ioErrno = EBADF
            } else if item.isWrite {
                item.ioRes = pwrite(item.fdCopy, item.buf.ptr.advanced(by: item.off), item.len, item.offsetCopy)
                item.ioErrno = errno
                _ = close(item.fdCopy)
            } else {
                item.ioRes = pread(item.fdCopy, item.buf.ptr.advanced(by: item.off), item.len, item.offsetCopy)
                item.ioErrno = errno
                _ = close(item.fdCopy)
            }

            diskLock.withLock {
                diskInFlight.removeValue(forKey: ObjectIdentifier(item))
                diskDoneQueue.reserveCapacity(diskDoneQueue.count + 1)
                diskDoneQueue.append(item)
            }
            wakeOS()
        }
    }

    func enqueueDiskWork(_ item: DiskWorkItem) {
        diskLock.withLock {
            parkedIoCount += 1
            diskReqQueue.append(item)
            pthread_cond_signal(&diskCond)
        }
    }

    @inline(__always)
    func enqueueReady(_ task: VMTask) {
        readyQueue.append(task)
    }

    @inline(__always)
    func popReady() -> VMTask? {
        guard readyHead < readyQueue.count else {
            if !readyQueue.isEmpty {
                readyQueue.removeAll(keepingCapacity: true)
                readyHead = 0
            }
            return nil
        }
        let t = readyQueue[readyHead]
        readyHead += 1
        if readyHead == readyQueue.count {
            readyQueue.removeAll(keepingCapacity: true)
            readyHead = 0
        }
        return t
    }

    private func ensureSlot(_ fd: Int32) {
        let idx = Int(fd)
        if idx >= fdSlots.count {
            let newCap = max(idx + 32, fdSlots.count * 2)
            fdSlots.append(contentsOf: repeatElement(FdSlot(), count: newCap - fdSlots.count))
        }
    }

    #if !canImport(Darwin)
    private func syncEpollFd(_ fd: Int32) {
        let idx = Int(fd)
        var events: UInt32 = 0
        if fdSlots[idx].readWaiter != nil { events |= EPOLLIN.rawValue }
        if fdSlots[idx].writeWaiter != nil { events |= EPOLLOUT.rawValue }

        if events == 0 {
            if fdSlots[idx].registered {
                epoll_ctl(epFd, EPOLL_CTL_DEL, fd, nil)
                fdSlots[idx].registered = false
            }
        } else {
            var ev = epoll_event(events: events | EPOLLONESHOT.rawValue, data: epoll_data_t(fd: fd))
            if !fdSlots[idx].registered {
                if epoll_ctl(epFd, EPOLL_CTL_ADD, fd, &ev) == 0 {
                    fdSlots[idx].registered = true
                }
            } else {
                epoll_ctl(epFd, EPOLL_CTL_MOD, fd, &ev)
            }
        }
    }
    #endif

    func parkIo(_ pio: PendingIo) {
        if pio.op == .timer {
            parkedIoCount += 1
            // Sleep always carries an absolute deadline; the heap holds it.
            timerHeap.insert(pio)
            return
        }
        ensureSlot(pio.fd)
        let idx = Int(pio.fd)
        let isRead: Bool
        switch pio.op {
        case .tlsHandshake, .tlsRead, .tlsWrite:
            isRead = !pio.wantWrite
        default:
            isRead = (pio.op == .read || pio.op == .accept)
        }
        // FdSlot stores one waiter per direction. A second park in the same
        // direction would silently orphan the first task, so reject the new
        // waiter with :busy and leave the existing one intact. The stream is
        // not closed. Every legitimate re-park clears its slot before calling
        // parkIo again.
        if (isRead && fdSlots[idx].readWaiter != nil) ||
           (!isRead && fdSlots[idx].writeWaiter != nil) {
            finishPending(pio, pio.task.vm.makeErr(
                "busy", "stream already has a pending I/O operation"))
            return
        }
        parkedIoCount += 1
        if pio.deadlineMs > 0 { timerHeap.insert(pio) }
        if isRead {
            fdSlots[idx].readWaiter = pio
        } else {
            fdSlots[idx].writeWaiter = pio
        }

        #if canImport(Darwin)
        var kev = kevent(
            ident: UInt(pio.fd),
            filter: Int16(isRead ? EVFILT_READ : EVFILT_WRITE),
            flags: UInt16(EV_ADD | EV_ONESHOT),
            fflags: 0,
            data: 0,
            udata: nil
        )
        kevent(kqFd, &kev, 1, nil, 0, nil)
        #else
        syncEpollFd(pio.fd)
        #endif
    }

    func cancelFd(_ fd: Int32) {
        guard fd >= 0, Int(fd) < fdSlots.count else { return }
        let idx = Int(fd)
        let rw = fdSlots[idx].readWaiter
        let ww = fdSlots[idx].writeWaiter
        fdSlots[idx].readWaiter = nil
        fdSlots[idx].writeWaiter = nil
        #if !canImport(Darwin)
        if fdSlots[idx].registered {
            epoll_ctl(epFd, EPOLL_CTL_DEL, fd, nil)
            fdSlots[idx].registered = false
        }
        #endif
        for waiter in [rw, ww] {
            guard let pio = waiter else { continue }
            // Cancellation removes the deadline entry exactly once. If it was
            // already removed (readiness won), this is a guarded no-op.
            timerHeap.remove(pio)
            if parkedIoCount > 0 { parkedIoCount -= 1 }
            let task = pio.task
            task.regs[task.pendingDstReg] = task.vm.makeErr("closed", "stream closed while I/O pending")
            enqueueReady(task)
        }
    }

    private func finishPending(_ pio: PendingIo, _ res: Val) {
        // A waiter that is completing owns no timer: remove its entry before
        // the result is visible, so no later poll can fire the same waiter.
        timerHeap.remove(pio)
        pio.task.regs[pio.task.pendingDstReg] = res
        enqueueReady(pio.task)
    }

    private func completePending(_ pio: PendingIo) {
        // Readiness or expiry popped/removed the entry at the call site for
        // fd expiry; this covers readiness, accept/TLS re-parks, and direct
        // completions. Re-parking inserts a fresh entry with the same absolute
        // deadline, so the operation never gains a new budget.
        timerHeap.remove(pio)
        if parkedIoCount > 0 { parkedIoCount -= 1 }
        let res: Val?
        switch pio.op {
        case .accept:       res = completeAccept(pio)
        case .connect:      res = completeConnect(pio)
        case .read:         res = completeRead(pio)
        case .write:        res = completeWrite(pio)
        case .tlsHandshake: res = completeTLSHandshake(pio)
        case .tlsRead:      res = completeTLSRead(pio)
        case .tlsWrite:     res = completeTLSWrite(pio)
        case .timer:        res = .kw(pio.task.vm.kwOk)
        }
        if let res { finishPending(pio, res) }
    }

    /// Accept ownership is transferred into the returned StreamObj, or closed
    /// on the TLS-wrap failure path. The reactor never retains the raw cfd
    /// after this function returns.
    private func completeAccept(_ pio: PendingIo) -> Val? {
        let vm = pio.task.vm
        var addr = sockaddr_storage()
        var alen = socklen_t(MemoryLayout<sockaddr_storage>.size)
        let cfd = withUnsafeMutablePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                accept(pio.fd, sa, &alen)
            }
        }
        guard cfd >= 0 else {
            if errno == EAGAIN || errno == EWOULDBLOCK {
                parkIo(pio)
                return nil
            }
            return vm.makeErr("accept-err", swiftString(cString: strerror(errno)))
        }
        setNonBlocking(cfd)
        let cs = StreamObj(kind: .tcp, fd: cfd, caps: [.readable, .writable, .zeroCopy], reactor: self)
        if let listener = pio.stream, let ctx = listener.sslCtx {
            guard let ssl = tlsWrapAccepted(ctx: ctx, fd: cfd) else {
                cs.closeSafely()
                return vm.makeErr("tls-accept", "SSL_new failed")
            }
            cs.ssl = ssl
            cs.ioTimeoutMs = listener.ioTimeoutMs
            parkIo(PendingIo(
                fd: cfd, op: .tlsHandshake, task: pio.task, stream: cs,
                deadlineMs: listener.ioTimeoutMs > 0 ? monotonicNowMs() + listener.ioTimeoutMs : 0,
                serverMode: true))
            return nil
        }
        return .obj(cs)
    }

    private func completeConnect(_ pio: PendingIo) -> Val? {
        var soErr: Int32 = 0
        var slen = socklen_t(MemoryLayout<Int32>.size)
        getsockopt(pio.fd, SOL_SOCKET, SO_ERROR, &soErr, &slen)
        if soErr == 0, let s = pio.stream { return .obj(s) }
        return pio.task.vm.makeErr("connect-err", swiftString(cString: strerror(soErr)))
    }

    private func completeRead(_ pio: PendingIo) -> Val? {
        guard let buf = pio.buf else { return .nil }
        let n = recv(pio.fd, buf.ptr.advanced(by: pio.off), pio.len, 0)
        if n >= 0 { return .u64(UInt64(n)) }
        if errno == EAGAIN || errno == EWOULDBLOCK {
            parkIo(pio)
            return nil
        }
        return pio.task.vm.makeErr("io-read", swiftString(cString: strerror(errno)))
    }

    private func completeWrite(_ pio: PendingIo) -> Val? {
        guard let buf = pio.buf else { return .nil }
        let n = send(pio.fd, buf.ptr.advanced(by: pio.off), pio.len, 0)
        if n >= 0 { return .u64(UInt64(n)) }
        if errno == EAGAIN || errno == EWOULDBLOCK {
            parkIo(pio)
            return nil
        }
        return pio.task.vm.makeErr("io-write", swiftString(cString: strerror(errno)))
    }

    private func completeTLSHandshake(_ pio: PendingIo) -> Val? {
        let vm = pio.task.vm
        guard let s = pio.stream, let ssl = s.ssl else {
            return vm.makeErr("tls-state", "TLS stream has no SSL object")
        }
        let rc = pio.serverMode ? SSL_accept(ssl) : SSL_connect(ssl)
        if rc != 1 {
            let err = SSL_get_error(ssl, rc)
            if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                pio.wantWrite = (err == SSL_ERROR_WANT_WRITE)
                parkIo(pio)
                return nil
            }
            s.closeSafely()
            return vm.makeErr("tls-handshake", tlsErrorText(ssl))
        }
        let verify = SSL_get_verify_result(ssl)
        let peerCheck = (SSL_get_verify_mode(ssl) & SSL_VERIFY_PEER) != 0
        let pinOK = tlsPinsMatch(ssl, s.tlsPins)
        var ocspOK = true
        var ocspError = ""
        if s.tlsOCSPMode != 0 {
            var buffer = [CChar](repeating: 0, count: 256)
            let rc = buffer.withUnsafeMutableBufferPointer { buf in
                lisp_ssl_ocsp_check(ssl, s.tlsOCSPMode == 2 ? 1 : 0,
                                    buf.baseAddress, buf.count)
            }
            if rc != 1 {
                ocspOK = false
                var bytes: [UInt8] = []
                bytes.reserveCapacity(buffer.count)
                for ch in buffer {
                    if ch == 0 { break }
                    bytes.append(UInt8(bitPattern: ch))
                }
                ocspError = String(decoding: bytes, as: UTF8.self)
            }
        }
        if (!peerCheck || verify == X509_V_OK) && pinOK && ocspOK { return .obj(s) }
        if !pinOK {
            s.closeSafely()
            return vm.makeErr("tls-pin", "certificate public-key pin mismatch")
        }
        if !ocspOK {
            s.closeSafely()
            return vm.makeErr("tls-ocsp", ocspError.isEmpty ? "OCSP verification failed" : ocspError)
        }
        s.closeSafely()
        return vm.makeErr("tls-verify", "certificate verification failed (\(verify))")
    }

    private func completeTLSRead(_ pio: PendingIo) -> Val? {
        guard let s = pio.stream, let ssl = s.ssl, let buf = pio.buf else {
            return pio.task.vm.makeErr("tls-state", "TLS read has no SSL object")
        }
        let ask = Int32(min(pio.len, Int(Int32.max)))
        let n = SSL_read(ssl, buf.ptr.advanced(by: pio.off), ask)
        if n > 0 { return .u64(UInt64(n)) }
        let err = SSL_get_error(ssl, n)
        if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
            pio.wantWrite = (err == SSL_ERROR_WANT_WRITE)
            parkIo(pio)
            return nil
        }
        if err == SSL_ERROR_ZERO_RETURN { return .u64(0) }
        s.closeSafely()
        return pio.task.vm.makeErr("tls-read", tlsErrorText(ssl))
    }

    private func completeTLSWrite(_ pio: PendingIo) -> Val? {
        guard let s = pio.stream, let ssl = s.ssl, let buf = pio.buf else {
            return pio.task.vm.makeErr("tls-state", "TLS write has no SSL object")
        }
        let ask = Int32(min(pio.len, Int(Int32.max)))
        let n = SSL_write(ssl, buf.ptr.advanced(by: pio.off), ask)
        if n > 0 { return .u64(UInt64(n)) }
        let err = SSL_get_error(ssl, n)
        if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
            pio.wantWrite = (err == SSL_ERROR_WANT_WRITE)
            parkIo(pio)
            return nil
        }
        s.closeSafely()
        return pio.task.vm.makeErr("tls-write", tlsErrorText(ssl))
    }

    private func drainDiskCompletions() {
        let completed: [DiskWorkItem] = diskLock.withLock {
            let items = diskDoneQueue
            diskDoneQueue.removeAll(keepingCapacity: true)
            return items
        }

        for wi in completed { // scan:allow DOD01 DiskWorkItem AoS is bounded by queue depth and written once
            if parkedIoCount > 0 { parkedIoCount -= 1 }
            let task = wi.task
            let vm = task.vm
            let res: Val
            if wi.ioRes >= 0 {
                if wi.ioRes < wi.len {
                    diskLock.withLock {
                        wi.stream.offset -= UInt64(wi.len - wi.ioRes)
                    }
                }
                res = .u64(UInt64(wi.ioRes))
            } else {
                res = vm.makeErr("disk-io", swiftString(cString: strerror(wi.ioErrno)))
            }
            task.regs[task.pendingDstReg] = res
            enqueueReady(task)
        }
    }

    /// Fires every deadline whose absolute time has arrived, earliest first.
    /// The heap is keyed by `(deadlineMs, sequence)`, so equal deadlines fire
    /// in park order. A waiter completed by readiness first has already been
    /// removed from the heap and cannot fire here.
    private func expireDueTimers(now: UInt64) {
        while let head = timerHeap.peek, head.deadlineMs <= now {
            guard let pio = timerHeap.popMin() else { break }
            if pio.op == .timer {
                completePending(pio)
            } else {
                expireFdWaiter(pio)
            }
        }
    }

    /// Completes one expired fd waiter: clears its slot direction, writes the
    /// N1 timeout error, wakes the task, then closes the stream once. The
    /// sibling direction (if any) is woken `:closed` by `closeSafely` →
    /// `cancelFd`, which also removes its heap entry.
    private func expireFdWaiter(_ pio: PendingIo) {
        let idx = Int(pio.fd)
        if idx >= 0, idx < fdSlots.count {
            if fdSlots[idx].readWaiter === pio { fdSlots[idx].readWaiter = nil }
            if fdSlots[idx].writeWaiter === pio { fdSlots[idx].writeWaiter = nil }
            #if !canImport(Darwin)
            // With no sibling left the fd has no remaining interest; drop the
            // epoll registration for this fd instead of scanning every slot.
            if fdSlots[idx].readWaiter == nil && fdSlots[idx].writeWaiter == nil {
                syncEpollFd(pio.fd)
            }
            #endif
        }
        if parkedIoCount > 0 { parkedIoCount -= 1 }
        let task = pio.task
        task.regs[task.pendingDstReg] = task.vm.makeErr("timeout", "I/O exceeded its deadline")
        enqueueReady(task)
        pio.stream?.closeSafely()
    }

    func pollOS(timeoutMs: Int) { // scan:allow function-length,complexity reactor event loop; split is a readability follow-up
        let now = monotonicNowMs()
        expireDueTimers(now: now)
        var nextTimerMs = timeoutMs
        if let head = timerHeap.peek {
            if head.deadlineMs <= now {
                nextTimerMs = 0
            } else {
                let rem = Int(head.deadlineMs - now)
                if nextTimerMs < 0 || rem < nextTimerMs { nextTimerMs = rem }
            }
        }

        drainDiskCompletions()
        if readyHead < readyQueue.count { nextTimerMs = 0 }

        #if canImport(Darwin)
        var events = [KEvent](repeating: KEvent(), count: 64)
        var ts = timespec()
        let nev: Int32
        if nextTimerMs >= 0 {
            ts.tv_sec = nextTimerMs / 1000
            ts.tv_nsec = (nextTimerMs % 1000) * 1_000_000
            nev = kevent(kqFd, nil, 0, &events, 64, &ts)
        } else {
            nev = kevent(kqFd, nil, 0, &events, 64, nil)
        }
        if nev > 0 {
            for idx in 0..<Int(nev) {
                let ev = events[idx]
                if ev.filter == Int16(EVFILT_USER) { continue }
                let fd = Int(ev.ident)
                guard fd >= 0 && fd < fdSlots.count else { continue }
                if ev.filter == Int16(EVFILT_READ), let pio = fdSlots[fd].readWaiter {
                    fdSlots[fd].readWaiter = nil
                    completePending(pio)
                } else if ev.filter == Int16(EVFILT_WRITE), let pio = fdSlots[fd].writeWaiter {
                    fdSlots[fd].writeWaiter = nil
                    completePending(pio)
                }
            }
        }
        #else
        var events = [epoll_event](repeating: epoll_event(), count: 64)
        let nev = epoll_wait(epFd, &events, 64, Int32(nextTimerMs))
        if nev > 0 {
            for idx in 0..<Int(nev) {
                let fd = events[idx].data.fd
                if fd < 0 {
                    var val: UInt64 = 0
                    _ = read(wakeFd, &val, MemoryLayout<UInt64>.size)
                    continue
                }
                let slotIdx = Int(fd)
                guard slotIdx >= 0 && slotIdx < fdSlots.count else { continue }
                let evf = events[idx].events
                let rw = (evf & (EPOLLIN.rawValue | EPOLLERR.rawValue | EPOLLHUP.rawValue)) != 0 ? fdSlots[slotIdx].readWaiter : nil
                let ww = (evf & (EPOLLOUT.rawValue | EPOLLERR.rawValue | EPOLLHUP.rawValue)) != 0 ? fdSlots[slotIdx].writeWaiter : nil
                if rw != nil { fdSlots[slotIdx].readWaiter = nil }
                if ww != nil { fdSlots[slotIdx].writeWaiter = nil }
                syncEpollFd(fd)
                if let rw { completePending(rw) }
                if let ww { completePending(ww) }
            }
        }
        #endif

        drainDiskCompletions()
    }

    func debugWaiters() -> String {
        var out = "waiters:"
        for i in 0..<fdSlots.count {
            if let r = fdSlots[i].readWaiter {
                out += " R(fd=\(i),op=\(r.op),dst=\(r.task.pendingDstReg))" // scan:allow DOD06 debugWaiters is opt-in diagnostics, not a hot path
            }
            if let w = fdSlots[i].writeWaiter {
                out += " W(fd=\(i),op=\(w.op),dst=\(w.task.pendingDstReg))"
            }
        }
        out += " timers=\(timerHeap.count) parked=\(parkedIoCount) active=\(activeTasks)"
        return out
    }

    /// Conservative roots for the cycle collector: every task that could
    /// still execute, write a result register, or own a pending continuation.
    /// Consumed ready-queue slots are included too; retaining a finished task
    /// for one collection is safer than guessing that it is unreachable.
    func cycleRootTasks(into out: inout [VMTask]) {
        if readyHead < readyQueue.count {
            for i in readyHead..<readyQueue.count { out.append(readyQueue[i]) }
        }
        for slot in fdSlots {
            if let waiter = slot.readWaiter { out.append(waiter.task) }
            if let waiter = slot.writeWaiter { out.append(waiter.task) }
        }
        for pending in timerHeap.entries { out.append(pending.pio.task) }
        diskLock.withLock {
            if diskReqHead < diskReqQueue.count {
                for i in diskReqHead..<diskReqQueue.count { out.append(diskReqQueue[i].task) }
            }
            for (_, item) in diskInFlight { out.append(item.task) }
            for item in diskDoneQueue { out.append(item.task) }
        }
    }

    func run(rootTask: VMTask) -> Val {
        var rootResult: Val = .nil
        var rootDone = false
        var idlePolls = 0
        let debugReactor = getenv("PRISTINE_REACTOR_DEBUG") != nil
        // Run until *this* top-level form completes. Spawned tasks (services,
        // clients) remain registered in activeTasks and continue on the next
        // form, instead of deadlocking evalSource waiting for a long-lived
        // service before later forms can start their clients.
        while !rootDone && activeTasks > 0 {
            while !rootDone, let task = popReady() {
                if debugReactor {
                    let nm = task.vm.symName(task.frames[0].closure.proto.nameSym) // scan:allow DOD22 reactor debug tracing only
                    let ti = task.frames.count - 1
                    let top = task.frames[ti]
                    let tnm = task.vm.symName(top.closure.proto.nameSym)
                    let trace = "exec task \(nm) frames=\(task.frames.count) top=\(tnm) " + // scan:allow DOD06 debug trace only
                        "topPc=\(top.pc) topBase=\(top.baseReg) regs=\(task.regs.count) " +
                        "root=\(task === rootTask)\n"
                    fputsStderr(trace)
                }
                let st = task.vm.exec(task: task, budget: 4096)
                if debugReactor {
                    fputsStderr("  -> \(st)\n")
                }
                if st == .done || st == .err {
                    activeTasks -= 1
                    if task === rootTask {
                        rootResult = task.result
                        rootDone = true
                    }
                } else {
                    // A budget yield or parked I/O. This is a safe point: no
                    // interpreter or C builtin frame is active, and the task
                    // is in a reactor queue. The collector only does work when
                    // the candidate registry grew since the last collection.
                    task.vm.maybeCollectAtYield()
                }
            }
            if rootDone { break }
            if activeTasks > 0 && parkedIoCount > 0 {
                idlePolls += 1
                if debugReactor && idlePolls % 200 == 0 {
                    fputsStderr("reactor idle: \(debugWaiters())\n")
                }
                pollOS(timeoutMs: readyHead < readyQueue.count ? 0 : 10)
            } else if activeTasks > 0 && readyHead >= readyQueue.count {
                break
            }
        }
        return rootResult
    }
}

/* ============================================================================
 * 7. CENTRAL VM STATE, EXECUTION LOOP & DYNAMIC C FFI DISPATCH
 * ============================================================================ */

final class VM {
    var internNames: [String] = []
    var internLookup: [String: UInt32] = [:]

    // Byte-keyed intern table for the reader. This avoids constructing a
    // temporary String for every symbol token; Strings are created only when a
    // new symbol is registered. Open addressing keeps lookup allocation-free.
    private var internBytePool: [UInt8] = []
    private var internByteOffsets: [Int] = []
    private var internByteLengths: [Int] = []
    private var internByteSlots: [Int32] = []
    private var internByteMask: Int = 0

    // O(1) Direct-Indexed Globals keyed by symId
    var globalSlots: [Val] = Array(repeating: .nil, count: 512)
    var globalBound: [Bool] = Array(repeating: false, count: 512)

    var macros: [UInt32: ClosureObj] = [:]
    var hygieneCounter: UInt64 = 0
    /// Trusted by default; the CLI installs a safe policy for script/-e runs
    /// unless `--trusted` is supplied. Library embedders can set this directly.
    var policy: SecurityPolicy = .trusted
    /// Process-wide `--require-revocation`: TLS client connections default to
    /// hard OCSP unless a CRL is supplied, and server contexts that verify
    /// client certificates require a CRL. Per-connection options can tighten
    /// but not silently disable this policy.
    var requireRevocation = false
    /// Independent safety bound for the recursive macro expander; the reader
    /// bound alone cannot protect direct VM/AST callers.
    let maxExpandDepth = 2048
    var expandDepth = 0
    /// Number of error values created. `--strict-errors` uses this as a
    /// conservative batch-mode signal even when a later builtin consumes the
    /// error value (e.g. `(println (/ 1 0))`).
    var errorCount: UInt64 = 0
    var activeEr: ErSession?

    var structs: [StructDesc] = []
    var dlHandles: [UnsafeMutableRawPointer] = []
    /// Set while the embedded core stdlib is evaluated. Prelude globals are
    /// long-lived implementation values, not user data; tracking them would
    /// keep the registry non-empty forever and force scans of the live graph
    /// on every program. Any later mutation of a prelude container registers
    /// it normally through the mutation hook.
    var suppressGlobalTracking: Bool = false
    /// Set once a raw C-FFI escape hatch is used (`def-c-lib`, `struct/ptr`,
    /// `buf/ptr`, or an actual FFI call). C code can retain arbitrary `Val`
    /// object pointers outside the visible object graph, so cycle collection
    /// becomes unsafe and reports `abortedUncertain` instead of guessing.
    var ffiInUse: Bool = false
    /// ARC-cycle tracking. The registry holds weak entries, so it never keeps
    /// a mutable container alive on its own. Collection happens only at
    /// top-level form boundaries, reactor yield boundaries, or through the
    /// explicit `gc/collect` builtin.
    let cycleRegistry = CycleRegistry()
    var cycleTotals = CycleTotals()
    var cycleLastStats = CycleCollectionStats()
    var cycleFormsSinceCollection = 0
    var cycleRegistryCountAtLastCollection = 0
    /// Feature modules register on first use. This keeps startup small while
    /// preserving the same global namespace and call syntax.
    private var lazyModules: Set<String> = []
    private var lazyModuleChecked: [Bool] = []

    weak var reactor: Reactor?

    // Cached common symbol & keyword IDs
    var symQuote: UInt32 = 0, symQuasiquote: UInt32 = 0, symUnquote: UInt32 = 0, symUnquoteSplicing: UInt32 = 0
    var symDef: UInt32 = 0, symDefn: UInt32 = 0, symFn: UInt32 = 0, symLet: UInt32 = 0, symIf: UInt32 = 0, symDo: UInt32 = 0
    var symLoop: UInt32 = 0, symRecur: UInt32 = 0, symMatch: UInt32 = 0, symWith: UInt32 = 0, symTryVal: UInt32 = 0
    var symOk: UInt32 = 0, symErr: UInt32 = 0, symIsErr: UInt32 = 0, symDefSyntax: UInt32 = 0, symDefStruct: UInt32 = 0
    var symDefCLib: UInt32 = 0, symDefService: UInt32 = 0, symQuery: UInt32 = 0
    var symSpawn: UInt32 = 0, symThreadLast: UInt32 = 0, symThreadErr: UInt32 = 0
    var symWhen: UInt32 = 0, symUnless: UInt32 = 0, symCond: UInt32 = 0
    var symArray: UInt32 = 0, symHashMap: UInt32 = 0, symHashSet: UInt32 = 0
    var symMakeGraph: UInt32 = 0, symMakeTree: UInt32 = 0
    var symU8Arr: UInt32 = 0, symI64Arr: UInt32 = 0, symF64Arr: UInt32 = 0
    var symUnderscore: UInt32 = 0
    var symAmp: UInt32 = 0, symIterReduce: UInt32 = 0, symIterIntoArray: UInt32 = 0
    var symIterStep: UInt32 = 0
    var symGet: UInt32 = 0
    var symMapTmp: UInt32 = 0
    var symVecTmp: UInt32 = 0
    var symTopLevel: UInt32 = 0
    var symErSpliceAppend: UInt32 = 0
    var symArrayPush: UInt32 = 0
    var symAdd: UInt32 = 0, symSub: UInt32 = 0, symMul: UInt32 = 0, symDiv: UInt32 = 0, symMod: UInt32 = 0
    var symEq: UInt32 = 0, symLt: UInt32 = 0, symLe: UInt32 = 0, symGt: UInt32 = 0, symGe: UInt32 = 0
    var symHasQuestion: [Bool] = []

    var kwOnErr: UInt32 = 0, kwKeys: UInt32 = 0, kwElse: UInt32 = 0, kwWhen: UInt32 = 0
    var kwIterDone: UInt32 = 0, kwOk: UInt32 = 0
    var kwListen: UInt32 = 0, kwHandler: UInt32 = 0, kwAcceptLimit: UInt32 = 0
    var kwShortestPath: UInt32 = 0, kwBfs: UInt32 = 0, kwWhere: UInt32 = 0

    init(reactor: Reactor) {
        self.reactor = reactor
        registerCachedSymbols()
        registerCoreModules()
    }

    deinit {
        for h in dlHandles {
            dlclose(h)
        }
    }

    @inline(__always)
    private func internByteHash(_ bytes: UnsafeBufferPointer<UInt8>) -> UInt64 {
        var h: UInt64 = 0xcbf29ce484222325
        for byte in bytes {
            h ^= UInt64(byte)
            h = h &* 0x100000001b3
        }
        return h
    }

    @inline(__always)
    private func internByteHash(offset: Int, length: Int) -> UInt64 {
        var h: UInt64 = 0xcbf29ce484222325
        var i = 0
        while i < length {
            h ^= UInt64(internBytePool[offset + i])
            h = h &* 0x100000001b3
            i += 1
        }
        return h
    }

    private func rehashInternBytes(_ capacity: Int) {
        var slots = [Int32](repeating: 0, count: capacity)
        let mask = capacity - 1
        for id in 0..<internByteOffsets.count {
            let hash = internByteHash(offset: internByteOffsets[id], length: internByteLengths[id])
            var slot = Int(hash & UInt64(mask))
            while slots[slot] != 0 { slot = (slot + 1) & mask }
            slots[slot] = Int32(id + 1)
        }
        internByteSlots = slots
        internByteMask = mask
    }

    private func ensureInternByteTable() {
        if internByteSlots.isEmpty {
            rehashInternBytes(1024)
        } else if internByteOffsets.count >= internByteSlots.count / 2 {
            rehashInternBytes(internByteSlots.count * 2)
        }
    }

    private func insertInternBytes(_ id: Int, _ s: String) {
        ensureInternByteTable()
        let offset = internBytePool.count
        internBytePool.append(contentsOf: s.utf8)
        internByteOffsets.append(offset)
        internByteLengths.append(s.utf8.count)
        let hash = internByteHash(offset: offset, length: s.utf8.count)
        var slot = Int(hash & UInt64(internByteMask))
        while internByteSlots[slot] != 0 { slot = (slot + 1) & internByteMask }
        internByteSlots[slot] = Int32(id + 1)
    }

    private func lookupInternBytes(_ bytes: UnsafeBufferPointer<UInt8>) -> Int? {
        if internByteSlots.isEmpty { return nil }
        var slot = Int(internByteHash(bytes) & UInt64(internByteMask))
        while true {
            let entry = internByteSlots[slot]
            if entry == 0 { return nil }
            let id = Int(entry) - 1
            if internByteLengths[id] == bytes.count {
                let offset = internByteOffsets[id]
                var i = 0
                var equal = true
                while i < bytes.count {
                    if internBytePool[offset + i] != bytes[i] { equal = false; break }
                    i += 1
                }
                if equal { return id }
            }
            slot = (slot + 1) & internByteMask
        }
    }

    func intern(_ s: String) -> UInt32 {
        if let id = internLookup[s] { return id }
        let id = UInt32(internNames.count)
        internNames.append(s)
        symHasQuestion.append(s.hasSuffix("?"))
        internLookup[s] = id
        insertInternBytes(Int(id), s)
        if Int(id) >= globalSlots.count {
            let newCap = max(Int(id) + 64, globalSlots.count * 2)
            globalSlots.append(contentsOf: repeatElement(.nil, count: newCap - globalSlots.count))
            globalBound.append(contentsOf: repeatElement(false, count: newCap - globalBound.count))
        }
        return id
    }

    func intern(bytes: UnsafeBufferPointer<UInt8>) -> UInt32 {
        if let id = lookupInternBytes(bytes) { return UInt32(id) }
        return intern(String(decoding: bytes, as: UTF8.self)) // scan:allow self-recursion this is the String overload, not a recursive call
    }

    func intern(bytes: ArraySlice<UInt8>) -> UInt32 {
        let result = bytes.withContiguousStorageIfAvailable { buffer -> UInt32 in
            intern(bytes: buffer) // scan:allow self-recursion ArraySlice overload delegates to the buffer overload
        }
        return result ?? intern(String(decoding: bytes, as: UTF8.self))
    }

    @inline(__always)
    func symName(_ id: UInt32) -> String {
        Int(id) < internNames.count ? internNames[Int(id)] : ""
    }

    @inline(__always)
    func setGlobal(_ symId: UInt32, _ val: Val) {
        let idx = Int(symId)
        if idx >= globalSlots.count {
            let newCap = max(idx + 64, globalSlots.count * 2)
            globalSlots.append(contentsOf: repeatElement(.nil, count: newCap - globalSlots.count))
            globalBound.append(contentsOf: repeatElement(false, count: newCap - globalBound.count))
        }
        if !suppressGlobalTracking {
            let oldValue = globalSlots[idx]
            globalSlots[idx] = val
            globalBound[idx] = true
            if oldValue.tag == .obj { trackOverwrittenGlobal(oldValue) }
            if val.tag == .obj { trackGlobalAssignment(val) }
            return
        }
        globalSlots[idx] = val
        globalBound[idx] = true
    }

    func registerModule(namespace ns: String, _ entries: [(String, LispCFn)]) {
        for (name, fn) in entries {
            let full = ns.isEmpty ? name : "\(ns)/\(name)"
            setGlobal(intern(full), .cfunc(fn))
        }
    }

    func makeErr(_ kwName: String, _ msg: String) -> Val {
        errorCount &+= 1
        let kw = intern(kwName)
        let e = ErrObj(codeKw: kw, message: msg)
        return Val(tag: .obj, flags: ValFlags.err, aux: kw, bits: 0, obj: e)
    }

    func formatVal(_ v: Val, depth: Int = 0) -> String { // scan:allow function-length diagnostic formatter; depth is bounded
        if depth > 2048 { return "#<depth-limit>" }
        if v.isErr {
            if let e = v.obj as? ErrObj {
                return "(err :\(symName(e.codeKw)) \"\(e.message)\")"
            }
            return "(err :\(symName(v.aux)))"
        }
        switch v.tag {
        case .nilVal: return "nil"
        case .bool:   return v.bits != 0 ? "true" : "false"
        case .i8:     return "\(Int8(truncatingIfNeeded: v.asI64))i8"
        case .i16:    return "\(Int16(truncatingIfNeeded: v.asI64))i16"
        case .i32:    return "\(Int32(truncatingIfNeeded: v.asI64))i32"
        case .i64:    return "\(v.asI64)"
        case .u8:     return "\(UInt8(truncatingIfNeeded: v.asU64))u8" // scan:allow narrowing formatting a u8 value intentionally truncates to 8 bits
        case .u16:    return "\(UInt16(truncatingIfNeeded: v.asU64))u16"
        case .u32:    return "\(UInt32(truncatingIfNeeded: v.asU64))u32"
        case .u64:    return "\(v.asU64)u64"
        case .f32:    return "\(Float(v.asF64))f32"
        case .f64:    return "\(v.asF64)"
        case .ptr:    return "#<ptr 0x\(String(v.bits, radix: 16))>"
        case .cfunc:  return "#<cfunc>"
        case .sym:    return symName(v.aux) // scan:allow DOD22 formatVal symbol names are the output
        case .kw:     return ":\(symName(v.aux))"
        case .obj:
            guard let o = v.obj else { return "nil" }
            if let s = o as? StrObj { return "\"\(s.str)\"" }
            if let w = o as? WeakRefObj { return w.target != nil ? "#<weak alive>" : "#<weak nil>" }
            if let a = o as? ArrayObj {
                var parts: [String] = []
                parts.reserveCapacity(a.items.count)
                for item in a.items { parts.append(formatVal(item, depth: depth + 1)) } // scan:allow self-recursion depth is explicitly bounded
                return "[" + parts.joined(separator: " ") + "]"
            }
            if let b = o as? ByteBufObj {
                return "#u8[len=\(b.len)\(b.backing != nil ? " view" : "")]"
            }
            if let m = o as? MapObj {
                let entries = m.pairs
                var pairs: [String] = []
                pairs.reserveCapacity(entries.count)
                for entry in entries {
                    var pair = formatVal(entry.key, depth: depth + 1)
                    pair.append(" ")
                    pair.append(contentsOf: formatVal(entry.value, depth: depth + 1))
                    pairs.append(pair)
                }
                pairs.sort() // scan:allow DOD15 map formatting sorts rendered entries for deterministic output
                return "{\(pairs.joined(separator: ", "))}"
            }
            if let s = o as? SetObj {
                var elems: [String] = []
                elems.reserveCapacity(s.set.count)
                for value in s.set { elems.append(formatVal(value, depth: depth + 1)) }
                elems.sort()
                return "#{\(elems.joined(separator: " "))}"
            }
            if let t = o as? TreeObj { return "#<avl-tree count=\(t.count)>" }
            if let g = o as? GraphObj { return "#<graph nodes=\(g.vertices.count)>" }
            if let st = o as? StructObj {
                var parts: [String] = []
                parts.reserveCapacity(st.desc.fields.count)
                for (i, f) in st.desc.fields.enumerated() {
                    parts.append(":\(symName(f.nameSym)) \(formatVal(st.slots[i], depth: depth + 1))") // scan:allow DOD06 diagnostics format at the output boundary
                }
                return "#\(symName(st.desc.typeSym)){\(parts.joined(separator: " "))}"
            }
            if let cl = o as? ClosureObj { return "#<fn \(symName(cl.proto.nameSym))>" }
            if o is CFfiObj { return "#<c-ffi>" }
            if o is IterObj { return "#<iter>" }
            if let sm = o as? StreamObj { return "#<stream fd=\(sm.fd)>" }
            if let e = o as? ErrObj { return "(err :\(symName(e.codeKw)) \"\(e.message)\")" }
            if let f = o as? LispFormattable { return f.lispFormat(self) }
            return "#<obj>"
        }
    }

    private func invokeCFfi(_ ffi: CFfiObj, _ args: UnsafeBufferPointer<Val>) -> Val {
        ffiInUse = true
        if policy.safe && !policy.allowFFI {
            return makeErr("policy-denied", "C FFI is disabled in safe mode")
        }
        guard args.count == ffi.argTypes.count else {
            return makeErr("ffi-arity", "C FFI argument count mismatch")
        }
        let addr = ffi.symAddr
        let argc = args.count

        if argc == 0 && ffi.retType == .i32 {
            // SAFETY: invokeCFfi validates argc/argTypes/retType against the
            // declared C signature before reinterpreting the dlsym address.
            let fn = unsafeBitCast(addr, to: (@convention(c) () -> Int32).self) // scan:allow unsafe-cast validated C signature
            return .i32(fn())
        }
        if argc == 1 && ffi.argTypes[0] == .i32 && ffi.retType == .i32 {
            let fn = unsafeBitCast(addr, to: (@convention(c) (Int32) -> Int32).self) // scan:allow unsafe-cast validated C signature
            return .i32(fn(Int32(truncatingIfNeeded: args[0].asI64)))
        }
        if argc == 1 && ffi.argTypes[0] == .u64 && ffi.retType == .u64 {
            let fn = unsafeBitCast(addr, to: (@convention(c) (UInt64) -> UInt64).self) // scan:allow unsafe-cast validated C signature
            return .u64(fn(args[0].asU64))
        }
        if argc == 1 && ffi.argTypes[0] == .ptr && ffi.retType == .u64 {
            let fn = unsafeBitCast(addr, to: (@convention(c) (UnsafeMutableRawPointer?) -> UInt64).self) // scan:allow unsafe-cast validated C signature
            return .u64(fn(args[0].asRawPtr))
        }
        if argc == 1 && ffi.argTypes[0] == .f64 && ffi.retType == .f64 {
            let fn = unsafeBitCast(addr, to: (@convention(c) (Double) -> Double).self) // scan:allow unsafe-cast validated C signature
            return .f64(fn(args[0].asF64))
        }
        if argc == 2 && ffi.argTypes[0] == .f64 && ffi.argTypes[1] == .f64 && ffi.retType == .f64 {
            let fn = unsafeBitCast(addr, to: (@convention(c) (Double, Double) -> Double).self) // scan:allow unsafe-cast validated C signature
            return .f64(fn(args[0].asF64, args[1].asF64))
        }
        if argc == 1 && ffi.argTypes[0] == .cstr && ffi.retType == .i32 {
            let s = (args[0].obj as? StrObj)?.str ?? ""
            let fn = unsafeBitCast(addr, to: (@convention(c) (UnsafePointer<CChar>) -> Int32).self) // scan:allow unsafe-cast validated C signature
            return .i32(s.withCString { fn($0) })
        }
        if argc == 3 && ffi.argTypes[0] == .ptr && ffi.argTypes[1] == .ptr &&
            ffi.argTypes[2] == .u64 && ffi.retType == .ptr {
            let fn = unsafeBitCast(addr, to: (@convention(c) (UnsafeMutableRawPointer?, UnsafeMutableRawPointer?, UInt64) -> UnsafeMutableRawPointer?).self) // scan:allow unsafe-cast validated C signature
            return .ptr(fn(args[0].asRawPtr, args[1].asRawPtr, args[2].asU64))
        }
        return makeErr("ffi-sig", "unsupported C FFI signature combination")
    }

    func checkFieldTag(_ expected: ValTag, _ v: Val) -> Bool {
        if expected == .nilVal { return true }
        if expected == .ptr { return v.tag == .ptr || v.tag == .nilVal || v.tag == .obj }
        if expected == .obj { return v.tag == .obj || v.tag == .nilVal }
        if expected.rawValue >= ValTag.u8.rawValue && expected.rawValue <= ValTag.u64.rawValue {
            if v.isUnsignedInt { return true }
            if v.isSignedInt { return v.asI64 >= 0 }
            return false
        }
        if expected.rawValue >= ValTag.i8.rawValue && expected.rawValue <= ValTag.i64.rawValue {
            if v.isUnsignedInt { return v.asU64 <= UInt64(Int64.max) }
            return v.isSignedInt
        }
        if expected == .f32 || expected == .f64 { return v.isNumber }
        return v.tag == expected
    }

    func structGetField(_ objV: Val, _ kwId: UInt32) -> Val {
        if let m = objV.obj as? MapObj {
            return m.get(.kw(kwId)) ?? .nil
        }
        guard let st = objV.obj as? StructObj else {
            return makeErr("type-error", "expected struct or map for field access")
        }
        guard let idx = st.desc.fieldLookup[kwId] else {
            return makeErr("unknown-field", symName(kwId))
        }
        return st.slots[idx]
    }

    func structSetField(_ objV: Val, _ kwId: UInt32, _ newVal: Val) -> Val {
        if let m = objV.obj as? MapObj {
            m.set(.kw(kwId), newVal)
            if newVal.tag == .obj && CycleGraph.valCanReachContainer(newVal) {
                trackCycleCandidate(m)
                trackStoredValue(newVal)
            }
            return newVal
        }
        guard let st = objV.obj as? StructObj else {
            return makeErr("type-error", "expected struct or map for mutation")
        }
        guard let idx = st.desc.fieldLookup[kwId] else {
            return makeErr("unknown-field", symName(kwId))
        }
        let f = st.desc.fields[idx]
        guard checkFieldTag(f.expectedTag, newVal) else {
            return makeErr("field-type-mismatch", symName(kwId))
        }
        st.slots[idx] = newVal
        if newVal.tag == .obj && CycleGraph.valCanReachContainer(newVal) {
            trackCycleCandidate(st)
            trackStoredValue(newVal)
        }
        let dst = st.rawLayout.advanced(by: f.offset)
        switch f.size {
        case 1: dst.storeBytes(of: UInt8(truncatingIfNeeded: newVal.asU64), as: UInt8.self)
        case 2: dst.storeBytes(of: UInt16(truncatingIfNeeded: newVal.asU64), as: UInt16.self)
        case 4: dst.storeBytes(of: UInt32(truncatingIfNeeded: newVal.asU64), as: UInt32.self)
        case 8: dst.storeBytes(of: newVal.asU64, as: UInt64.self)
        default: break
        }
        return newVal
    }

    /* Stackless Pull-Iterator Stepper */
    private func iterStepStackless(_ task: VMTask, _ it: IterObj, _ scratchReg: Int, depth: Int = 0) -> (Int, Val) { // scan:allow function-length single iterator-kind switch; splitting would add dispatch hops
        if depth > 2048 {
            return (0, task.vm.makeErr("iterator-depth", "iterator chain exceeds 2048 levels"))
        }
        let base = task.frames[task.frames.count - 1].baseReg
        while true {
            switch it.kind {
            case .slice:
                if it.index >= it.snapshot.count { return (-1, .nil) }
                let item = it.snapshot[it.index]
                it.index += 1
                return (0, item)

            case .take:
                if it.index <= 0 { return (-1, .nil) }
                let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1) // scan:allow self-recursion depth is explicitly bounded
                if rc == 0 { it.index -= 1 }
                return (rc, item)

            case .drop:
                while it.index > 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != 0 { return (rc, item) }
                    if item.isErr { return (0, item) }
                    it.index -= 1
                }
                return iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)

            case .chain:
                if it.stepState == 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != -1 { return (rc, item) }
                    it.stepState = 1
                }
                return iterStepStackless(task, it.inner2!, scratchReg, depth: depth + 1)

            case .enumerate:
                let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                if rc != 0 { return (rc, item) }
                let pair = ArrayObj([.u64(UInt64(it.index)), item])
                it.index += 1
                return (0, .obj(pair))

            case .zip:
                if it.stepState == 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc == -1 { return (-1, .nil) }
                    if rc != 0 { return (rc, item) }
                    if item.isErr { return (0, item) }
                    it.tempItem = item
                    it.stepState = 1
                }
                let (rc2, item2) = iterStepStackless(task, it.inner2!, scratchReg, depth: depth + 1)
                if rc2 == -1 { return (-1, .nil) }
                if rc2 != 0 { return (rc2, item2) }
                let first = it.tempItem
                it.tempItem = .nil
                it.stepState = 0
                if item2.isErr { return (0, item2) }
                return (0, .obj(ArrayObj([first, item2])))

            case .stepBy:
                while it.index > 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != 0 { return (rc, item) }
                    it.index -= 1
                }
                let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                if rc == 0 { it.index = it.stride - 1 }
                return (rc, item)

            case .dedupe:
                if it.stepState == 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != 0 { return (rc, item) }
                    it.tempItem = item
                    it.stepState = 1
                    return (0, item)
                }
                while true {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != 0 { return (rc, item) }
                    if item.isErr { return (0, item) }
                    if item != it.tempItem {
                        it.tempItem = item
                        return (0, item)
                    }
                }

            case .range:
                let current = Int64(it.index)
                if it.rangeStep > 0 ? current >= it.rangeEnd : current <= it.rangeEnd {
                    return (-1, .nil)
                }
                it.index = Int(current + it.rangeStep)
                return (0, .i64(current))

            case .fnSource:
                if it.stepState == 0 {
                    if let cbox = it.fnBox {
                        let empty = UnsafeBufferPointer<Val>(start: nil, count: 0)
                        let (st, res) = cbox.fn(task, 0, empty)
                        if st == .yielded { return (1, .nil) }
                        if res.tag == .kw && res.aux == kwIterDone { return (-1, .nil) }
                        return (0, res)
                    }
                    if let cl = it.fnClosure {
                        it.stepState = 1
                        let newBase = base + scratchReg + 1
                        task.ensureRegs(newBase + cl.proto.maxRegs + 16)
                        for r in 0..<cl.proto.maxRegs { task.regs[newBase + r] = .nil }
                        task.frames.append(CallFrame(closure: cl, pc: 0, baseReg: newBase, retReg: scratchReg, argc: 0)) // scan:allow DOD12,DODB1 FrameStack is a custom reserved buffer; call frames are fixed-size
                        return (1, .nil)
                    }
                    return (-1, .nil)
                } else {
                    it.stepState = 0
                    let res = task.regs[base + scratchReg]
                    task.regs[base + scratchReg] = .nil
                    if res.tag == .kw && res.aux == kwIterDone { return (-1, .nil) }
                    return (0, res)
                }

            case .map:
                if it.stepState == 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != 0 { return (rc, item) }
                    if item.isErr { return (0, item) }
                    it.tempItem = item
                    it.stepState = 1
                }
                if it.stepState == 1 {
                    if let cbox = it.fnBox {
                        var arg = it.tempItem
                        let (st, res) = withUnsafePointer(to: &arg) { p in
                            cbox.fn(task, 1, UnsafeBufferPointer(start: p, count: 1))
                        }
                        if st == .yielded { return (1, .nil) }
                        it.tempItem = .nil
                        it.stepState = 0
                        return (0, res)
                    }
                    if let cl = it.fnClosure {
                        it.stepState = 2
                        let newBase = base + scratchReg + 1
                        task.ensureRegs(newBase + cl.proto.maxRegs + 16)
                        task.regs[newBase] = it.tempItem
                        for r in 1..<cl.proto.maxRegs { task.regs[newBase + r] = .nil }
                        task.frames.append(CallFrame(closure: cl, pc: 0, baseReg: newBase, retReg: scratchReg, argc: 1))
                        return (1, .nil)
                    }
                    it.stepState = 0
                    return (-1, .nil)
                } else {
                    it.stepState = 0
                    it.tempItem = .nil
                    let res = task.regs[base + scratchReg]
                    task.regs[base + scratchReg] = .nil
                    return (0, res)
                }

            case .filter:
                if it.stepState == 0 {
                    let (rc, item) = iterStepStackless(task, it.inner!, scratchReg, depth: depth + 1)
                    if rc != 0 { return (rc, item) }
                    if item.isErr { return (0, item) }
                    it.tempItem = item
                    it.stepState = 1
                }
                if it.stepState == 1 {
                    if let cbox = it.fnBox {
                        var arg = it.tempItem
                        let (st, keep) = withUnsafePointer(to: &arg) { p in
                            cbox.fn(task, 1, UnsafeBufferPointer(start: p, count: 1))
                        }
                        if st == .yielded { return (1, .nil) }
                        let item = it.tempItem
                        it.tempItem = .nil
                        it.stepState = 0
                        if keep.isTruthy { return (0, item) }
                        continue
                    }
                    if let cl = it.fnClosure {
                        it.stepState = 2
                        let newBase = base + scratchReg + 1
                        task.ensureRegs(newBase + cl.proto.maxRegs + 16)
                        task.regs[newBase] = it.tempItem
                        for r in 1..<cl.proto.maxRegs { task.regs[newBase + r] = .nil }
                        task.frames.append(CallFrame(closure: cl, pc: 0, baseReg: newBase, retReg: scratchReg, argc: 1))
                        return (1, .nil)
                    }
                    it.stepState = 0
                    return (-1, .nil)
                } else {
                    it.stepState = 0
                    let keep = task.regs[base + scratchReg]
                    task.regs[base + scratchReg] = .nil
                    let item = it.tempItem
                    it.tempItem = .nil
                    if keep.isTruthy { return (0, item) }
                    continue
                }
            }
        }
    }

    /* Core Register Bytecode Dispatch Loop */
    func exec(task: VMTask, budget initialBudget: Int) -> VMStatus { // scan:allow function-length single opcode dispatch loop; keep opcode decode contiguous
        var budget = initialBudget
        var frameIdx = task.frames.count - 1
        var pc = task.frames[frameIdx].pc
        var base = task.frames[frameIdx].baseReg
        var codePtr = task.frames[frameIdx].closure.proto.code.withUnsafeBufferPointer { $0.baseAddress! }
        var constsPtr = task.frames[frameIdx].closure.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
        var r = task.regs.ptr

        while budget > 0 {
            budget -= 1
            let ins = codePtr[pc]
            pc += 1

            let op = OpCode(rawValue: UInt8(ins & 0xFF)) ?? .nop
            let dst = Int((ins >> 8) & 0xFF)
            let a = Int((ins >> 16) & 0xFF)
            let b = Int((ins >> 24) & 0xFF)

            switch op { // scan:allow DOD19 opcode switch is the dispatch table
            case .nop:
                break

            case .loadConst:
                r[base + dst] = constsPtr[a | (b << 8)]

            case .loadNil:
                r[base + dst] = .nil

            case .loadTrue:
                r[base + dst] = .bool(true)

            case .loadFalse:
                r[base + dst] = .bool(false)

            case .move:
                if dst != a {
                    let src = r + base + a
                    let t = src.pointee.tag
                    if t == .obj || t == .cfunc {
                        r[base + dst] = src.pointee
                    } else {
                        r[base + dst] = Val(tag: t, flags: src.pointee.flags, aux: src.pointee.aux, bits: src.pointee.bits)
                    }
                }

            case .add:
                let pa = r + base + a
                let pb = r + base + b
                let ta = pa.pointee.tag
                let tb = pb.pointee.tag
                if ta == .i64 && tb == .i64 {
                    r[base + dst] = Val(tag: .i64, bits: pa.pointee.bits &+ pb.pointee.bits)
                } else if ta == .u64 && tb == .u64 {
                    r[base + dst] = Val(tag: .u64, bits: pa.pointee.bits &+ pb.pointee.bits)
                } else {
                    r[base + dst] = vmArithAdd(pa.pointee, pb.pointee)
                }

            case .sub:
                let pa = r + base + a
                let pb = r + base + b
                let ta = pa.pointee.tag
                let tb = pb.pointee.tag
                if ta == .i64 && tb == .i64 {
                    r[base + dst] = Val(tag: .i64, bits: pa.pointee.bits &- pb.pointee.bits)
                } else if ta == .u64 && tb == .u64 {
                    r[base + dst] = Val(tag: .u64, bits: pa.pointee.bits &- pb.pointee.bits)
                } else {
                    r[base + dst] = vmArithSub(pa.pointee, pb.pointee)
                }

            case .mul:
                let pa = r + base + a
                let pb = r + base + b
                let ta = pa.pointee.tag
                let tb = pb.pointee.tag
                if ta == .i64 && tb == .i64 {
                    r[base + dst] = Val(tag: .i64, bits: pa.pointee.bits &* pb.pointee.bits)
                } else if ta == .u64 && tb == .u64 {
                    r[base + dst] = Val(tag: .u64, bits: pa.pointee.bits &* pb.pointee.bits)
                } else {
                    r[base + dst] = vmArithMul(pa.pointee, pb.pointee)
                }

            case .div:
                r[base + dst] = vmArithDiv(self, r[base + a], r[base + b])

            case .mod:
                r[base + dst] = vmArithMod(self, r[base + a], r[base + b])

            case .eq:
                let pa = r + base + a
                let pb = r + base + b
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    r[base + dst] = .bool(pa.pointee.bits == pb.pointee.bits)
                } else if pa.pointee.tag == .u64 && pb.pointee.tag == .u64 {
                    r[base + dst] = .bool(pa.pointee.bits == pb.pointee.bits)
                } else {
                    r[base + dst] = .bool(pa.pointee == pb.pointee)
                }

            case .lt:
                let pa = r + base + a
                let pb = r + base + b
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    r[base + dst] = .bool(Int64(bitPattern: pa.pointee.bits) < Int64(bitPattern: pb.pointee.bits))
                } else {
                    r[base + dst] = .bool(valCompare(pa.pointee, pb.pointee) < 0)
                }

            case .le:
                let pa = r + base + a
                let pb = r + base + b
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    r[base + dst] = .bool(Int64(bitPattern: pa.pointee.bits) <= Int64(bitPattern: pb.pointee.bits))
                } else {
                    r[base + dst] = .bool(valCompare(pa.pointee, pb.pointee) <= 0)
                }

            case .gt:
                let pa = r + base + a
                let pb = r + base + b
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    r[base + dst] = .bool(Int64(bitPattern: pa.pointee.bits) > Int64(bitPattern: pb.pointee.bits))
                } else {
                    r[base + dst] = .bool(valCompare(pa.pointee, pb.pointee) > 0)
                }

            case .ge:
                let pa = r + base + a
                let pb = r + base + b
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    r[base + dst] = .bool(Int64(bitPattern: pa.pointee.bits) >= Int64(bitPattern: pb.pointee.bits))
                } else {
                    r[base + dst] = .bool(valCompare(pa.pointee, pb.pointee) >= 0)
                }

            case .not:
                let p = r + base + a
                let t = p.pointee.tag
                let truthy = !((p.pointee.flags & ValFlags.err) != 0 || t == .nilVal) && (t != .bool || p.pointee.bits != 0)
                r[base + dst] = .bool(!truthy)

            case .jmp:
                pc += Int(Int16(bitPattern: UInt16(a | (b << 8))))

            case .jmpIfFalse:
                let p = r + base + dst
                let t = p.pointee.tag
                let truthy = !((p.pointee.flags & ValFlags.err) != 0 || t == .nilVal) && (t != .bool || p.pointee.bits != 0)
                if !truthy {
                    pc += Int(Int16(bitPattern: UInt16(a | (b << 8))))
                }

            case .call:
                let callee = r[base + a]
                if callee.tag == .cfunc {
                    let cbox = unsafeDowncast(callee.obj!, to: CFuncBox.self)
                    let sub = UnsafeBufferPointer(start: r + base + a + 1, count: b)
                    let (st, outVal) = cbox.fn(task, b, sub)
                    if st == .yielded {
                        task.pendingDstReg = base + dst
                        task.frames[frameIdx].pc = pc
                        return .yielded
                    }
                    r = task.regs.ptr
                    r[base + dst] = outVal
                } else if (callee.flags & ValFlags.closure) != 0 {
                    let cl = unsafeDowncast(callee.obj!, to: ClosureObj.self)
                    let newBase = base + a + 1
                    task.ensureRegs(newBase + cl.proto.maxRegs + 16)
                    r = task.regs.ptr
                    task.frames[frameIdx].pc = pc
                    task.frames.append(CallFrame(closure: cl, pc: 0, baseReg: newBase, retReg: dst, argc: b)) // scan:allow DOD12 FrameStack append is one fixed-size call frame per call
                    frameIdx = task.frames.count - 1
                    base = newBase
                    codePtr = cl.proto.code.withUnsafeBufferPointer { $0.baseAddress! } // scan:allow DOD11 codePtr is hoisted per call, not per instruction
                    constsPtr = cl.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                    pc = 0
                } else if (callee.flags & ValFlags.ffi) != 0 {
                    let ffi = unsafeDowncast(callee.obj!, to: CFfiObj.self)
                    let sub = UnsafeBufferPointer(start: r + base + a + 1, count: b)
                    let outVal = invokeCFfi(ffi, sub)
                    r = task.regs.ptr
                    r[base + dst] = outVal
                } else {
                    r[base + dst] = makeErr("not-callable", "attempted to call non-function value")
                }

            case .tailCall:
                let callee = r[base + a]
                if callee.tag == .cfunc {
                    let cbox = unsafeDowncast(callee.obj!, to: CFuncBox.self)
                    let sub = UnsafeBufferPointer(start: r + base + a + 1, count: b)
                    let (st, outVal) = cbox.fn(task, b, sub)
                    if st == .yielded {
                        task.pendingDstReg = base + dst
                        task.frames[frameIdx].pc = pc
                        return .yielded
                    }
                    r = task.regs.ptr
                    let retReg = task.frames[frameIdx].retReg
                    task.frames.removeLast()
                    if task.frames.isEmpty {
                        task.result = outVal
                        return outVal.isErr ? .err : .done
                    }
                    frameIdx = task.frames.count - 1
                    base = task.frames[frameIdx].baseReg
                    let callerProto = task.frames[frameIdx].closure.proto
                    codePtr = callerProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                    constsPtr = callerProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                    pc = task.frames[frameIdx].pc
                    r[base + retReg] = outVal
                } else if (callee.flags & ValFlags.closure) != 0 {
                    let cl = unsafeDowncast(callee.obj!, to: ClosureObj.self)
                    task.ensureRegs(base + cl.proto.maxRegs + 16)
                    r = task.regs.ptr
                    for i in 0..<b {
                        r[base + i] = r[base + a + 1 + i]
                    }
                    for rr in b..<cl.proto.maxRegs {
                        r[base + rr] = .nil
                    }
                    task.frames[frameIdx].closure = cl
                    task.frames[frameIdx].pc = 0
                    task.frames[frameIdx].argc = b
                    codePtr = cl.proto.code.withUnsafeBufferPointer { $0.baseAddress! }
                    constsPtr = cl.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                    pc = 0
                } else if (callee.flags & ValFlags.ffi) != 0 {
                    let ffi = unsafeDowncast(callee.obj!, to: CFfiObj.self)
                    let sub = UnsafeBufferPointer(start: r + base + a + 1, count: b)
                    let outVal = invokeCFfi(ffi, sub)
                    r = task.regs.ptr
                    let retReg = task.frames[frameIdx].retReg
                    task.frames.removeLast()
                    if task.frames.isEmpty {
                        task.result = outVal
                        return outVal.isErr ? .err : .done
                    }
                    frameIdx = task.frames.count - 1
                    base = task.frames[frameIdx].baseReg
                    let callerProto = task.frames[frameIdx].closure.proto
                    codePtr = callerProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                    constsPtr = callerProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                    pc = task.frames[frameIdx].pc
                    r[base + retReg] = outVal
                } else {
                    r[base + dst] = makeErr("not-callable", "attempted to tail-call non-function value")
                }

            case .ret:
                let retVal = r[base + a]
                let maxR = task.frames[frameIdx].closure.proto.maxRegs
                for rr in 0..<maxR {
                    let v = r[base + rr]
                    if v.tag == .obj || v.tag == .cfunc { r[base + rr] = .nil }
                }
                let retReg = task.frames[frameIdx].retReg
                task.frames.removeLast()
                if task.frames.isEmpty {
                    task.result = retVal
                    return retVal.isErr ? .err : .done
                }
                frameIdx = task.frames.count - 1
                base = task.frames[frameIdx].baseReg
                let callerProto = task.frames[frameIdx].closure.proto
                codePtr = callerProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                constsPtr = callerProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                pc = task.frames[frameIdx].pc
                r[base + retReg] = retVal

            case .retIfErr:
                let candidate = r[base + a]
                if candidate.isErr {
                    let handlerOff = Int(Int16(bitPattern: UInt16(dst | (b << 8))))
                    if handlerOff != 0 {
                        task.currentErr = candidate
                        pc += handlerOff
                    } else {
                        let maxR = task.frames[frameIdx].closure.proto.maxRegs
                        for rr in 0..<maxR {
                            let v = r[base + rr]
                            if v.tag == .obj || v.tag == .cfunc { r[base + rr] = .nil }
                        }
                        let retReg = task.frames[frameIdx].retReg
                        task.frames.removeLast()
                        if task.frames.isEmpty {
                            task.result = candidate
                            return .err
                        }
                        frameIdx = task.frames.count - 1
                        base = task.frames[frameIdx].baseReg
                        let callerProto = task.frames[frameIdx].closure.proto
                        codePtr = callerProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                        constsPtr = callerProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                        pc = task.frames[frameIdx].pc
                        r[base + retReg] = candidate
                    }
                }

            case .loadErr:
                r[base + dst] = task.currentErr
                task.currentErr = .nil

            case .closure:
                guard let proto = constsPtr[a | (b << 8)].obj as? FnProto else {
                    r[base + dst] = makeErr("vm-invariant", "closure constant is not a function prototype")
                    break
                }
                let curCl = task.frames[frameIdx].closure
                var uvs: [Val] = []
                if !proto.upvalIsLocal.isEmpty {
                    uvs.reserveCapacity(proto.upvalIsLocal.count)
                    for i in 0..<proto.upvalIsLocal.count {
                        let idx = Int(proto.upvalIdx[i])
                        uvs.append(proto.upvalIsLocal[i] ? r[base + idx] : curCl.upvalues[idx])
                    }
                }
                let closure = ClosureObj(proto: proto, upvalues: uvs)
                task.vm.trackClosureIfNeeded(closure)
                r[base + dst] = .closureVal(closure)

            case .selfFn:
                r[base + dst] = .closureVal(task.frames[frameIdx].closure)

            case .getUpval:
                let upClosure = task.frames[frameIdx].closure
                r[base + dst] = upClosure.upvalues[a]

            case .setUpval:
                let upClosure = task.frames[frameIdx].closure
                upClosure.upvalues[a] = r[base + b]
                let newUpvalue = r[base + b]
                if newUpvalue.tag == .obj && CycleGraph.valCanReachContainer(newUpvalue) {
                    task.vm.trackClosureUpvalueMutation(upClosure)
                    task.vm.trackStoredValue(newUpvalue)
                }

            case .getGlobal:
                let symId = Int(codePtr[pc])
                pc += 1
                if symId >= globalBound.count || !globalBound[symId] {
                    ensureLazyModule(forSymbol: UInt32(symId))
                }
                if symId < globalBound.count && globalBound[symId] {
                    r[base + dst] = globalSlots[symId]
                } else {
                    r[base + dst] = makeErr("unbound-symbol", symName(UInt32(symId)))
                }

            case .defGlobal:
                let symId = codePtr[pc]
                pc += 1
                setGlobal(symId, r[base + dst])

            case .dispose:
                if let stream = r[base + a].obj as? StreamObj {
                    stream.closeSafely()
                }
                r[base + a] = .nil

            case .makeOk:
                var v = r[base + a]
                v.flags &= ~ValFlags.err
                r[base + dst] = v

            case .makeErr:
                let kw = (r[base + a].tag == .kw) ? symName(r[base + a].aux) : "error"
                let msg = (r[base + b].obj as? StrObj)?.str ?? "error"
                r[base + dst] = makeErr(kw, msg)

            case .isErr:
                r[base + dst] = .bool(r[base + a].isErr)

            case .getField:
                let kwId = codePtr[pc]
                pc += 1
                r[base + dst] = structGetField(r[base + a], kwId)

            case .setField:
                let kwId = codePtr[pc]
                pc += 1
                let sv = structSetField(r[base + dst], kwId, r[base + b])
                if sv.isErr { r[base + dst] = sv }

            case .iterNext:
                let doneOff = Int(Int32(bitPattern: codePtr[pc]))
                pc += 1
                guard let it = r[base + a].obj as? IterObj else {
                    pc += doneOff
                    break
                }
                let (rc, item) = iterStepStackless(task, it, b)
                if rc == 1 {
                    pc -= 2
                    task.frames[frameIdx].pc = pc
                    frameIdx = task.frames.count - 1
                    base = task.frames[frameIdx].baseReg
                    let nextProto = task.frames[frameIdx].closure.proto
                    codePtr = nextProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                    constsPtr = nextProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                    pc = 0
                    r = task.regs.ptr
                } else if rc < 0 {
                    pc += doneOff
                } else {
                    r = task.regs.ptr
                    r[base + dst] = item
                }

            case .eqJmp:
                let pa = r + base + dst
                let pb = r + base + a
                let off = Int(Int32(bitPattern: codePtr[pc]))
                pc += 1
                let eq: Bool
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    eq = pa.pointee.bits == pb.pointee.bits
                } else if pa.pointee.tag == .u64 && pb.pointee.tag == .u64 {
                    eq = pa.pointee.bits == pb.pointee.bits
                } else {
                    eq = (pa.pointee == pb.pointee)
                }
                if !eq { pc += off }

            case .ltJmp:
                let pa = r + base + dst
                let pb = r + base + a
                let off = Int(Int32(bitPattern: codePtr[pc]))
                pc += 1
                let ok: Bool
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    ok = Int64(bitPattern: pa.pointee.bits) < Int64(bitPattern: pb.pointee.bits)
                } else {
                    ok = valCompare(pa.pointee, pb.pointee) < 0
                }
                if !ok { pc += off }

            case .leJmp:
                let pa = r + base + dst
                let pb = r + base + a
                let off = Int(Int32(bitPattern: codePtr[pc]))
                pc += 1
                let ok: Bool
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    ok = Int64(bitPattern: pa.pointee.bits) <= Int64(bitPattern: pb.pointee.bits)
                } else {
                    ok = valCompare(pa.pointee, pb.pointee) <= 0
                }
                if !ok { pc += off }

            case .gtJmp:
                let pa = r + base + dst
                let pb = r + base + a
                let off = Int(Int32(bitPattern: codePtr[pc]))
                pc += 1
                let ok: Bool
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    ok = Int64(bitPattern: pa.pointee.bits) > Int64(bitPattern: pb.pointee.bits)
                } else {
                    ok = valCompare(pa.pointee, pb.pointee) > 0
                }
                if !ok { pc += off }

            case .geJmp:
                let pa = r + base + dst
                let pb = r + base + a
                let off = Int(Int32(bitPattern: codePtr[pc]))
                pc += 1
                let ok: Bool
                if pa.pointee.tag == .i64 && pb.pointee.tag == .i64 {
                    ok = Int64(bitPattern: pa.pointee.bits) >= Int64(bitPattern: pb.pointee.bits)
                } else {
                    ok = valCompare(pa.pointee, pb.pointee) >= 0
                }
                if !ok { pc += off }

            case .callGlobal:
                let symId = Int(codePtr[pc])
                pc += 1
                let argBase = a
                let argc = b
                if symId >= globalBound.count || !globalBound[symId] {
                    ensureLazyModule(forSymbol: UInt32(symId))
                }
                if symId < globalBound.count && globalBound[symId] {
                    let callee = globalSlots[symId]
                    if callee.tag == .cfunc {
                        let cbox = unsafeDowncast(callee.obj!, to: CFuncBox.self)
                        let (st, outVal) = task.regs.withUnsafeBufferPointer { rbuf in
                            let sub = UnsafeBufferPointer(start: rbuf.baseAddress?.advanced(by: base + argBase + 1), count: argc)
                            return cbox.fn(task, argc, sub)
                        }
                        if st == .yielded {
                            task.pendingDstReg = base + dst
                            task.frames[frameIdx].pc = pc
                            return .yielded
                        }
                        r = task.regs.ptr
                        r[base + dst] = outVal
                    } else if (callee.flags & ValFlags.closure) != 0 {
                        let cl = unsafeDowncast(callee.obj!, to: ClosureObj.self)
                        let newBase = base + argBase + 1
                        task.ensureRegs(newBase + cl.proto.maxRegs + 16)
                        r = task.regs.ptr
                        task.frames[frameIdx].pc = pc
                        task.frames.append(CallFrame(closure: cl, pc: 0, baseReg: newBase, retReg: dst, argc: b))
                        frameIdx = task.frames.count - 1
                        base = newBase
                        codePtr = cl.proto.code.withUnsafeBufferPointer { $0.baseAddress! }
                        constsPtr = cl.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                        pc = 0
                    } else if (callee.flags & ValFlags.ffi) != 0 {
                        let ffi = unsafeDowncast(callee.obj!, to: CFfiObj.self)
                        let outVal = task.regs.withUnsafeBufferPointer { rbuf in
                            let sub = UnsafeBufferPointer(start: rbuf.baseAddress?.advanced(by: base + argBase + 1), count: argc)
                            return invokeCFfi(ffi, sub)
                        }
                        r = task.regs.ptr
                        r[base + dst] = outVal
                    } else {
                        r[base + dst] = makeErr("not-callable", "attempted to call non-function global")
                    }
                } else {
                    // Preserve the reference VM's observable error for a call
                    // to an unbound global (the old getGlobal+call path
                    // reported not-callable).
                    r[base + dst] = makeErr("not-callable", "attempted to call non-function value")
                }

            case .tailCallGlobal:
                let symId = Int(codePtr[pc])
                pc += 1
                let argBase = a
                let argc = b
                if symId >= globalBound.count || !globalBound[symId] {
                    ensureLazyModule(forSymbol: UInt32(symId))
                }
                if symId < globalBound.count && globalBound[symId] {
                    let callee = globalSlots[symId]
                    if callee.tag == .cfunc {
                        let cbox = unsafeDowncast(callee.obj!, to: CFuncBox.self)
                        let oldBase = base
                        let retReg = task.frames[frameIdx].retReg
                        if task.frames.count == 1 {
                            let sub = UnsafeBufferPointer(start: r + oldBase + argBase + 1, count: argc)
                            let (st, outVal) = cbox.fn(task, argc, sub)
                            if st == .yielded {
                                task.pendingDstReg = oldBase + retReg
                                task.frames[frameIdx].pc = pc
                                return .yielded
                            }
                            task.result = outVal
                            return outVal.isErr ? .err : .done
                        }
                        // True tail call: drop this frame before invoking the
                        // native function. If it yields, the reactor resumes
                        // the caller with the result already in retReg.
                        task.frames.removeLast()
                        frameIdx = task.frames.count - 1
                        let caller = task.frames[frameIdx]
                        base = caller.baseReg
                        pc = caller.pc
                        let callerProto = caller.closure.proto
                        codePtr = callerProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                        constsPtr = callerProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                        let sub = UnsafeBufferPointer(start: r + oldBase + argBase + 1, count: argc)
                        let (st, outVal) = cbox.fn(task, argc, sub)
                        if st == .yielded {
                            task.pendingDstReg = base + retReg
                            task.frames[frameIdx].pc = pc
                            return .yielded
                        }
                        r = task.regs.ptr
                        r[base + retReg] = outVal
                    } else if (callee.flags & ValFlags.closure) != 0 {
                        let cl = unsafeDowncast(callee.obj!, to: ClosureObj.self)
                        task.ensureRegs(base + cl.proto.maxRegs + 16)
                        r = task.regs.ptr
                        for i in 0..<argc {
                            r[base + i] = r[base + argBase + 1 + i]
                        }
                        for rr in argc..<cl.proto.maxRegs {
                            r[base + rr] = .nil
                        }
                        task.frames[frameIdx].closure = cl
                        task.frames[frameIdx].pc = 0
                        task.frames[frameIdx].argc = b
                        codePtr = cl.proto.code.withUnsafeBufferPointer { $0.baseAddress! }
                        constsPtr = cl.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                        pc = 0
                    } else if (callee.flags & ValFlags.ffi) != 0 {
                        let ffi = unsafeDowncast(callee.obj!, to: CFfiObj.self)
                        let sub = UnsafeBufferPointer(start: r + base + argBase + 1, count: argc)
                        let outVal = invokeCFfi(ffi, sub)
                        r = task.regs.ptr
                        let retReg = task.frames[frameIdx].retReg
                        task.frames.removeLast()
                        if task.frames.isEmpty {
                            task.result = outVal
                            return outVal.isErr ? .err : .done
                        }
                        frameIdx = task.frames.count - 1
                        base = task.frames[frameIdx].baseReg
                        let callerProto = task.frames[frameIdx].closure.proto
                        codePtr = callerProto.code.withUnsafeBufferPointer { $0.baseAddress! }
                        constsPtr = callerProto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                        pc = task.frames[frameIdx].pc
                        r[base + retReg] = outVal
                    } else {
                        let error = makeErr("not-callable", "attempted to tail-call non-function global")
                        if task.frames.count == 1 {
                            task.result = error
                            return .err
                        }
                        let current = task.frames[frameIdx]
                        task.frames.removeLast()
                        frameIdx = task.frames.count - 1
                        let caller = task.frames[frameIdx]
                        base = caller.baseReg
                        pc = caller.pc
                        codePtr = caller.closure.proto.code.withUnsafeBufferPointer { $0.baseAddress! }
                        constsPtr = caller.closure.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                        r = task.regs.ptr
                        r[base + current.retReg] = error
                    }
                } else {
                    let error = makeErr("not-callable", "attempted to call non-function value")
                    if task.frames.count == 1 {
                        task.result = error
                        return .err
                    }
                    let current = task.frames[frameIdx]
                    task.frames.removeLast()
                    frameIdx = task.frames.count - 1
                    let caller = task.frames[frameIdx]
                    base = caller.baseReg
                    pc = caller.pc
                    codePtr = caller.closure.proto.code.withUnsafeBufferPointer { $0.baseAddress! }
                    constsPtr = caller.closure.proto.consts.withUnsafeBufferPointer { $0.baseAddress! }
                    r = task.regs.ptr
                    r[base + current.retReg] = error
                }

            case .argc:
                r[base + dst] = .u64(UInt64(task.frames[frameIdx].argc))

            case .restArgs:
                let fixed = Int(a)
                let supplied = task.frames[frameIdx].argc
                var items: [Val] = []
                if supplied > fixed {
                    items.reserveCapacity(supplied - fixed)
                    for i in fixed..<supplied {
                        items.append(r[base + i])
                    }
                }
                r[base + dst] = .obj(ArrayObj(items))

            case .jmpIfArgcNe:
                let expected = Int(dst)
                let off = Int(Int16(bitPattern: UInt16(a | (b << 8))))
                if task.frames[frameIdx].argc != expected { pc += off }

            case .jmpIfArgcLt:
                let expected = Int(dst)
                let off = Int(Int16(bitPattern: UInt16(a | (b << 8))))
                if task.frames[frameIdx].argc < expected { pc += off }

            case .spillInit:
                let sp = task.frames[frameIdx].closure.proto
                r[base + Int(sp.spillReg)] = .obj(ArrayObj(Array(repeating: .nil, count: sp.spillCount)))

            case .spillGet:
                let sp = task.frames[frameIdx].closure.proto
                let slot = a | (b << 8)
                if let arr = r[base + Int(sp.spillReg)].obj as? ArrayObj, slot < arr.items.count {
                    r[base + dst] = arr.items[slot]
                } else {
                    r[base + dst] = .nil
                }

            case .spillSet:
                let sp = task.frames[frameIdx].closure.proto
                let slot = a | (b << 8)
                if let arr = r[base + Int(sp.spillReg)].obj as? ArrayObj, slot < arr.items.count {
                    arr.items[slot] = r[base + dst]
                }

            case .halt:
                let res = r[base + a]
                task.result = res
                return res.isErr ? .err : .done
            }
        }

        task.frames[frameIdx].pc = pc
        if let reactor = task.reactor {
            reactor.enqueueReady(task)
        }
        return .yielded
    }
}

/* ============================================================================
 * 8. LOW-LEVEL OS STREAM, NETWORK, DATA STRUCTURE & ITERATOR PRIMITIVES
 * ============================================================================ */

func parseHostPort(_ spec: String) -> (String, UInt16)? {
    // Bracketed IPv6: tcp://[::1]:8080. Unbracketed IPv6 without a port is
    // rejected because the last colon is ambiguous.
    if spec.hasPrefix("[") {
        guard let close = spec.firstIndex(of: "]") else { return nil }
        let host = String(spec[spec.index(after: spec.startIndex)..<close])
        let after = spec.index(after: close)
        guard after < spec.endIndex, spec[after] == ":" else { return nil }
        let portStr = String(spec[spec.index(after: after)...])
        guard let port = UInt16(portStr) else { return nil }
        return (host, port)
    }
    guard let colonIdx = spec.lastIndex(of: ":") else { return nil }
    let hostPart = spec[..<colonIdx]
    if hostPart.contains(":") { return nil }
    let host = String(hostPart)
    let portStr = String(spec[spec.index(after: colonIdx)...])
    guard let port = UInt16(portStr) else { return nil }
    return (host, port)
}

struct ResolvedAddress {
    let family: Int32
    let sockType: Int32
    let proto: Int32
    let storage: sockaddr_storage
    let length: socklen_t
}

func resolveAddresses(
    host: String,
    port: UInt16,
    passive: Bool
) -> ([ResolvedAddress], String?) {
    var hints = addrinfo()
    hints.ai_family = AF_UNSPEC
    #if canImport(Darwin)
    hints.ai_socktype = SOCK_STREAM
    #else
    hints.ai_socktype = Int32(SOCK_STREAM.rawValue)
    #endif
    hints.ai_protocol = Int32(IPPROTO_TCP)
    if passive { hints.ai_flags = Int32(AI_PASSIVE) }

    var raw: UnsafeMutablePointer<addrinfo>? = nil
    let service = String(port)
    let rc = getaddrinfo(host.isEmpty ? nil : host, service, &hints, &raw)
    guard rc == 0, let first = raw else {
        let msg = rc == 0 ? "no addresses" : swiftString(cString: gai_strerror(rc))
        return ([], msg)
    }
    defer { freeaddrinfo(raw) }

    var out: [ResolvedAddress] = []
    var cur: UnsafeMutablePointer<addrinfo>? = first
    while let ai = cur {
        let len = ai.pointee.ai_addrlen
        var storage = sockaddr_storage()
        if let src = ai.pointee.ai_addr, Int(len) <= MemoryLayout<sockaddr_storage>.size {
            withUnsafeMutableBytes(of: &storage) { dst in // scan:allow DOD21 getaddrinfo copies one sockaddr into storage
                if let base = dst.baseAddress { memcpy(base, src, Int(len)) }
            }
            out.append(ResolvedAddress(
                family: ai.pointee.ai_family,
                sockType: ai.pointee.ai_socktype,
                proto: ai.pointee.ai_protocol,
                storage: storage,
                length: len
            ))
        }
        cur = ai.pointee.ai_next // scan:allow DOD02 getaddrinfo linked list is the C API
    }
    return (out, out.isEmpty ? "no usable addresses" : nil)
}

func storageFamily(_ storage: sockaddr_storage) -> Int32 {
    Int32(storage.ss_family)
}

private func storagePort(_ storage: sockaddr_storage) -> UInt16 {
    if storageFamily(storage) == AF_INET {
        var copy = storage
        return withUnsafePointer(to: &copy) { ptr in
            ptr.withMemoryRebound(to: sockaddr_in.self, capacity: 1) { $0.pointee.sin_port }
        }.bigEndian
    }
    if storageFamily(storage) == AF_INET6 {
        var copy = storage
        return withUnsafePointer(to: &copy) { ptr in
            ptr.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_port }
        }.bigEndian
    }
    return 0
}

// MARK: - Plain TCP open options

/// Resolved plain-TCP deadlines from the optional third argument of
/// `sys.io/open`. Milliseconds; zero disables that deadline.
private struct TcpOpenTimeouts {
    var connectMs: UInt64 = 0
    var readMs: UInt64 = 0
    var writeMs: UInt64 = 0
}

/// Accepts every unsigned integer tag and a non-negative signed value, so
/// `150`, `150u64`, and `150i32` are all valid. Floats, strings, booleans,
/// `nil`, and negatives are rejected.
private func tcpTimeoutValue(_ value: Val) -> UInt64? {
    if value.isUnsignedInt { return value.asU64 }
    guard value.isSignedInt else { return nil }
    let raw = value.asI64
    return raw >= 0 ? UInt64(raw) : nil
}

/// Parses `{:timeout-ms N :connect-timeout-ms N :read-timeout-ms N
/// :write-timeout-ms N}` for a `tcp://` stream. `:timeout-ms` is the fallback
/// for each operation-specific key. Unknown keys and non-integer or negative
/// values return `(err :invalid-option ...)`, so a typo cannot silently leave
/// a socket without a deadline.
private func parseTcpOpenTimeouts(_ vm: VM, _ options: Val?) -> (TcpOpenTimeouts?, Val?) {
    var result = TcpOpenTimeouts()
    guard let options, options.tag != .nilVal else { return (result, nil) }
    guard let map = options.obj as? MapObj else { // scan:allow DOD04,DOD07 one cast for the optional open option map
        return (nil, vm.makeErr("invalid-option", "sys.io/open options must be a map"))
    }
    let timeoutKey = vm.intern("timeout-ms")
    let connectKey = vm.intern("connect-timeout-ms")
    let readKey = vm.intern("read-timeout-ms")
    let writeKey = vm.intern("write-timeout-ms")
    var fallback: UInt64 = 0
    var connect: UInt64?
    var read: UInt64?
    var write: UInt64?
    for entry in map.pairs {
        guard entry.key.tag == .kw else {
            return (nil, vm.makeErr("invalid-option", "option keys must be keywords"))
        }
        guard let ms = tcpTimeoutValue(entry.value) else {
            return (nil, vm.makeErr("invalid-option",
                ":\(vm.symName(entry.key.aux)) must be a non-negative integer")) // scan:allow DOD06 invalid-option path; one keyword formatted once
        }
        switch entry.key.aux {
        case timeoutKey: fallback = ms
        case connectKey: connect = ms
        case readKey: read = ms
        case writeKey: write = ms
        default:
            return (nil, vm.makeErr("invalid-option",
                "unknown option :\(vm.symName(entry.key.aux))")) // scan:allow DOD06 invalid-option path; one keyword formatted once
        }
    }
    result.connectMs = connect ?? fallback
    result.readMs = read ?? fallback
    result.writeMs = write ?? fallback
    return (result, nil)
}

/// Builds the client stream and installs the resolved plain-TCP deadlines.
/// The stream is created only on a successful or in-progress connect so a
/// synchronous failure can close the raw fd exactly once.
private func makeTcpClientStream(_ reactor: Reactor, fd: Int32,
                                 _ timeouts: TcpOpenTimeouts) -> StreamObj {
    let stream = StreamObj(kind: .tcp, fd: fd, caps: [.readable, .writable, .zeroCopy],
                           reactor: reactor)
    stream.connectTimeoutMs = timeouts.connectMs
    stream.readTimeoutMs = timeouts.readMs
    stream.writeTimeoutMs = timeouts.writeMs
    return stream
}

extension VM {
    private func ensureIterValue(_ v: Val) -> IterObj? {
            if let it = v.obj as? IterObj { return it }
            var snap: [Val]?
            if let a = v.obj as? ArrayObj { snap = a.items }
            else if let s = v.obj as? SetObj { snap = Array(s.set) }
            else if let m = v.obj as? MapObj { snap = m.pairs.map { .obj(ArrayObj([$0.key, $0.value])) } }
            else if let t = v.obj as? TreeObj { snap = t.inOrderPairs() }
            else if let iterable = v.obj as? LispIterable { snap = iterable.lispSnapshot() }
            else if let b = v.obj as? ByteBufObj {
                var arr: [Val] = []
                arr.reserveCapacity(b.len)
                for i in 0..<b.len {
                    switch b.elemType {
                    case .u8:  arr.append(.u8(b.ptr.assumingMemoryBound(to: UInt8.self)[i]))
                    case .i64: arr.append(.i64(b.ptr.assumingMemoryBound(to: Int64.self)[i]))
                    case .f64: arr.append(.f64(b.ptr.assumingMemoryBound(to: Double.self)[i]))
                    }
                }
                snap = arr
            }
            if let snap {
                let it = IterObj(kind: .slice)
                it.snapshot = snap
                if let source = v.obj, cycleRegistry.contains(ObjectIdentifier(source)) {
                    trackCycleCandidate(it)
                }
                return it
            }
            return nil
            }

    func registerCoreModules() {
        // Core forms plus the declarative resource surface (`read`,
        // `read-bytes`, `lines`, `connect`). Handle-style I/O, iterators, data
        // structures, codecs, crypto, and stdlib extras are registered by
        // `ensureLazyModule` on the first reference to their namespace.
        registerBasicBuiltins()
        registerDeclarativeIOBuiltins()
        // Observable cycle-collector hooks. These are additive and never part
        // of the hot path; automatic collection uses the same entry point at
        // top-level form boundaries.
        registerModule(namespace: "gc", [
            ("collect", { task, argc, argv in
                let stats = task.vm.collectCycles(extraRoots: Array(argv), currentTask: task)
                return (.done, task.vm.gcStatsValue(stats))
            }),
            ("stats", { task, _, _ in
                var stats = task.vm.cycleLastStats
                stats.registrySize = task.vm.cycleRegistry.count
                stats.liveObjects = task.vm.cycleRegistry.aliveCount
                stats.abortedUncertain = stats.abortedUncertain || task.vm.ffiInUse
                return (.done, task.vm.gcStatsValue(stats))
            })
        ])
    }

    private func lazyModuleKey(for prefix: String) -> String? {
        switch prefix {
        case "sys.io", "sys.time", "net", "tls", "iter", "tree", "graph",
             "struct", "c.crypto", "crypto", "codec", "data":
            return prefix
        case "math", "str", "array":
            return "stdlib"
        default:
            return nil
        }
    }

    private func loadLazyModule(_ key: String) {
        switch key {
        case "sys.io": registerSysIOBuiltins()
        case "sys.time": registerTimeBuiltins()
        case "net": registerNetBuiltins()
        case "tls": registerTLSBuiltins()
        case "iter": registerIterBuiltins()
        case "tree": registerTreeBuiltins()
        case "graph": registerGraphBuiltins()
        case "struct": registerStructBuiltins()
        case "c.crypto": registerCryptoBuiltins()
        case "crypto": registerCryptoPrimitives()
        case "codec": registerCodecBuiltins()
        case "data": registerDataBuiltins()
        case "stdlib": registerStdlibExtras()
        default: break
        }
    }

    /// Resolve an unbound global through the lazy feature-module table. Only
    /// error paths call this, so the hot global-load path is unchanged. The
    /// per-symbol bit avoids re-resolving the name on repeated misses.
    func ensureLazyModule(forSymbol symbolId: UInt32) {
        let idx = Int(symbolId)
        if idx < lazyModuleChecked.count && lazyModuleChecked[idx] { return }
        ensureLazyModule(for: symName(symbolId)) // scan:allow self-recursion delegates to the String overload
        if idx >= lazyModuleChecked.count {
            let newCap = max(idx + 64, lazyModuleChecked.count * 2)
            lazyModuleChecked.append(contentsOf: repeatElement(false, count: newCap - lazyModuleChecked.count))
        }
        lazyModuleChecked[idx] = true
    }

    func ensureLazyModule(for symbolName: String) {
        guard let slash = symbolName.firstIndex(of: "/") else { return }
        let prefix = String(symbolName[..<slash])
        guard let key = lazyModuleKey(for: prefix) else { return }
        guard lazyModules.insert(key).inserted else { return }
        loadLazyModule(key)
    }

    private func registerBasicBuiltins() {
        registerModule(namespace: "", [
("println", { task, argc, argv in
                var parts: [String] = []
                parts.reserveCapacity(argc)
                for i in 0..<argc {
                    if let s = argv[i].obj as? StrObj {
                        parts.append(s.str)
                    } else {
                        parts.append(task.vm.formatVal(argv[i]))
                    }
                }
                print(parts.joined(separator: " "))
                // PORTABILITY: Glibc declares stdout as a mutable global FILE*,
                // which Swift 6 strict concurrency rejects in a closure context.
                // fflush(nil) flushes all open output streams (POSIX).
                fflush(nil)
                return (.done, .nil)
            }),("str", { task, argc, argv in
                var acc = ""
                for i in 0..<argc {
                    if let s = argv[i].obj as? StrObj { acc += s.str }
                    else { acc += task.vm.formatVal(argv[i]) }
                }
                return (.done, .obj(StrObj(acc)))
            }),("to-str", { task, argc, argv in
                guard argc >= 1 else {
                    let empty: Val = .obj(StrObj(""))
                    return (.done, empty)
                }
                if let s = argv[0].obj as? StrObj {
                    let same: Val = .obj(s)
                    return (.done, same)
                }
                if argv[0].isUnsignedInt {
                    let out: Val = .obj(StrObj(String(argv[0].asU64)))
                    return (.done, out)
                }
                if argv[0].isSignedInt {
                    let out: Val = .obj(StrObj(String(argv[0].asI64)))
                    return (.done, out)
                }
                let out: Val = .obj(StrObj(task.vm.formatVal(argv[0])))
                return (.done, out)
            }),
            ("u16", { _, argc, argv in
                (.done, .u16(argc > 0 ? UInt16(truncatingIfNeeded: argv[0].asU64) : 0))
            }),
            ("u32", { _, argc, argv in
                (.done, .u32(argc > 0 ? UInt32(truncatingIfNeeded: argv[0].asU64) : 0))
            }),
            ("u64", { _, argc, argv in
                (.done, .u64(argc > 0 ? argv[0].asU64 : 0))
            }),
            ("i32", { _, argc, argv in
                (.done, .i32(argc > 0 ? Int32(truncatingIfNeeded: argv[0].asI64) : 0))
            }),
            ("weak", { task, argc, argv in
                guard argc == 1, argv[0].tag == .obj, let target = argv[0].obj else {
                    return (.done, task.vm.makeErr("type-error", "weak expects a heap object"))
                }
                return (.done, .obj(WeakRefObj(target)))
            })
        ])
        registerModule(namespace: "", [
("deref", { _, argc, argv in
                guard argc == 1, let w = argv[0].obj as? WeakRefObj, let t = w.target else {
                    return (.done, .nil)
                }
                return (.done, .obj(t))
            }),("array", { _, argc, argv in
                var items: [Val] = []
                items.reserveCapacity(argc)
                for i in 0..<argc {
                    let item: Val = argv[i]
                    items.append(item)
                }
                let out: Val = .obj(ArrayObj(items))
                return (.done, out)
            }),("array/push!", { task, argc, argv in
                if argc == 2, let a = argv[0].obj as? ArrayObj {
                    a.items.append(argv[1])
                    if argv[1].tag == .obj && CycleGraph.valCanReachContainer(argv[1]) {
                        task.vm.trackCycleCandidate(a)
                        task.vm.trackStoredValue(argv[1])
                    }
                }
                return (.done, argc > 0 ? argv[0] : .nil)
            }),("er/splice-append", { task, argc, argv in
                if argc == 2, let dst = argv[0].obj as? ArrayObj, let src = argv[1].obj as? ArrayObj {
                    dst.items.append(contentsOf: src.items)
                    if src.items.contains(where: { $0.tag == .obj && CycleGraph.valCanReachContainer($0) }) {
                        task.vm.trackCycleCandidate(dst)
                        for value in src.items { task.vm.trackStoredValue(value) }
                    }
                }
                return (.done, argc > 0 ? argv[0] : .nil)
            }),("u8-array", { _, argc, argv in
                if argc == 1 && argv[0].isInt {
                    return (.done, .obj(ByteBufObj(elemType: .u8, count: Int(argv[0].asU64))))
                }
                let buf = ByteBufObj(elemType: .u8, count: argc)
                let p = buf.ptr.assumingMemoryBound(to: UInt8.self)
                for i in 0..<argc { p[i] = UInt8(truncatingIfNeeded: argv[i].asU64) }
                return (.done, .obj(buf))
            }),("u8-view", { task, argc, argv in
                guard argc == 3, let parent = argv[0].obj as? ByteBufObj else {
                    return (.done, task.vm.makeErr("type-error", "u8-view expects (bytebuf, start, len)"))
                }
                return (.done, .obj(ByteBufObj(viewOf: parent, start: Int(argv[1].asU64), count: Int(argv[2].asU64))))
            }),("buf-set!", { task, argc, argv in
                guard argc == 3, let b = argv[0].obj as? ByteBufObj else {
                    return (.done, task.vm.makeErr("type-error", "buf-set! expects (buffer, index, value)"))
                }
                let idx = Int(argv[1].asI64)
                guard idx >= 0, idx < b.len else {
                    return (.done, task.vm.makeErr("bounds-error", "buf-set! index out of range"))
                }
                switch b.elemType {
                case .u8:  b.ptr.assumingMemoryBound(to: UInt8.self)[idx] = UInt8(truncatingIfNeeded: argv[2].asU64)
                case .i64: b.ptr.assumingMemoryBound(to: Int64.self)[idx] = argv[2].asI64
                case .f64: b.ptr.assumingMemoryBound(to: Double.self)[idx] = argv[2].asF64
                }
                return (.done, argv[0])
            }),("buf-fill!", { task, argc, argv in
                guard argc == 2, let b = argv[0].obj as? ByteBufObj else {
                    return (.done, task.vm.makeErr("type-error", "buf-fill! expects (buffer, value)"))
                }
                switch b.elemType {
                case .u8:
                    memset(b.ptr, Int32(truncatingIfNeeded: argv[1].asU64), b.byteLen)
                case .i64:
                    let p = b.ptr.assumingMemoryBound(to: Int64.self)
                    for i in 0..<b.len { p[i] = argv[1].asI64 }
                case .f64:
                    let p = b.ptr.assumingMemoryBound(to: Double.self)
                    for i in 0..<b.len { p[i] = argv[1].asF64 }
                }
                return (.done, argv[0])
            }),("buf/ptr", { task, argc, argv in
                if argc == 1, let b = argv[0].obj as? ByteBufObj {
                    task.vm.ffiInUse = true
                    return (.done, .ptr(b.ptr))
                }
                return (.done, .ptr(nil))
            }),("i64-array", { _, argc, argv in
                let buf = ByteBufObj(elemType: .i64, count: argc)
                let p = buf.ptr.assumingMemoryBound(to: Int64.self)
                for i in 0..<argc { p[i] = argv[i].asI64 }
                return (.done, .obj(buf))
            })
        ])
        registerModule(namespace: "", [
("f64-array", { _, argc, argv in
                let buf = ByteBufObj(elemType: .f64, count: argc)
                let p = buf.ptr.assumingMemoryBound(to: Double.self)
                for i in 0..<argc { p[i] = argv[i].asF64 }
                return (.done, .obj(buf))
            }),("str->u8", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str->u8 expects a string"))
                }
                let utf8 = Array(s.str.utf8)
                let buf = ByteBufObj(elemType: .u8, count: utf8.count)
                utf8.withUnsafeBytes { raw in
                    if let src = raw.baseAddress, !utf8.isEmpty {
                        buf.ptr.copyMemory(from: src, byteCount: utf8.count)
                    }
                }
                return (.done, .obj(buf))
            }),("u8->str", { task, argc, argv in
                guard argc >= 1, let b = argv[0].obj as? ByteBufObj else {
                    return (.done, task.vm.makeErr("type-error", "u8->str expects a ByteBuf"))
                }
                let count = min(argc >= 2 ? Int(argv[1].asU64) : b.len, b.byteLen)
                let raw = UnsafeBufferPointer(start: b.ptr.assumingMemoryBound(to: UInt8.self), count: count)
                return (.done, .obj(StrObj(String(decoding: raw, as: UTF8.self))))
            }),("hash-map", { _, argc, argv in
                let m = MapObj()
                m.reserveCapacity(argc / 2)
                var i = 0
                while i + 1 < argc {
                    m.set(argv[i], argv[i + 1])
                    i += 2
                }
                return (.done, .obj(m))
            }),("hash-set", { task, argc, argv in
                let set = ValSet()
                set.reserveCapacity(argc)
                for i in 0..<argc { set.insert(argv[i]) }
                let result = SetObj(set)
                task.vm.trackSetIfNeeded(result)
                return (.done, .obj(result))
            }),("make-tree", { _, argc, argv in
                let t = TreeObj()
                var i = 0
                while i + 1 < argc {
                    t.insert(argv[i], argv[i + 1])
                    i += 2
                }
                return (.done, .obj(t))
            }),("make-graph", { task, argc, argv in
                let g = GraphObj()
                task.vm.trackGraphIfNeeded(g)
                var i = 0
                while i + 1 < argc {
                    let from = argv[i]
                    _ = g.findOrAdd(from)
                    if let edges = argv[i + 1].obj as? ArrayObj {
                        for e in edges.items {
                            if let pair = e.obj as? ArrayObj, pair.items.count >= 2 {
                                g.addEdge(from: from, to: pair.items[0], weight: pair.items[1].asU64)
                            }
                        }
                    }
                    i += 2
                }
                return (.done, .obj(g))
            }),("get", { task, argc, argv in
                guard argc >= 2 else { return (.done, .nil) }
                let def = argc >= 3 ? argv[2] : .nil
                if let m = argv[0].obj as? MapObj {
                    return (.done, m.get(argv[1]) ?? def)
                }
                if let a = argv[0].obj as? ArrayObj {
                    let idx = Int(argv[1].asU64)
                    return (.done, idx < a.items.count ? a.items[idx] : def)
                }
                if let b = argv[0].obj as? ByteBufObj {
                    let idx = Int(argv[1].asU64)
                    guard idx < b.len else { return (.done, def) }
                    switch b.elemType {
                    case .u8:  return (.done, .u8(b.ptr.assumingMemoryBound(to: UInt8.self)[idx]))
                    case .i64: return (.done, .i64(b.ptr.assumingMemoryBound(to: Int64.self)[idx]))
                    case .f64: return (.done, .f64(b.ptr.assumingMemoryBound(to: Double.self)[idx]))
                    }
                }
                if argv[0].obj is StructObj && argv[1].tag == .kw {
                    return (.done, task.vm.structGetField(argv[0], argv[1].aux))
                }
                return (.done, def)
            })
        ])
        registerModule(namespace: "", [
("assoc", { task, argc, argv in
                if argc >= 3, let m = argv[0].obj as? MapObj {
                    m.set(argv[1], argv[2])
                    if (argv[1].tag == .obj && CycleGraph.valCanReachContainer(argv[1])) ||
                        (argv[2].tag == .obj && CycleGraph.valCanReachContainer(argv[2])) {
                        task.vm.trackCycleCandidate(m)
                        task.vm.trackStoredValue(argv[1])
                        task.vm.trackStoredValue(argv[2])
                    }
                }
                return (.done, argc >= 1 ? argv[0] : .nil)
            }),("len", { _, argc, argv in
                guard argc == 1, let o = argv[0].obj else { return (.done, .u64(0)) }
                if let s = o as? StrObj { return (.done, .u64(UInt64(s.str.utf8.count))) }
                if let a = o as? ArrayObj { return (.done, .u64(UInt64(a.items.count))) }
                if let b = o as? ByteBufObj { return (.done, .u64(UInt64(b.len))) }
                if let m = o as? MapObj { return (.done, .u64(UInt64(m.count))) }
                if let s = o as? SetObj { return (.done, .u64(UInt64(s.set.count))) }
                if let t = o as? TreeObj { return (.done, .u64(UInt64(t.count))) }
                if let g = o as? GraphObj { return (.done, .u64(UInt64(g.vertices.count))) }
                if let sized = o as? LispSized { return (.done, .u64(UInt64(sized.lispCount))) }
                return (.done, .u64(0))
            }),("slice", { _, argc, argv in
                guard argc >= 3, let o = argv[0].obj else { return (.done, .nil) }
                let start = Int(argv[1].asU64)
                let end = Int(argv[2].asU64)
                if let src = o as? ByteBufObj {
                    let e = min(end, src.len)
                    let n = max(0, e - start)
                    let dst = ByteBufObj(elemType: .u8, count: n)
                    if n > 0 { dst.ptr.copyMemory(from: src.ptr.advanced(by: start), byteCount: n) }
                    return (.done, .obj(dst))
                }
                if let src = o as? ArrayObj {
                    let e = min(end, src.items.count)
                    let items = start < e ? Array(src.items[start..<e]) : []
                    return (.done, .obj(ArrayObj(items)))
                }
                return (.done, .nil)
            }),("bit-or", { _, argc, argv in
                var acc: UInt64 = 0
                for i in 0..<argc { acc |= argv[i].asU64 }
                return (.done, (argc > 0 && argv[0].tag == .u32) ? .u32(UInt32(truncatingIfNeeded: acc)) : .u64(acc))
            }),("bit-xor", { _, argc, argv in
                var acc: UInt64 = argc > 0 ? argv[0].asU64 : 0
                for i in 1..<argc { acc ^= argv[i].asU64 }
                return (.done, (argc > 0 && argv[0].tag == .u32) ? .u32(UInt32(truncatingIfNeeded: acc)) : .u64(acc))
            }),("spawn", { task, argc, argv in
                guard argc == 1, let cl = argv[0].obj as? ClosureObj, let r = task.reactor else {
                    return (.done, task.vm.makeErr("type-error", "spawn expects a zero-arg function"))
                }
                let child = VMTask(vm: task.vm, reactor: r, entry: cl)
                r.activeTasks += 1
                r.enqueueReady(child)
                return (.done, .kw(task.vm.intern("spawned")))
            })
        ])
    }

    private func registerSysIOBuiltins() {
        registerModule(namespace: "sys.io", [
            ("open", { task, argc, argv in
                let vm = task.vm
                guard (argc == 2 || argc == 3), let uriObj = argv[0].obj as? StrObj,
                      let r = task.reactor else {
                    return (.done, vm.makeErr("type-error",
                        "sys.io/open expects (uri:str, modes:u32 [, options:map])"))
                }
                let uri = uriObj.str
                let mode = UInt32(truncatingIfNeeded: argv[1].asU64)
                // The two-argument form is unchanged and does no option work,
                // so file/memory opens keep their existing cost.
                var timeouts = TcpOpenTimeouts()
                if argc == 3 {
                    if !uri.hasPrefix("tcp://") {
                        return (.done, vm.makeErr("invalid-option",
                            "options are only valid for tcp:// streams"))
                    }
                    let (parsed, optionError) = parseTcpOpenTimeouts(vm, argv[2])
                    if let optionError { return (.done, optionError) }
                    guard let parsed else {
                        return (.done, vm.makeErr("invalid-option", "invalid tcp options"))
                    }
                    timeouts = parsed
                }

                if uri.hasPrefix("mem://") {
                    let s = StreamObj(kind: .memory, fd: -1, caps: [.readable, .writable, .seekable], reactor: r)
                    return (.done, .obj(s))
                }
                if uri.hasPrefix("file://") {
                    let path = String(uri.dropFirst(7))
                    let canRead = (mode & 1) != 0
                    let canWrite = (mode & 2) != 0
                    var oflags: Int32 = (canRead && canWrite) ? O_RDWR : (canWrite ? O_WRONLY : O_RDONLY)
                    if (mode & 4) != 0 { oflags |= O_CREAT }
                    if (mode & 8) != 0 { oflags |= O_TRUNC }
                    if (mode & 16) != 0 { oflags |= O_APPEND }
                    if vm.policy.safe { oflags |= O_NOFOLLOW }

                    let needRead = canRead || (!canRead && !canWrite)
                    let needWrite = canWrite || (mode & 4) != 0
                    let (checkedPath, deny) = vm.policy.checkFile(path, needRead: needRead, needWrite: needWrite)
                    if let deny {
                        return (.done, vm.makeErr("policy-denied", deny))
                    }
                    guard let path = checkedPath else {
                        return (.done, vm.makeErr("policy-denied", "path denied"))
                    }
                    let fd = path.withCString { open($0, oflags, 0o644) }
                    if fd < 0 {
                        return (.done, vm.makeErr("open-file", swiftString(cString: strerror(errno))))
                    }
                    var fileStat = stat()
                    if fstat(fd, &fileStat) == 0 && vm.policy.safe &&
                        fileStat.st_size > off_t(vm.policy.maxFileBytes) {
                        close(fd)
                        return (.done, vm.makeErr("policy-denied", "file exceeds safe-mode size limit"))
                    }
                    var caps: StreamCaps = [.isFile, .seekable, .zeroCopy]
                    if canRead { caps.insert(.readable) }
                    if canWrite { caps.insert(.writable) }
                    let s = StreamObj(kind: .file, fd: fd, caps: caps, reactor: r)
                    if (mode & 16) != 0 {
                        var st = stat()
                        if fstat(fd, &st) == 0 { s.offset = UInt64(st.st_size) }
                    }
                    return (.done, .obj(s))
                }
                if uri.hasPrefix("tcp://") {
                    let spec = String(uri.dropFirst(6))
                    guard let (host, port) = parseHostPort(spec) else {
                        return (.done, vm.makeErr("invalid-uri", "expected tcp://host:port"))
                    }
                    let (addresses, resolveError) = resolveAddresses(host: host, port: port, passive: false)
                    if let resolveError {
                        return (.done, vm.makeErr("resolve-err", resolveError))
                    }
                    let (allowedAddresses, policyError) = vm.policy.filterConnect(
                        host: host, port: port, addresses: addresses)
                    if let policyError {
                        return (.done, vm.makeErr("policy-denied", policyError))
                    }
                    var lastError = "no usable address"
                    for resolved in allowedAddresses {
                        let fd = socket(resolved.family, resolved.sockType, resolved.proto)
                        if fd < 0 {
                            lastError = swiftString(cString: strerror(errno))
                            continue
                        }
                        setNonBlocking(fd)
                        var storage = resolved.storage
                        let rc = withUnsafePointer(to: &storage) { ptr in
                            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                                connect(fd, sa, resolved.length)
                            }
                        }
                        if rc == 0 {
                            let s = makeTcpClientStream(r, fd: fd, timeouts)
                            return (.done, .obj(s))
                        }
                        if errno == EINPROGRESS {
                            let s = makeTcpClientStream(r, fd: fd, timeouts)
                            r.parkIo(PendingIo(fd: fd, op: .connect, task: task, stream: s,
                                               deadlineMs: deadlineFromNowMs(s.connectTimeoutMs)))
                            return (.yielded, .nil)
                        }
                        lastError = swiftString(cString: strerror(errno))
                        close(fd)
                    }
                    return (.done, vm.makeErr("connect-err", lastError))
                }
                return (.done, vm.makeErr("unsupported-scheme", uri))
            }),

            ("read", { task, argc, argv in
                let vm = task.vm
                guard argc == 4, let s = argv[0].obj as? StreamObj, let buf = argv[1].obj as? ByteBufObj else {
                    return (.done, vm.makeErr("type-error", "sys.io/read expects (stream, u8-buf, off, len)"))
                }
                let off = Int(argv[2].asU64)
                let len = Int(argv[3].asU64)
                guard s.caps.contains(.readable), off >= 0, len >= 0, off + len <= buf.cap else {
                    return (.done, vm.makeErr("bounds-error", "stream unreadable or buffer overflow"))
                }
                if s.closed { return (.done, vm.makeErr("closed", "stream is closed")) }
                if vm.policy.safe && len > vm.policy.maxStreamReadBytes {
                    return (.done, vm.makeErr("policy-denied", "read length exceeds safe-mode limit"))
                }

                if let ssl = s.ssl {
                    let ask = Int32(min(len, Int(Int32.max)))
                    let n = SSL_read(ssl, buf.ptr.advanced(by: off), ask)
                    if n > 0 { return (.done, .u64(UInt64(n))) }
                    let err = SSL_get_error(ssl, n)
                    if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                        task.reactor?.parkIo(PendingIo(
                            fd: s.fd, op: .tlsRead, task: task, stream: s,
                            buf: buf, off: off, len: len,
                            deadlineMs: s.ioTimeoutMs > 0 ? monotonicNowMs() + s.ioTimeoutMs : 0,
                            wantWrite: err == SSL_ERROR_WANT_WRITE))
                        return (.yielded, .nil)
                    }
                    if err == SSL_ERROR_ZERO_RETURN { return (.done, .u64(0)) }
                    return (.done, vm.makeErr("tls-read", tlsErrorText(ssl)))
                }

                switch s.kind {
                case .memory:
                    if s.memReadPos >= s.memData.count { return (.done, .u64(0)) }
                    let n = min(len, s.memData.count - s.memReadPos)
                    s.memData.withUnsafeBytes { raw in
                        if let base = raw.baseAddress {
                            buf.ptr.advanced(by: off).copyMemory(from: base.advanced(by: s.memReadPos), byteCount: n)
                        }
                    }
                    s.memReadPos += n
                    return (.done, .u64(UInt64(n)))

                case .file:
                    guard let r = task.reactor else { return (.done, vm.makeErr("no-reactor", "missing reactor")) }
                    let (fdCopy, offCopy) = r.diskLock.withLock { () -> (Int32, off_t) in
                        let cur = off_t(s.offset)
                        let dupFd = dup(s.fd)
                        if dupFd >= 0 { s.offset += UInt64(len) }
                        return (dupFd, cur)
                    }
                    guard fdCopy >= 0 else {
                        return (.done, vm.makeErr("io-read", swiftString(cString: strerror(errno))))
                    }
                    r.enqueueDiskWork(DiskWorkItem(isWrite: false, fdCopy: fdCopy, offsetCopy: offCopy,
                                                   task: task, stream: s, buf: buf, off: off, len: len))
                    return (.yielded, .nil)

                case .tcp, .listener:
                    let n = recv(s.fd, buf.ptr.advanced(by: off), len, 0)
                    if n >= 0 { return (.done, .u64(UInt64(n))) }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        task.reactor?.parkIo(PendingIo(fd: s.fd, op: .read, task: task, stream: s,
                                                       buf: buf, off: off, len: len,
                                                       deadlineMs: deadlineFromNowMs(s.readTimeoutMs)))
                        return (.yielded, .nil)
                    }
                    return (.done, vm.makeErr("io-read", swiftString(cString: strerror(errno))))
                }
            }),

            ("write", { task, argc, argv in
                let vm = task.vm
                guard argc == 4, let s = argv[0].obj as? StreamObj, let buf = argv[1].obj as? ByteBufObj else {
                    return (.done, vm.makeErr("type-error", "sys.io/write expects (stream, u8-buf, off, len)"))
                }
                let off = Int(argv[2].asU64)
                let len = Int(argv[3].asU64)
                guard s.caps.contains(.writable), off >= 0, len >= 0, off + len <= buf.cap else {
                    return (.done, vm.makeErr("bounds-error", "stream unwritable or buffer overflow"))
                }
                if s.closed { return (.done, vm.makeErr("closed", "stream is closed")) }
                if vm.policy.safe && len > vm.policy.maxStreamReadBytes {
                    return (.done, vm.makeErr("policy-denied", "read length exceeds safe-mode limit"))
                }

                if let ssl = s.ssl {
                    let ask = Int32(min(len, Int(Int32.max)))
                    let n = SSL_write(ssl, buf.ptr.advanced(by: off), ask)
                    if n > 0 { return (.done, .u64(UInt64(n))) }
                    let err = SSL_get_error(ssl, n)
                    if err == SSL_ERROR_WANT_READ || err == SSL_ERROR_WANT_WRITE {
                        task.reactor?.parkIo(PendingIo(
                            fd: s.fd, op: .tlsWrite, task: task, stream: s,
                            buf: buf, off: off, len: len,
                            deadlineMs: s.ioTimeoutMs > 0 ? monotonicNowMs() + s.ioTimeoutMs : 0,
                            wantWrite: err == SSL_ERROR_WANT_WRITE))
                        return (.yielded, .nil)
                    }
                    return (.done, vm.makeErr("tls-write", tlsErrorText(ssl)))
                }

                switch s.kind {
                case .memory:
                    let raw = UnsafeBufferPointer(start: buf.ptr.advanced(by: off).assumingMemoryBound(to: UInt8.self), count: len)
                    s.memData.append(contentsOf: raw)
                    return (.done, .u64(UInt64(len)))

                case .file:
                    guard let r = task.reactor else { return (.done, vm.makeErr("no-reactor", "missing reactor")) }
                    let (fdCopy, offCopy) = r.diskLock.withLock { () -> (Int32, off_t) in
                        let cur = off_t(s.offset)
                        let dupFd = dup(s.fd)
                        if dupFd >= 0 { s.offset += UInt64(len) }
                        return (dupFd, cur)
                    }
                    guard fdCopy >= 0 else {
                        return (.done, vm.makeErr("io-write", swiftString(cString: strerror(errno))))
                    }
                    r.enqueueDiskWork(DiskWorkItem(isWrite: true, fdCopy: fdCopy, offsetCopy: offCopy,
                                                   task: task, stream: s, buf: buf, off: off, len: len))
                    return (.yielded, .nil)

                case .tcp, .listener:
                    let n = send(s.fd, buf.ptr.advanced(by: off), len, 0)
                    if n >= 0 { return (.done, .u64(UInt64(n))) }
                    if errno == EAGAIN || errno == EWOULDBLOCK {
                        task.reactor?.parkIo(PendingIo(fd: s.fd, op: .write, task: task, stream: s,
                                                       buf: buf, off: off, len: len,
                                                       deadlineMs: deadlineFromNowMs(s.writeTimeoutMs)))
                        return (.yielded, .nil)
                    }
                    return (.done, vm.makeErr("io-write", swiftString(cString: strerror(errno))))
                }
            }),

            ("splice", { _, argc, argv in
                guard argc == 3, let src = argv[0].obj as? StreamObj, let dst = argv[1].obj as? StreamObj,
                      src.kind == .file, dst.kind == .tcp, !src.closed, !dst.closed else {
                    return (.done, .nil)
                }
                let maxBytes = argv[2].asU64
                #if canImport(Darwin)
                var len = off_t(min(maxBytes, 0x7FFF_FFFF))
                let rc = sendfile(src.fd, dst.fd, off_t(src.offset), &len, nil, 0)
                if rc == 0 || (rc < 0 && errno == EAGAIN && len > 0) {
                    src.offset += UInt64(len)
                    return (.done, .u64(UInt64(len)))
                }
                #else
                var off = off_t(src.offset)
                let sent = sendfile(dst.fd, src.fd, &off, Int(min(maxBytes, 0x7FFF_F000)))
                if sent >= 0 {
                    src.offset = UInt64(off)
                    return (.done, .u64(UInt64(sent)))
                }
                #endif
                return (.done, .nil)
            }),

            ("close", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StreamObj else {
                    return (.done, task.vm.makeErr("type-error", "sys.io/close expects (stream)"))
                }
                s.closeSafely()
                return (.done, .kw(task.vm.kwOk))
            })
        ])
    }

    private func registerNetBuiltins() {
        registerModule(namespace: "net", [
            ("listen", { task, argc, argv in
                let vm = task.vm
                guard argc == 1, let uriObj = argv[0].obj as? StrObj, uriObj.str.hasPrefix("tcp://"),
                      let (host, port) = parseHostPort(String(uriObj.str.dropFirst(6))) else {
                    return (.done, vm.makeErr("invalid-uri", "net/listen expects tcp://host:port"))
                }
                if let deny = vm.policy.checkBind(host: host, port: port) {
                    return (.done, vm.makeErr("policy-denied", deny))
                }
                let (addresses, resolveError) = resolveAddresses(host: host, port: port, passive: true)
                if let resolveError {
                    return (.done, vm.makeErr("resolve-err", resolveError))
                }
                var listenFd: Int32 = -1
                var boundPort: UInt16 = 0
                var lastError = "no usable bind address"
                for resolved in addresses {
                    let fd = socket(resolved.family, resolved.sockType, resolved.proto)
                    if fd < 0 {
                        lastError = swiftString(cString: strerror(errno))
                        continue
                    }
                    var yes: Int32 = 1
                    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))
                    if resolved.family == AF_INET6 {
                        // Prefer dual-stack when binding a wildcard/specific v6
                        // address. Failure is non-fatal on platforms that
                        // default to v6-only.
                        var no: Int32 = 0
                        setsockopt(fd, Int32(IPPROTO_IPV6), Int32(IPV6_V6ONLY), &no, socklen_t(MemoryLayout<Int32>.size))
                    }
                    setNonBlocking(fd)

                    var storage = resolved.storage
                    let brc = withUnsafePointer(to: &storage) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            bind(fd, sa, resolved.length)
                        }
                    }
                    if brc < 0 {
                        lastError = swiftString(cString: strerror(errno))
                        close(fd)
                        continue
                    }
                    if listen(fd, 128) < 0 {
                        lastError = swiftString(cString: strerror(errno))
                        close(fd)
                        continue
                    }
                    var actual = sockaddr_storage()
                    var slen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                    withUnsafeMutablePointer(to: &actual) { ptr in
                        ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                            _ = getsockname(fd, sa, &slen)
                        }
                    }
                    listenFd = fd
                    boundPort = storagePort(actual)
                    break
                }
                if listenFd < 0 {
                    return (.done, vm.makeErr("bind-err", lastError))
                }
                let ls = StreamObj(kind: .listener, fd: listenFd, caps: [], reactor: task.reactor)
                let info = MapObj(uniquePairs: [
                    (key: .kw(vm.intern("stream")), value: .obj(ls)),
                    (key: .kw(vm.intern("port")), value: .u16(boundPort))
                ])
                return (.done, .obj(info))
            }),

            ("accept", { task, argc, argv in
                let vm = task.vm
                guard argc == 1, let ls = argv[0].obj as? StreamObj else {
                    return (.done, vm.makeErr("type-error", "net/accept expects listener stream"))
                }
                if ls.closed { return (.done, vm.makeErr("closed", "listener closed")) }
                var addr = sockaddr_storage()
                var alen = socklen_t(MemoryLayout<sockaddr_storage>.size)
                let cfd = withUnsafeMutablePointer(to: &addr) { ptr in
                    ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                        accept(ls.fd, sa, &alen)
                    }
                }
                if cfd >= 0 {
                    setNonBlocking(cfd)
                    let cs = StreamObj(kind: .tcp, fd: cfd, caps: [.readable, .writable, .zeroCopy], reactor: task.reactor)
                    tlsDebug("net/accept listener=\(ObjectIdentifier(ls)) ctx=\(String(describing: ls.sslCtx))\n")
                    if let ctx = ls.sslCtx {
                        guard let ssl = tlsWrapAccepted(ctx: ctx, fd: cfd) else {
                            cs.closeSafely()
                            return (.done, vm.makeErr("tls-accept", "SSL_new failed"))
                        }
                        cs.ssl = ssl
                        task.reactor?.parkIo(PendingIo(
                            fd: cfd, op: .tlsHandshake, task: task, stream: cs,
                            deadlineMs: ls.ioTimeoutMs > 0 ? monotonicNowMs() + ls.ioTimeoutMs : 0,
                            serverMode: true))
                        return (.yielded, .nil)
                    }
                    return (.done, .obj(cs))
                }
                if errno == EAGAIN || errno == EWOULDBLOCK {
                    task.reactor?.parkIo(PendingIo(fd: ls.fd, op: .accept, task: task, stream: ls))
                    return (.yielded, .nil)
                }
                return (.done, vm.makeErr("accept-err", swiftString(cString: strerror(errno))))
            })
        ])
    }

    private func registerTimeBuiltins() {
        registerModule(namespace: "sys.time", [
            ("sleep", { task, argc, argv in
                let ms = argc >= 1 ? argv[0].asU64 : 0
                if ms == 0 { return (.done, .kw(task.vm.kwOk)) }
                task.reactor?.parkIo(PendingIo(fd: -1, op: .timer, task: task, deadlineMs: monotonicNowMs() + ms))
                return (.yielded, .nil)
            }),
            ("now-ms", { _, _, _ in (.done, .u64(monotonicNowMs())) })
        ])
    }

    private func registerIterBuiltins() {
        registerModule(namespace: "iter", [
            ("from-fn", { task, argc, argv in
                guard argc == 1 else { return (.done, .nil) }
                let it = IterObj(kind: .fnSource)
                it.setFunction(argv[0])
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("map", { task, argc, argv in
                guard argc == 2, let inner = self.ensureIterValue(argv[1]) else { return (.done, .nil) }
                let it = IterObj(kind: .map)
                it.setFunction(argv[0])
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("filter", { task, argc, argv in
                guard argc == 2, let inner = self.ensureIterValue(argv[1]) else { return (.done, .nil) }
                let it = IterObj(kind: .filter)
                it.setFunction(argv[0])
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("take", { task, argc, argv in
                guard argc == 2, let inner = self.ensureIterValue(argv[1]) else { return (.done, .nil) }
                let it = IterObj(kind: .take)
                it.index = Int(argv[0].asU64)
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("ensure", { _, argc, argv in
                guard argc == 1, let it = self.ensureIterValue(argv[0]) else { return (.done, .nil) }
                return (.done, .obj(it))
            }),
            ("drop", { task, argc, argv in
                guard argc == 2, let inner = self.ensureIterValue(argv[1]) else { return (.done, .nil) }
                let it = IterObj(kind: .drop)
                it.index = max(0, Int(argv[0].asI64))
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("chain", { task, argc, argv in
                guard argc == 2, let a = self.ensureIterValue(argv[0]), let b = self.ensureIterValue(argv[1]) else {
                    return (.done, .nil)
                }
                let it = IterObj(kind: .chain)
                it.inner = a
                it.inner2 = b
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("enumerate", { task, argc, argv in
                guard argc == 1, let inner = self.ensureIterValue(argv[0]) else { return (.done, .nil) }
                let it = IterObj(kind: .enumerate)
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("zip", { task, argc, argv in
                guard argc == 2, let a = self.ensureIterValue(argv[0]), let b = self.ensureIterValue(argv[1]) else {
                    return (.done, .nil)
                }
                let it = IterObj(kind: .zip)
                it.inner = a
                it.inner2 = b
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("step-by", { task, argc, argv in
                guard argc == 2, let inner = self.ensureIterValue(argv[1]) else { return (.done, .nil) }
                let n = Int(argv[0].asI64)
                guard n > 0 else { return (.done, self.makeErr("bounds-error", "iter/step-by expects a positive stride")) }
                let it = IterObj(kind: .stepBy)
                it.stride = n
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("dedupe", { task, argc, argv in
                guard argc == 1, let inner = self.ensureIterValue(argv[0]) else { return (.done, .nil) }
                let it = IterObj(kind: .dedupe)
                it.inner = inner
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("range", { task, argc, argv in
                guard argc >= 2 else { return (.done, task.vm.makeErr("type-error", "iter/range expects (start, end)")) }
                let start = argv[0].asI64
                let end = argv[1].asI64
                let step = argc >= 3 ? argv[2].asI64 : 1
                guard step != 0 else { return (.done, task.vm.makeErr("bounds-error", "iter/range step must be nonzero")) }
                let it = IterObj(kind: .range)
                it.index = Int(start)
                it.rangeEnd = end
                it.rangeStep = step
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            }),
            ("repeat", { task, argc, argv in
                guard argc >= 2 else { return (.done, task.vm.makeErr("type-error", "iter/repeat expects (value, count)")) }
                let count = Int(argv[1].asI64)
                guard count >= 0 else { return (.done, task.vm.makeErr("bounds-error", "iter/repeat count must be >= 0")) }
                let it = IterObj(kind: .slice)
                it.snapshot = Array(repeating: argv[0], count: count)
                task.vm.trackIterIfNeeded(it)
                return (.done, .obj(it))
            })
        ])
    }

    private func registerTreeBuiltins() {
        registerModule(namespace: "tree", [
            ("insert", { task, argc, argv in
                if argc == 3, let t = argv[0].obj as? TreeObj {
                    t.insert(argv[1], argv[2])
                    if (argv[1].tag == .obj && CycleGraph.valCanReachContainer(argv[1])) ||
                        (argv[2].tag == .obj && CycleGraph.valCanReachContainer(argv[2])) {
                        task.vm.trackCycleCandidate(t)
                        task.vm.trackStoredValue(argv[1])
                        task.vm.trackStoredValue(argv[2])
                    }
                }
                return (.done, argc > 0 ? argv[0] : .nil)
            }),
            ("in-order", { _, argc, argv in
                guard argc == 1, let t = argv[0].obj as? TreeObj else { return (.done, .nil) }
                return (.done, .obj(ArrayObj(t.inOrderPairs())))
            })
        ])
    }

    private func registerGraphBuiltins() {
        registerModule(namespace: "graph", [
            ("bfs", { task, argc, argv in
                guard argc == 2, let g = argv[0].obj as? GraphObj else {
                    return (.done, task.vm.makeErr("type-error", "graph/bfs expects (graph, start-node)"))
                }
                guard let start = g.indexMap[argv[1]] else { return (.done, .obj(ArrayObj([]))) }
                if let cached = g.bfsCache[start] {
                    return (.done, .obj(ArrayObj(cached)))
                }
                var vis = Array(repeating: false, count: g.vertices.count)
                var queue = [start]
                var head = 0
                vis[start] = true
                var order: [Val] = []
                while head < queue.count {
                    let u = queue[head]
                    head += 1
                    order.append(g.vertices[u].node)
                    for e in g.vertices[u].edges where !vis[e.toIdx] {
                        vis[e.toIdx] = true
                        queue.append(e.toIdx)
                    }
                }
                g.bfsCache[start] = order
                return (.done, .obj(ArrayObj(order)))
            }),

            ("shortest-path", { task, argc, argv in
                let vm = task.vm
                guard argc == 3, let g = argv[0].obj as? GraphObj else {
                    return (.done, vm.makeErr("type-error", "graph/shortest-path expects (graph, src, dst)"))
                }
                guard let src = g.indexMap[argv[1]], let dst = g.indexMap[argv[2]] else {
                    return (.done, vm.makeErr("no-node", "source or destination node not in graph"))
                }
                let cacheKey = (Int64(src) << 32) | Int64(dst)
                if let cached = g.spCache[cacheKey] {
                    let res = MapObj(uniquePairs: [
                        (key: .kw(vm.intern("path")), value: .obj(ArrayObj(cached.path))),
                        (key: .kw(vm.intern("cost")), value: .u64(cached.cost))
                    ])
                    return (.done, .obj(res))
                }
                let n = g.vertices.count
                var dist = Array(repeating: UInt64.max, count: n)
                var prev = Array(repeating: -1, count: n)
                dist[src] = 0

                // Binary min-heap Dijkstra: O((V + E) log V)
                var heap: [(v: Int, d: UInt64)] = [(src, 0)]
                while !heap.isEmpty {
                    let top = heap[0]
                    let last = heap.removeLast()
                    if !heap.isEmpty {
                        heap[0] = last
                        var i = 0
                        while true {
                            let l = (i << 1) + 1, r = l + 1
                            var smallest = i
                            if l < heap.count && heap[l].d < heap[smallest].d { smallest = l }
                            if r < heap.count && heap[r].d < heap[smallest].d { smallest = r }
                            if smallest == i { break }
                            heap.swapAt(i, smallest)
                            i = smallest
                        }
                    }
                    let u = top.v
                    if top.d > dist[u] { continue }
                    if u == dst { break }

                    for e in g.vertices[u].edges {
                        let nd = dist[u] &+ e.weight
                        if nd < dist[e.toIdx] {
                            dist[e.toIdx] = nd
                            prev[e.toIdx] = u
                            var idx = heap.count
                            heap.append((e.toIdx, nd))
                            while idx > 0 {
                                let p = (idx - 1) >> 1
                                if heap[p].d <= heap[idx].d { break }
                                heap.swapAt(p, idx)
                                idx = p
                            }
                        }
                    }
                }

                if dist[dst] == UInt64.max {
                    return (.done, vm.makeErr("no-path", "destination unreachable"))
                }
                var rev: [Val] = []
                var cur = dst
                while cur >= 0 {
                    rev.append(g.vertices[cur].node)
                    cur = prev[cur]
                }
                rev.reverse()
                g.spCache[cacheKey] = (path: rev, cost: dist[dst])
                let res = MapObj(uniquePairs: [
                    (key: .kw(vm.intern("path")), value: .obj(ArrayObj(rev))),
                    (key: .kw(vm.intern("cost")), value: .u64(dist[dst]))
                ])
                return (.done, .obj(res))
            })
        ])
    }

    private func registerStructBuiltins() {
        registerModule(namespace: "struct", [
            ("make-ctor", { task, argc, argv in
                guard argc == 1, let desc = argv[0].obj as? StructDesc else { return (.done, .nil) }
                let vm = task.vm
                let p = FnProto(nameSym: desc.typeSym)
                p.arity = UInt8(desc.fields.count)
                p.maxRegs = desc.fields.count + 8
                let fnR = UInt8(desc.fields.count)
                let a0 = fnR + 1
                let dConst = p.addConst(.obj(desc))
                p.emit(insABC(.getGlobal, fnR, 0, 0))
                p.emit(vm.intern("struct/instantiate"))
                p.emit(insABx(.loadConst, a0, dConst))
                for i in 0..<desc.fields.count {
                    p.emit(insABC(.move, a0 + 1 + UInt8(i), UInt8(i), 0))
                }
                let resR = a0 + 1 + UInt8(desc.fields.count)
                p.emit(insABC(.call, resR, fnR, UInt8(desc.fields.count + 1)))
                p.emit(insABC(.ret, 0, resR, 0))
                return (.done, .closureVal(ClosureObj(proto: p)))
            }),
            ("instantiate", { task, argc, argv in
                let vm = task.vm
                guard argc >= 1, let desc = argv[0].obj as? StructDesc else {
                    return (.done, vm.makeErr("type-error", "invalid struct descriptor"))
                }
                let st = StructObj(desc: desc)
                if argc - 1 == desc.fields.count && (argc < 2 || argv[1].tag != .kw) {
                    for i in 0..<desc.fields.count {
                        let fv = argv[i + 1]
                        let f = desc.fields[i]
                        guard vm.checkFieldTag(f.expectedTag, fv) else {
                            return (.done, vm.makeErr("field-type-mismatch", vm.symName(f.nameSym)))
                        }
                        st.slots[i] = fv
                        let dst = st.rawLayout.advanced(by: f.offset)
                        switch f.size {
                        case 1: dst.storeBytes(of: UInt8(truncatingIfNeeded: fv.asU64), as: UInt8.self)
                        case 2: dst.storeBytes(of: UInt16(truncatingIfNeeded: fv.asU64), as: UInt16.self)
                        case 4: dst.storeBytes(of: UInt32(truncatingIfNeeded: fv.asU64), as: UInt32.self)
                        case 8: dst.storeBytes(of: fv.asU64, as: UInt64.self)
                        default: break
                        }
                    }
                } else {
                    var i = 1
                    while i + 1 < argc {
                        if argv[i].tag == .kw {
                            let r = vm.structSetField(.obj(st), argv[i].aux, argv[i + 1])
                            if r.isErr { return (.done, r) }
                        }
                        i += 2
                    }
                }
                return (.done, .obj(st))
            }),
            ("set!", { task, argc, argv in
                guard argc == 3, argv[1].tag == .kw else {
                    return (.done, task.vm.makeErr("type-error", "struct/set! expects (obj, :field, val)"))
                }
                return (.done, task.vm.structSetField(argv[0], argv[1].aux, argv[2]))
            }),
            ("sizeof", { _, argc, argv in
                if argc == 1, let st = argv[0].obj as? StructObj {
                    return (.done, .u16(UInt16(st.desc.byteSize)))
                }
                return (.done, .u16(0))
            }),
            ("ptr", { task, argc, argv in
                if task.vm.policy.safe && !task.vm.policy.allowFFI {
                    return (.done, task.vm.makeErr("policy-denied", "struct/ptr is disabled in safe mode"))
                }
                if argc == 1, let st = argv[0].obj as? StructObj {
                    task.vm.ffiInUse = true
                    return (.done, .ptr(st.rawLayout))
                }
                return (.done, .ptr(nil))
            })
        ])
    }

    private func registerCryptoBuiltins() {
        registerModule(namespace: "c.crypto", [
            ("crc32", { task, argc, argv in
                guard argc == 1 else { return (.done, task.vm.makeErr("type-error", "c.crypto/crc32 expects ByteBuf or String")) }
                func crc32Bytes(_ ptr: UnsafePointer<UInt8>, _ len: Int) -> UInt32 {
                    var crc: UInt32 = 0xFFFF_FFFF
                    crc32Table.withUnsafeBufferPointer { table in
                        for i in 0..<len {
                            crc = table[Int((crc ^ UInt32(ptr[i])) & 0xFF)] ^ (crc >> 8)
                        }
                    }
                    return ~crc
                }
                if let b = argv[0].obj as? ByteBufObj {
                    return (.done, .u32(crc32Bytes(b.ptr.assumingMemoryBound(to: UInt8.self), b.byteLen)))
                }
                if let s = argv[0].obj as? StrObj {
                    let utf8 = Array(s.str.utf8)
                    return (.done, .u32(utf8.withUnsafeBufferPointer { crc32Bytes($0.baseAddress!, utf8.count) }))
                }
                return (.done, .u32(0))
            })
        ])
    }


    private func registerCachedSymbols() {
        symQuote = intern("quote")
        symQuasiquote = intern("quasiquote")
        symUnquote = intern("unquote")
        symUnquoteSplicing = intern("unquote-splicing")
        symDef = intern("def")
        symDefn = intern("defn")
        symFn = intern("fn")
        symLet = intern("let")
        symIf = intern("if")
        symDo = intern("do")
        symLoop = intern("loop")
        symRecur = intern("recur")
        symMatch = intern("match")
        symWith = intern("with")
        symTryVal = intern("try-val")
        symOk = intern("ok")
        symErr = intern("err")
        symIsErr = intern("is-err?")
        symDefSyntax = intern("def-syntax")
        symDefStruct = intern("def-struct")
        symDefCLib = intern("def-c-lib")
        symDefService = intern("def-service")
        symQuery = intern("query")
        symSpawn = intern("spawn")
        symThreadLast = intern("~>")
        symThreadErr = intern("->?")
        symWhen = intern("when")
        symUnless = intern("unless")
        symCond = intern("cond")
        symArray = intern("array")
        symHashMap = intern("hash-map")
        symHashSet = intern("hash-set")
        symMakeGraph = intern("make-graph")
        symMakeTree = intern("make-tree")
        symU8Arr = intern("u8-array")
        symI64Arr = intern("i64-array")
        symF64Arr = intern("f64-array")
        symUnderscore = intern("_")
        symAmp = intern("&")
        symIterReduce = intern("iter/reduce")
        symIterIntoArray = intern("iter/into-array")
        symIterStep = intern("__iter-step")
        symGet = intern("get")
        symMapTmp = intern("__map_tmp")
        symVecTmp = intern("__vec_tmp")
        symTopLevel = intern("<top-level>")
        symErSpliceAppend = intern("er/splice-append")
        symArrayPush = intern("array/push!")
        symAdd = intern("+"); symSub = intern("-"); symMul = intern("*"); symDiv = intern("/"); symMod = intern("%")
        symEq = intern("="); symLt = intern("<"); symLe = intern("<="); symGt = intern(">"); symGe = intern(">=")

        kwOnErr = intern("on-err")
        kwKeys = intern("keys")
        kwElse = intern("else")
        kwWhen = intern("when")
        kwIterDone = intern("iter/done")
        kwOk = intern("ok")
        kwListen = intern("listen")
        kwHandler = intern("handler")
        kwAcceptLimit = intern("accept-limit")
        kwShortestPath = intern("shortest-path")
        kwBfs = intern("bfs")
        kwWhere = intern("where")
    }
}

/* ============================================================================
 * 9. PASS 1: UTF-8 LEXER & READER
 * ============================================================================ */

final class AstNode {
    enum Kind { case val, list, vec, map, set }
    let kind: Kind
    let line: Int
    var val: Val
    var items: [AstNode]
    /// False when this node's children were moved into another AST node by a
    /// dispatch wrapper. The iterative teardown below must not clear a subtree
    /// that is still owned by the new parent.
    var ownsChildren = true

    init(kind: Kind, line: Int, val: Val = .nil, items: [AstNode] = []) {
        self.kind = kind
        self.line = line
        self.val = val
        self.items = items
    }

    deinit {
        // ASTs can be deeper than the C stack (the reader is iterative), so
        // releasing them recursively would crash at teardown. Flatten the
        // subtree into a worklist and clear every child array before any
        // node is released. Shared subtrees opt out via `ownsChildren`.
        if !ownsChildren || items.isEmpty { return }
        var pending: [AstNode] = []
        pending.append(contentsOf: items)
        items.removeAll(keepingCapacity: false)
        while let node = pending.popLast() {
            if node.ownsChildren && !node.items.isEmpty {
                pending.append(contentsOf: node.items)
                node.items.removeAll(keepingCapacity: false)
            }
        }
    }

    func clone() -> AstNode { // scan:allow call-cycle callers only clone ASTs bounded by reader/maxExpandDepth
        AstNode(kind: kind, line: line, val: val, items: items.map { $0.clone() })
    }
}

final class Reader {
    let vm: VM
    let bytes: [UInt8]
    var pos: Int = 0
    var line: Int = 1
    var error: String?
    private var frames: [ReadFrame] = []
    /// Safety bound for forms that the recursive expander/compiler must later
    /// walk. The reader itself is iterative, but downstream passes are not yet
    /// stack-safe; 8192 is below the observed crash point on macOS and Linux.
    /// Set `PRISTINE_READER_MAX_DEPTH=0` for no reader cap (only do this when the
    /// downstream compiler limit is also addressed).
    var maxDepth: Int = 8192

    init(vm: VM, source: String) {
        self.vm = vm
        self.bytes = Array(source.utf8)
        self.frames.reserveCapacity(16)
        if let raw = getenv("PRISTINE_READER_MAX_DEPTH"), let value = Int(swiftString(cString: raw)) {
            self.maxDepth = value <= 0 ? Int.max : value
        }
        if vm.policy.safe {
            self.maxDepth = min(self.maxDepth, vm.policy.maxReaderDepth)
        }
    }

    private func fail(_ line: Int, _ msg: String) {
        if error == nil {
            error = "line \(line): \(msg)"
        }
    }

    func skipWhitespace() {
        let byteCount = bytes.count
        while pos < byteCount {
            let b = bytes[pos]
            if b == 10 { line += 1; pos += 1 }
            else if b == 32 || b == 9 || b == 13 || b == 44 { pos += 1 }
            else if b == 59 { // ';'
                while pos < byteCount && bytes[pos] != 10 { pos += 1 }
            } else {
                break
            }
        }
    }

    private func isSymByte(_ b: UInt8) -> Bool {
        if (b >= 48 && b <= 57) || (b >= 65 && b <= 90) || (b >= 97 && b <= 122) { return true }
        switch b {
        case 43, 45, 42, 47, 95, 33, 63, 61, 60, 62, 46, 58, 38, 126, 64, 94, 37, 36:
            return true
        default:
            return false
        }
    }

    private final class ReadContainer {
        let kind: AstNode.Kind
        let line: Int
        var items: [AstNode]
        init(kind: AstNode.Kind, line: Int) {
            self.kind = kind
            self.line = line
            self.items = []
        }
    }

    private enum DispatchTag {
        case u8, i64, f64, graph, tree, array
    }

    private enum ReadFrame {
        case container(ReadContainer)
        case prefix(sym: UInt32, eofName: String, line: Int)
        case dispatch(tag: DispatchTag, line: Int)
    }

    private func closeByte(for kind: AstNode.Kind) -> UInt8 {
        switch kind {
        case .list: return 41       // ')'
        case .vec: return 93        // ']'
        case .map, .set: return 125 // '}'
        case .val: return 0
        }
    }

    private func dispatchNode(tag: DispatchTag, body: AstNode, line: Int) -> AstNode {
        let ctor: UInt32
        switch tag {
        case .u8:    ctor = vm.symU8Arr
        case .i64:   ctor = vm.symI64Arr
        case .f64:   ctor = vm.symF64Arr
        case .graph: ctor = vm.symMakeGraph
        case .tree:  ctor = vm.symMakeTree
        case .array: ctor = vm.symArray
        }
        var items: [AstNode] = [AstNode(kind: .val, line: line, val: .sym(ctor))]
        items.reserveCapacity(body.items.count + 1)
        items.append(contentsOf: body.items)
        body.ownsChildren = false
        return AstNode(kind: .list, line: line, items: items)
    }

    private func bytesEqual(_ start: Int, _ end: Int, _ literal: String) -> Bool {
        let lit = literal.utf8
        guard end - start == lit.count else { return false }
        var i = start
        for byte in lit {
            if bytes[i] != byte { return false }
            i += 1
        }
        return true
    }

    /// Bubble a completed node through pending prefix/dispatch frames and
    /// append it to its parent container. Returns the node only when the
    /// stack is empty, i.e. a complete top-level form was read.
    private func bubble(_ node: inout AstNode, _ stack: inout [ReadFrame]) -> AstNode? {
        while let frame = stack.last {
            switch frame {
            case .prefix(let sym, _, let line):
                stack.removeLast()
                node = AstNode(kind: .list, line: line, items: [ // scan:allow DOD03,DOD17 reader prefix wrapper allocates one AST node per prefix
                    AstNode(kind: .val, line: line, val: .sym(sym)),
                    node
                ])
            case .dispatch(let tag, let line):
                stack.removeLast()
                node = dispatchNode(tag: tag, body: node, line: line)
            case .container(let container):
                container.items.append(node) // scan:allow DOD09 parser container owns its items array
                return nil
            }
        }
        return node
    }

    /// Iterative reader. Nesting is bounded by memory, not the C stack; there
    /// is no fixed depth cap in trusted mode. Prefixes (`'`, `` ` ``, `~`,
    /// `~@`) and dispatch literals (`#tag`) are explicit stack frames, so a
    /// 100k-deep form parses without recursion.
    func readForm() -> AstNode? { // scan:allow function-length, complexity iterative reader state machine; no recursion
        frames.removeAll(keepingCapacity: true)
        let byteCount = bytes.count

        while true {
            if error != nil { return nil }
            if frames.count > maxDepth {
                fail(line, "reader nesting exceeds \(maxDepth) levels")
                return nil
            }
            skipWhitespace()
            guard pos < byteCount else {
                if let top = frames.last {
                    switch top {
                    case .container(let container):
                        fail(container.line, "unclosed delimiter before EOF")
                    case .prefix(_, let eofName, let line):
                        fail(line, "unexpected EOF after \(eofName)")
                    case .dispatch(_, let line):
                        fail(line, "invalid dispatch literal body")
                    }
                }
                return nil
            }
            let startLine = line
            let b = bytes[pos]

            if b == 41 || b == 93 || b == 125 { // ')', ']', '}'
                guard let top = frames.popLast(), case .container(let container) = top else {
                    fail(startLine, "unexpected closing delimiter")
                    return nil
                }
                guard closeByte(for: container.kind) == b else {
                    fail(startLine, "mismatched closing delimiter")
                    return nil
                }
                pos += 1
                if container.kind == .map && container.items.count % 2 != 0 {
                    fail(container.line, "map literal requires an even number of forms")
                    return nil
                }
                var node = AstNode(kind: container.kind, line: container.line, items: container.items) // scan:allow DOD03,DOD17 each completed form is a fresh AST node by language semantics
                if let topLevel = bubble(&node, &frames) { return topLevel }
                continue
            }

            if b == 40 { // '('
                pos += 1
                frames.append(.container(ReadContainer(kind: .list, line: startLine))) // scan:allow DOD25, DODB1 frame stack grows only with nesting; capacity is reserved / reader frame stack grows only with nesting; capacity is reserved
                continue
            }
            if b == 91 { // '['
                pos += 1
                frames.append(.container(ReadContainer(kind: .vec, line: startLine)))
                continue
            }
            if b == 123 { // '{'
                pos += 1
                frames.append(.container(ReadContainer(kind: .map, line: startLine)))
                continue
            }
            if b == 34 { // '"'
                guard let node = readString() else { return nil }
                var mutable = node
                if let topLevel = bubble(&mutable, &frames) { return topLevel }
                continue
            }

            if b == 39 { // '''
                pos += 1
                frames.append(.prefix(sym: vm.symQuote, eofName: "'", line: startLine))
                continue
            }
            if b == 96 { // '`'
                pos += 1
                frames.append(.prefix(sym: vm.symQuasiquote, eofName: "`", line: startLine))
                continue
            }
            if b == 126 { // '~'
                if pos + 1 < byteCount && bytes[pos + 1] == 64 { // '~@'
                    pos += 2
                    frames.append(.prefix(sym: vm.symUnquoteSplicing, eofName: "~@", line: startLine))
                    continue
                }
                // `~>` is the thread-last operator symbol, not an unquote.
                if !(pos + 1 < byteCount && bytes[pos + 1] == 62) {
                    pos += 1
                    frames.append(.prefix(sym: vm.symUnquote, eofName: "~", line: startLine))
                    continue
                }
            }
            if b == 35 { // '#'
                pos += 1
                if pos < byteCount && bytes[pos] == 123 { // '#{'
                    pos += 1
                    frames.append(.container(ReadContainer(kind: .set, line: startLine)))
                    continue
                }
                let tagStart = pos
                while pos < byteCount && ((bytes[pos] >= 48 && bytes[pos] <= 57) ||
                                            (bytes[pos] >= 65 && bytes[pos] <= 90) ||
                                            (bytes[pos] >= 97 && bytes[pos] <= 122)) {
                    pos += 1
                }
                let tag: DispatchTag
                if bytesEqual(tagStart, pos, "u8") { tag = .u8 }
                else if bytesEqual(tagStart, pos, "i64") { tag = .i64 }
                else if bytesEqual(tagStart, pos, "f64") { tag = .f64 }
                else if bytesEqual(tagStart, pos, "graph") { tag = .graph }
                else if bytesEqual(tagStart, pos, "tree") { tag = .tree }
                else { tag = .array }
                frames.append(.dispatch(tag: tag, line: startLine))
                continue
            }

            guard let node = readAtom() else { return nil }
            var mutable = node
            if let topLevel = bubble(&mutable, &frames) { return topLevel }
        }
    }

    private func readString() -> AstNode? {
        let startLine = line
        let byteCount = bytes.count
        pos += 1
        var out: [UInt8] = []
        out.reserveCapacity(min(64, max(0, byteCount - pos)))
        while pos < byteCount && bytes[pos] != 34 {
            var b = bytes[pos]
            pos += 1
            if b == 10 { line += 1 }
            if b == 92 && pos < byteCount {
                let esc = bytes[pos]
                pos += 1
                switch esc {
                case 110: b = 10 // \n
                case 116: b = 9  // \t
                case 114: b = 13 // \r
                default:  b = esc
                }
            }
            out.append(b) // scan:allow DOD25 literal byte buffer is pre-reserved; bytes are the output
        }
        if pos >= byteCount || bytes[pos] != 34 {
            fail(startLine, "unterminated string literal")
            return nil
        }
        pos += 1
        return AstNode(kind: .val, line: startLine, val: .obj(StrObj(String(decoding: out, as: UTF8.self))))
    }

    private func readAtom() -> AstNode? {
        let startLine = line
        let start = pos
        let byteCount = bytes.count
        while pos < byteCount && isSymByte(bytes[pos]) { pos += 1 }
        if pos == start {
            fail(startLine, "unexpected character '\(UnicodeScalar(bytes[pos]))'")
            pos += 1
            return nil
        }
        if bytesEqual(start, pos, "nil") { return AstNode(kind: .val, line: startLine, val: .nil) }
        if bytesEqual(start, pos, "true") { return AstNode(kind: .val, line: startLine, val: .bool(true)) }
        if bytesEqual(start, pos, "false") { return AstNode(kind: .val, line: startLine, val: .bool(false)) }

        if bytes[start] == 58 && pos - start > 1 {
            return AstNode(kind: .val, line: startLine,
                           val: .kw(vm.intern(bytes: bytes[(start + 1)..<pos])))
        }

        let firstByte = bytes[start]
        let numericStart = (firstByte >= 48 && firstByte <= 57) ||
            ((firstByte == 45 || firstByte == 43) && start + 1 < pos &&
             bytes[start + 1] >= 48 && bytes[start + 1] <= 57)
        if numericStart {
            let tok = String(decoding: bytes[start..<pos], as: UTF8.self) // scan:allow DOD25 numeric token conversion only; symbols use byte interning
            if let numVal = parseNumberToken(tok) {
                return AstNode(kind: .val, line: startLine, val: numVal)
            }
            fail(startLine, "invalid number '\(tok)'")
            return nil
        }

        return AstNode(kind: .val, line: startLine,
                       val: .sym(vm.intern(bytes: bytes[start..<pos])))
    }

    private func parseNumberToken(_ tok: String) -> Val? { // scan:allow function-length,complexity numeric parser; intentionally table-driven
        let utf8 = tok.utf8
        guard let first = utf8.first else { return nil }
        let isDigit = first >= 48 && first <= 57
        let isSignedDigit: Bool
        if first == 45 || first == 43 {
            if let second = utf8.dropFirst().first { isSignedDigit = second >= 48 && second <= 57 }
            else { isSignedDigit = false }
        } else {
            isSignedDigit = false
        }
        guard isDigit || isSignedDigit else { return nil }

        let suffixes = ["i8", "i16", "i32", "i64", "u8", "u16", "u32", "u64", "f32", "f64"]
        var suffix = ""
        var numPart = tok
        for suf in suffixes where tok.hasSuffix(suf) {
            suffix = suf
            numPart = String(tok.dropLast(suf.count)) // scan:allow DOD03, DOD25 numeric suffix conversion; cold relative to symbol reads / numeric suffix conversion is cold; symbols use byte interning
            break
        }

        if numPart.contains(".") || suffix == "f32" || suffix == "f64" {
            guard let d = Double(numPart) else { return nil }
            return suffix == "f32" ? .f32(Float(d)) : .f64(d)
        }

        var body = numPart
        var isNeg = false
        if body.hasPrefix("-") {
            isNeg = true
            body = String(body.dropFirst())
        } else if body.hasPrefix("+") {
            body = String(body.dropFirst())
        }
        let radix = (body.hasPrefix("0x") || body.hasPrefix("0X")) ? 16 : 10
        let digits = radix == 16 ? String(body.dropFirst(2)) : body
        guard !digits.isEmpty else { return nil }

        if isNeg {
            guard let uv = UInt64(digits, radix: radix), uv <= 0x8000_0000_0000_0000 else { return nil }
            let iv = Int64(bitPattern: 0 &- uv)
            switch suffix {
            case "i8":  return .i8(Int8(truncatingIfNeeded: iv))
            case "i16": return .i16(Int16(truncatingIfNeeded: iv))
            case "i32": return .i32(Int32(truncatingIfNeeded: iv))
            default:    return .i64(iv)
            }
        } else {
            guard let uv = UInt64(digits, radix: radix) else { return nil }
            switch suffix {
            case "u8":  return .u8(UInt8(truncatingIfNeeded: uv))
            case "u16": return .u16(UInt16(truncatingIfNeeded: uv))
            case "u32": return .u32(UInt32(truncatingIfNeeded: uv))
            case "u64": return .u64(uv)
            case "i8":  return .i8(Int8(truncatingIfNeeded: uv))
            case "i16": return .i16(Int16(truncatingIfNeeded: uv))
            case "i32": return .i32(Int32(truncatingIfNeeded: uv))
            default:    return .i64(Int64(bitPattern: uv))
            }
        }
    }
}

/* ============================================================================
 * 10. PASS 2: HYGIENIC ER MACRO EXPANDER, `query` & DECLARATIVE SUGAR
 * ============================================================================ */

final class ErSession {
    var origToRenamed: [UInt32: UInt32] = [:]
    var renamedToOrig: [UInt32: UInt32] = [:]
}

extension VM {
    private func astToVal(_ n: AstNode) -> Val { // scan:allow call-cycle input AST is bounded by reader/expander depth
        if n.kind == .val { return n.val }
        var items: [Val] = []
        items.reserveCapacity(n.items.count)
        for child in n.items { items.append(astToVal(child)) } // scan:allow self-recursion input AST is bounded by reader/expander depth
        return .obj(ArrayObj(items))
    }

    private func valToAst(_ v: Val, line: Int) -> AstNode { // scan:allow call-cycle input value tree is bounded by the expander depth
        if let arr = v.obj as? ArrayObj {
            var items: [AstNode] = []
            items.reserveCapacity(arr.items.count)
            for child in arr.items { items.append(valToAst(child, line: line)) } // scan:allow self-recursion value tree is bounded by expander depth
            return AstNode(kind: .list, line: line, items: items)
        }
        return AstNode(kind: .val, line: line, val: v)
    }

    private func expandQuasiquote(_ form: AstNode) -> AstNode { // scan:allow call-cycle recursion is bounded by pass2Expand's expandDepth
        let line = form.line
        if form.kind == .list && form.items.count == 2 &&
            form.items[0].kind == .val && form.items[0].val.tag == .sym &&
            form.items[0].val.aux == symUnquote {
            return form.items[1].clone()
        }
        if form.kind == .list || form.kind == .vec {
            var acc = AstNode(kind: .list, line: line, items: [AstNode(kind: .val, line: line, val: .sym(symArray))])
            for elem in form.items {
                if elem.kind == .list && elem.items.count == 2 &&
                    elem.items[0].kind == .val && elem.items[0].val.tag == .sym &&
                    elem.items[0].val.aux == symUnquoteSplicing {
                    acc = AstNode(kind: .list, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(symErSpliceAppend)),
                        acc,
                        elem.items[1].clone()
                    ])
                } else {
                    acc = AstNode(kind: .list, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(symArrayPush)),
                        acc,
                        expandQuasiquote(elem) // scan:allow self-recursion pass2Expand bounds expansion depth
                    ])
                }
            }
            return acc
        }
        return AstNode(kind: .list, line: line, items: [AstNode(kind: .val, line: line, val: .sym(symQuote)), form.clone()])
    }

    private func evalErMacro(_ macroFn: ClosureObj, _ formVal: Val) -> Val {
        let session = ErSession()
        let prev = activeEr
        activeEr = session
        defer { activeEr = prev }

        let renameFn: Val = .cfunc { [weak self] _, argc, argv in
            guard let vm = self, argc >= 1, argv[0].tag == .sym else {
                return (.done, argc >= 1 ? argv[0] : .nil)
            }
            let sym = argv[0].aux
            let name = vm.symName(sym)
            if name.hasPrefix("__hyg_") || sym == vm.symIf || sym == vm.symDo ||
                sym == vm.symLet || sym == vm.symFn || sym == vm.symDef || sym == vm.symQuote {
                return (.done, .sym(sym))
            }
            if let existing = vm.activeEr?.origToRenamed[sym] {
                return (.done, .sym(existing))
            }
            let rsym = vm.intern("__hyg_\(vm.hygieneCounter)_\(name)")
            vm.activeEr?.origToRenamed[sym] = rsym
            vm.activeEr?.renamedToOrig[rsym] = sym
            return (.done, .sym(rsym))
        }

        let compareFn: Val = .cfunc { [weak self] _, argc, argv in
            guard let vm = self, argc == 2 else { return (.done, .bool(false)) }
            if argv[0] == argv[1] { return (.done, .bool(true)) }
            if argv[0].tag == .sym && argv[1].tag == .sym, let ses = vm.activeEr {
                let a = argv[0].aux, b = argv[1].aux
                if ses.origToRenamed[a] == b || ses.origToRenamed[b] == a {
                    return (.done, .bool(true))
                }
            }
            return (.done, .bool(false))
        }

        let sub = VMTask(vm: self, reactor: nil, entry: macroFn)
        sub.frames[0].argc = 3
        sub.regs[0] = formVal
        sub.regs[1] = renameFn
        sub.regs[2] = compareFn
        _ = exec(task: sub, budget: 1_000_000)
        return sub.result
    }

    func pass2Expand(_ node: AstNode) -> AstNode { // scan:allow function-length, complexity, call-cycle compile-time special-form dispatch; expandDepth bounds recursion
        if expandDepth >= maxExpandDepth {
            return AstNode(kind: .val, line: node.line,
                           val: makeErr("syntax-error",
                               "macro expansion nesting exceeds \(maxExpandDepth) levels"))
        }
        expandDepth += 1
        defer { expandDepth -= 1 }
        let line = node.line
        if node.kind == .vec {
            var items: [AstNode] = [AstNode(kind: .val, line: line, val: .sym(symArray))]
            items.reserveCapacity(node.items.count + 1)
            for child in node.items { items.append(pass2Expand(child)) } // scan:allow self-recursion expandDepth is checked at entry
            return AstNode(kind: .list, line: line, items: items)
        }
        if node.kind == .map {
            var items: [AstNode] = [AstNode(kind: .val, line: line, val: .sym(symHashMap))] // scan:allow DOD03,DOD17 macro expander builds a new AST list per container
            items.reserveCapacity(node.items.count + 1)
            for child in node.items { items.append(pass2Expand(child)) }
            return AstNode(kind: .list, line: line, items: items)
        }
        if node.kind == .set {
            var items: [AstNode] = [AstNode(kind: .val, line: line, val: .sym(symHashSet))]
            items.reserveCapacity(node.items.count + 1)
            for child in node.items { items.append(pass2Expand(child)) }
            return AstNode(kind: .list, line: line, items: items)
        }
        guard node.kind == .list, !node.items.isEmpty else {
            return node.clone()
        }

        let head = node.items[0]
        if head.kind == .val && head.val.tag == .sym {
            let sym = head.val.aux
            let isQuestion = Int(sym) < symHasQuestion.count && symHasQuestion[Int(sym)]

            // 1. Postfix `?` error-as-value sugar
            if isQuestion {
                let sname = symName(sym)
                if sname != "is-err?" && sname != "set/has?" && sname != "stream?" && sname != "some?" {
                let baseSym = intern(String(sname.dropLast()))
                var innerItems = [AstNode(kind: .val, line: line, val: .sym(baseSym))]
                for i in 1..<node.items.count { innerItems.append(pass2Expand(node.items[i])) }
                return AstNode(kind: .list, line: line, items: [
                    AstNode(kind: .val, line: line, val: .sym(symTryVal)),
                    AstNode(kind: .list, line: line, items: innerItems)
                ])
                }
            }

            // 2. Quasiquote expansion
            if sym == symQuasiquote && node.items.count == 2 {
                return pass2Expand(expandQuasiquote(node.items[1]))
            }

            // 3. Hygienic Explicit-Renaming Macro invocation
            if let macroFn = macros[sym] {
                hygieneCounter += 1
                let expandedVal = evalErMacro(macroFn, astToVal(node))
                return pass2Expand(valToAst(expandedVal, line: line))
            }

            // 4. Declarative Graph `query`
            if sym == symQuery && node.items.count >= 4 {
                let gExpr = pass2Expand(node.items[1])
                let modeKw = node.items[2]
                if modeKw.kind == .val && modeKw.val.tag == .kw {
                    if modeKw.val.aux == kwShortestPath && node.items[3].kind == .vec && node.items[3].items.count >= 2 {
                        return AstNode(kind: .list, line: line, items: [
                            AstNode(kind: .val, line: line, val: .sym(intern("graph/shortest-path"))),
                            gExpr,
                            pass2Expand(node.items[3].items[0]),
                            pass2Expand(node.items[3].items[1])
                        ])
                    }
                    if modeKw.val.aux == kwBfs {
                        var cur = AstNode(kind: .list, line: line, items: [
                            AstNode(kind: .val, line: line, val: .sym(intern("graph/bfs"))),
                            gExpr,
                            pass2Expand(node.items[3])
                        ])
                        let filterSym = intern("iter/filter")
                        var i = 4
                        let queryItemCount = node.items.count
                        while i + 1 < queryItemCount {
                            if node.items[i].kind == .val && node.items[i].val.tag == .kw && node.items[i].val.aux == kwWhere {
                                cur = AstNode(kind: .list, line: line, items: [
                                    AstNode(kind: .val, line: line, val: .sym(filterSym)),
                                    pass2Expand(node.items[i + 1]),
                                    cur
                                ])
                            }
                            i += 2
                        }
                        if node.items.count > 4 {
                            return pass2Expand(AstNode(kind: .list, line: line, items: [
                                AstNode(kind: .val, line: line, val: .sym(symIterIntoArray)),
                                cur
                            ]))
                        }
                        return cur
                    }
                }
            }

            // 5. Thread-last `(~> init step1 step2 ...)`
            if sym == symThreadLast && node.items.count >= 2 {
                var acc = pass2Expand(node.items[1])
                for i in 2..<node.items.count {
                    let step = node.items[i]
                    var callItems: [AstNode] = []
                    callItems.reserveCapacity((step.kind == .list ? step.items.count : 1) + 1)
                    if step.kind == .list {
                        for child in step.items { callItems.append(pass2Expand(child)) }
                    } else {
                        callItems.append(pass2Expand(step))
                    }
                    callItems.append(acc)
                    acc = AstNode(kind: .list, line: step.line, items: callItems)
                }
                return acc
            }

            // 6. Error-short-circuit `(->? init step1 step2 ...)`
            if sym == symThreadErr && node.items.count >= 2 {
                var acc = AstNode(kind: .list, line: line, items: [
                    AstNode(kind: .val, line: line, val: .sym(symTryVal)),
                    pass2Expand(node.items[1])
                ])
                for i in 2..<node.items.count {
                    let step = node.items[i]
                    var callItems: [AstNode] = []
                    if step.kind == .list {
                        callItems.append(pass2Expand(step.items[0]))
                        callItems.append(acc)
                        for j in 1..<step.items.count { callItems.append(pass2Expand(step.items[j])) }
                    } else {
                        callItems.append(pass2Expand(step))
                        callItems.append(acc)
                    }
                    acc = AstNode(kind: .list, line: step.line, items: [
                        AstNode(kind: .val, line: line, val: .sym(symTryVal)),
                        AstNode(kind: .list, line: step.line, items: callItems)
                    ])
                }
                return acc
            }

            // 7. `(when ...)` & `(unless ...)`
            if (sym == symWhen || sym == symUnless) && node.items.count >= 3 {
                var doItems = [AstNode(kind: .val, line: line, val: .sym(symDo))]
                for i in 2..<node.items.count { doItems.append(pass2Expand(node.items[i])) }
                let doNode = AstNode(kind: .list, line: line, items: doItems)
                let nilNode = AstNode(kind: .val, line: line, val: .nil)
                return AstNode(kind: .list, line: line, items: [
                    AstNode(kind: .val, line: line, val: .sym(symIf)),
                    pass2Expand(node.items[1]),
                    sym == symWhen ? doNode : nilNode,
                    sym == symWhen ? nilNode : doNode
                ])
            }

            // 8. `(cond test1 expr1 ...)`
            if sym == symCond && node.items.count >= 3 {
                func buildCond(_ idx: Int) -> AstNode {
                    if idx + 1 >= node.items.count { return AstNode(kind: .val, line: line, val: .nil) }
                    let test = node.items[idx]
                    let expr = pass2Expand(node.items[idx + 1])
                    if test.kind == .val && test.val.tag == .kw && test.val.aux == kwElse { return expr }
                    return AstNode(kind: .list, line: test.line, items: [
                        AstNode(kind: .val, line: test.line, val: .sym(symIf)),
                        pass2Expand(test),
                        expr,
                        buildCond(idx + 2)
                    ])
                }
                return buildCond(1)
            }

            // 9. Stackless `(iter/reduce f init src)`
            if sym == symIterReduce && node.items.count == 4 {
                let sFn = intern("__red_fn"), sIt = intern("__red_it"), sAcc = intern("__red_acc"), sItm = intern("__red_item")
                return AstNode(kind: .list, line: line, items: [
                    AstNode(kind: .val, line: line, val: .sym(symLet)),
                    AstNode(kind: .vec, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(sFn)), pass2Expand(node.items[1]),
                        AstNode(kind: .val, line: line, val: .sym(sIt)),
                        AstNode(kind: .list, line: line, items: [AstNode(kind: .val, line: line, val: .sym(intern("iter/ensure"))), pass2Expand(node.items[3])])
                    ]),
                    AstNode(kind: .list, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(symLoop)),
                        AstNode(kind: .vec, line: line, items: [AstNode(kind: .val, line: line, val: .sym(sAcc)), pass2Expand(node.items[2])]),
                        AstNode(kind: .list, line: line, items: [
                            AstNode(kind: .val, line: line, val: .sym(intern("__iter-step"))),
                            AstNode(kind: .val, line: line, val: .sym(sIt)),
                            AstNode(kind: .val, line: line, val: .sym(sItm)),
                            AstNode(kind: .val, line: line, val: .sym(sAcc)),
                            AstNode(kind: .list, line: line, items: [
                                AstNode(kind: .val, line: line, val: .sym(symRecur)),
                                AstNode(kind: .list, line: line, items: [
                                    AstNode(kind: .val, line: line, val: .sym(symTryVal)),
                                    AstNode(kind: .list, line: line, items: [
                                        AstNode(kind: .val, line: line, val: .sym(sFn)),
                                        AstNode(kind: .val, line: line, val: .sym(sAcc)),
                                        AstNode(kind: .val, line: line, val: .sym(sItm))
                                    ])
                                ])
                            ])
                        ])
                    ])
                ])
            }

            // 10. Stackless `(iter/into-array src)`
            if sym == symIterIntoArray && node.items.count == 2 {
                let sArr = intern("__into_arr"), sIt = intern("__into_it"), sItm = intern("__into_item")
                return AstNode(kind: .list, line: line, items: [
                    AstNode(kind: .val, line: line, val: .sym(symLet)),
                    AstNode(kind: .vec, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(sArr)),
                        AstNode(kind: .list, line: line, items: [AstNode(kind: .val, line: line, val: .sym(symArray))]),
                        AstNode(kind: .val, line: line, val: .sym(sIt)),
                        AstNode(kind: .list, line: line, items: [AstNode(kind: .val, line: line, val: .sym(intern("iter/ensure"))), pass2Expand(node.items[1])])
                    ]),
                    AstNode(kind: .list, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(symLoop)),
                        AstNode(kind: .vec, line: line),
                        AstNode(kind: .list, line: line, items: [
                            AstNode(kind: .val, line: line, val: .sym(intern("__iter-step"))),
                            AstNode(kind: .val, line: line, val: .sym(sIt)),
                            AstNode(kind: .val, line: line, val: .sym(sItm)),
                            AstNode(kind: .val, line: line, val: .sym(sArr)),
                            AstNode(kind: .list, line: line, items: [
                                AstNode(kind: .val, line: line, val: .sym(symDo)),
                                AstNode(kind: .list, line: line, items: [
                                    AstNode(kind: .val, line: line, val: .sym(symArrayPush)),
                                    AstNode(kind: .val, line: line, val: .sym(sArr)),
                                    AstNode(kind: .val, line: line, val: .sym(sItm))
                                ]),
                                AstNode(kind: .list, line: line, items: [AstNode(kind: .val, line: line, val: .sym(symRecur))])
                            ])
                        ])
                    ])
                ])
            }

            if sym == symDefCLib { return node.clone() }

            if (sym == symLet || sym == symWith || sym == symLoop) && node.items.count >= 3 {
                let binds = node.items[1]
                var newBinds: [AstNode] = []
                for (i, b) in binds.items.enumerated() {
                    newBinds.append(i % 2 == 0 ? b.clone() : pass2Expand(b))
                }
                var out = [head.clone(), AstNode(kind: .vec, line: binds.line, items: newBinds)]
                for i in 2..<node.items.count { out.append(pass2Expand(node.items[i])) }
                return AstNode(kind: .list, line: line, items: out)
            }

            if sym == symFn && node.items.count >= 3 {
                var out = [head.clone()]
                var idx = 1
                if node.items[idx].kind == .val && node.items[idx].val.tag == .sym {
                    out.append(node.items[idx].clone())
                    idx += 1
                }
                out.append(node.items[idx].clone())
                idx += 1
                while idx < node.items.count {
                    out.append(pass2Expand(node.items[idx]))
                    idx += 1
                }
                return AstNode(kind: .list, line: line, items: out)
            }

            // `defn` has the same parameter-vector shape as `fn`, plus optional
            // multi-clauses and an `:on-err` clause. Preserve binders verbatim.
            if sym == symDefn && node.items.count >= 3 {
                var out = [head.clone(), node.items[1].clone()]
                if node.items[2].kind == .vec {
                    // Single-clause form: [params] body...
                    out.append(node.items[2].clone())
                    for i in 3..<node.items.count {
                        out.append(pass2Expand(node.items[i]))
                    }
                } else {
                    // Multi-clause form: ([params] body...) or (:on-err [e] body...)
                    for i in 2..<node.items.count {
                        let item = node.items[i]
                        if item.kind == .list && !item.items.isEmpty {
                            let isOnErr = item.items[0].kind == .val && item.items[0].val.tag == .kw && item.items[0].val.aux == kwOnErr
                            var clause = [item.items[0].clone()]
                            var j = 1
                            // Only an :on-err clause has an extra binder (the
                            // error pattern vector) after the keyword. A normal
                            // clause's items[1...] are body expressions.
                            if isOnErr && j < item.items.count {
                                clause.append(item.items[j].clone())
                                j += 1
                            }
                            while j < item.items.count {
                                clause.append(pass2Expand(item.items[j]))
                                j += 1
                            }
                            out.append(AstNode(kind: .list, line: item.line, items: clause))
                        } else {
                            out.append(pass2Expand(item))
                        }
                    }
                }
                return AstNode(kind: .list, line: line, items: out)
            }

            // `def-struct` field specs are vectors: preserve them.
            if sym == symDefStruct && node.items.count >= 2 {
                var out = [head.clone(), node.items[1].clone()]
                for i in 2..<node.items.count {
                    let spec = node.items[i]
                    if spec.kind == .vec {
                        out.append(spec.clone())
                    } else {
                        out.append(pass2Expand(spec))
                    }
                }
                return AstNode(kind: .list, line: line, items: out)
            }
        }

        var items: [AstNode] = []
        items.reserveCapacity(node.items.count)
        for child in node.items { items.append(pass2Expand(child)) }
        return AstNode(kind: .list, line: line, items: items)
    }
}

/* ============================================================================
 * 11. PASS 3 & 4: CONSTANT FOLDER, LEXICAL COMPILER & BYTECODE EMITTER
 * ============================================================================ */

func dumpProto(_ p: FnProto, _ vm: VM) {
    var out = "== proto \(vm.symName(p.nameSym)) arity=\(p.arity) maxRegs=\(p.maxRegs) code=\(p.code.count)\n"
    out.reserveCapacity(p.code.count * 24)
    var pc = 0
    let codeCount = p.code.count
    while pc < codeCount {
        let ins = p.code[pc]
        let op = OpCode(rawValue: UInt8(ins & 0xFF)) ?? .nop
        let d = Int((ins >> 8) & 0xFF)
        let a = Int((ins >> 16) & 0xFF)
        let b = Int((ins >> 24) & 0xFF)
        out += "\(pc): \(op) d=\(d) a=\(a) b=\(b)\n" // scan:allow DOD06 dumpProto is opt-in debug output
        pc += 1
        switch op {
        case .getGlobal, .defGlobal, .callGlobal, .tailCallGlobal, .getField, .setField:
            if pc < codeCount {
                out += "    sym=\(p.code[pc]) \(vm.symName(p.code[pc]))\n"
                pc += 1
            }
        default:
            break
        }
    }
    fputsStderr(out + "\n")
}

/// Where a lexical binding lives. `reg` is the historical path (a UInt8
/// virtual register inside the 0..<250 window); `spill` is a slot in the
/// function's spill array (register `proto.spillReg`).
enum LocalRef {
    case reg(UInt8)
    case spill(Int)
}

struct LocalBinding {
    let sym: UInt32
    let ref: LocalRef
}

struct CleanupEntry {
    let ref: LocalRef
    let isDispose: Bool
}

final class CompilerState {
    let vm: VM
    weak var parent: CompilerState?
    let proto: FnProto
    var selfSym: UInt32 = 0
    var hasSelfSym: Bool = false
    var error: String?
    /// Set only when `allocReg` hit the 250-register window. `compileFunction`
    /// uses this to retry the whole function body with spilling enabled.
    var registerLimitHit: Bool = false

    var locals: [LocalBinding] = []
    var cleanups: [CleanupEntry] = []
    var regTop: UInt8 = 0
    var errJumpPatches: [Int] = []

    var loopStartPc: Int = 0
    var loopArgRefs: [LocalRef] = []
    var loopArgSyms: [UInt32] = []
    var inLoop: Bool = false
    /// Recursive-expression safety bound. Reader depth is not enough because
    /// direct AST/API callers can bypass the reader.
    var exprDepth = 0
    let maxCompileDepth = 2048

    /// When true, every `let`/`loop`/`match` binding is stored in the spill
    /// array so the live register set stays bounded. Parameters stay in
    /// registers (they are the call ABI), and non-loop `recur` keeps writing
    /// argument registers 0..<arity before jumping to pc 0.
    var spillMode: Bool = false
    var spillSlotCount: Int = 0

    /// Register reserved for dispose cleanups of spilled bindings.
    static let disposeScratch: UInt8 = 251
    /// Register holding the spill array itself.
    static let spillRegIndex: UInt8 = 250

    init(vm: VM, parent: CompilerState?, nameSym: UInt32, spillMode: Bool = false) {
        self.vm = vm
        self.parent = parent
        self.proto = FnProto(nameSym: nameSym)
        self.spillMode = spillMode
    }

    func fail(_ msg: String) {
        if error == nil { error = msg }
    }

    func allocReg() -> UInt8 {
        if regTop >= 250 {
            registerLimitHit = true
            fail("function exceeds 250 live virtual registers")
            return 0
        }
        let r = regTop
        regTop += 1
        if Int(regTop) > proto.maxRegs { proto.maxRegs = Int(regTop) }
        return r
    }

    /// Emit the spill-array prologue. Must be the first instruction of the
    /// function so every execution path (call, tail call, iterator frame)
    /// allocates a fresh array before any `spillGet`/`spillSet` runs.
    func beginSpillPrologue() {
        spillMode = true
        proto.spillReg = CompilerState.spillRegIndex
        if proto.maxRegs < 252 { proto.maxRegs = 252 }
        proto.emit(insABC(.spillInit, 0, 0, 0))
    }

    func allocSpillSlot() -> Int {
        if spillSlotCount >= 65535 {
            fail("function exceeds 65535 spilled locals")
            return 0
        }
        let slot = spillSlotCount
        spillSlotCount += 1
        proto.spillCount = spillSlotCount
        return slot
    }

    func findLocal(_ sym: UInt32) -> LocalRef? {
        for loc in locals.reversed() where loc.sym == sym { return loc.ref }
        return nil
    }

    /// Load a local's value into a register.
    func loadRef(_ ref: LocalRef, into dst: UInt8) {
        switch ref {
        case .reg(let r):
            if dst != r { proto.emit(insABC(.move, dst, r, 0)) }
        case .spill(let slot):
            proto.emit(insABx(.spillGet, dst, UInt16(slot)))
        }
    }

    /// Store a register's value into a local.
    func storeRef(_ ref: LocalRef, from src: UInt8) {
        switch ref {
        case .reg(let r):
            if src != r { proto.emit(insABC(.move, r, src, 0)) }
        case .spill(let slot):
            proto.emit(insABx(.spillSet, src, UInt16(slot)))
        }
    }

    /// Bind a freshly produced value to a new local. In spill mode the value
    /// is copied into a new spill slot and the caller may release the
    /// producing register immediately afterwards.
    @discardableResult
    func bindLocal(_ sym: UInt32, from src: UInt8, isDispose: Bool = false) -> LocalRef {
        let ref: LocalRef
        if spillMode {
            let slot = allocSpillSlot()
            let sref = LocalRef.spill(slot)
            storeRef(sref, from: src)
            ref = sref
        } else {
            ref = .reg(src)
        }
        addLocal(sym, ref, isDispose: isDispose)
        return ref
    }

    func addUpvalue(isLocal: Bool, idx: UInt8) -> UInt8 {
        for i in 0..<proto.upvalIsLocal.count {
            if proto.upvalIsLocal[i] == isLocal && proto.upvalIdx[i] == idx { return UInt8(i) }
        }
        let uv = UInt8(proto.upvalIsLocal.count)
        proto.upvalIsLocal.append(isLocal)
        proto.upvalIdx.append(idx)
        return uv
    }

    func resolveUpvalue(_ sym: UInt32) -> UInt8? {
        guard let p = parent else { return nil }
        if let loc = p.findLocal(sym) {
            switch loc {
            case .reg(let r):
                return addUpvalue(isLocal: true, idx: r)
            case .spill:
                // Upvalues are register captures; a spilled slot cannot be
                // captured by the value-capture closure model. Refuse rather
                // than silently reading a stale/global value.
                p.fail("closure cannot capture spilled local '\(vm.symName(sym))'")
                return nil
            }
        }
        if let uv = p.resolveUpvalue(sym) { return addUpvalue(isLocal: false, idx: uv) }
        return nil
    }

    func resolvesUpvalue(_ sym: UInt32) -> Bool {
        guard let p = parent else { return false }
        if p.findLocal(sym) != nil { return true }
        return p.resolvesUpvalue(sym)
    }

    /// True if the AST references `sym` anywhere. Over-approximates (descends
    /// into nested scopes), which is safe for dependency ordering.
    func astReferences(_ node: AstNode, _ sym: UInt32) -> Bool {
        if node.kind == .val {
            return node.val.tag == .sym && node.val.aux == sym
        }
        for item in node.items where astReferences(item, sym) { return true } // scan:allow self-recursion AST depth is bounded by the reader
        return false
    }

    /// Symbol currently bound to a register, if any.
    func symbolForReg(_ reg: UInt8) -> UInt32? {
        for loc in locals.reversed() {
            if case .reg(let r) = loc.ref, r == reg { return loc.sym }
        }
        return nil
    }

    func addLocal(_ sym: UInt32, _ ref: LocalRef, isDispose: Bool = false) {
        locals.append(LocalBinding(sym: sym, ref: ref))
        cleanups.append(CleanupEntry(ref: ref, isDispose: isDispose))
    }

    func emitCleanupsDownTo(_ targetCount: Int) {
        var i = cleanups.count - 1
        while i >= targetCount {
            if cleanups[i].isDispose {
                switch cleanups[i].ref {
                case .reg(let r):
                    proto.emit(insABC(.dispose, 0, r, 0))
                case .spill(let slot):
                    // Dispose the value, then clear the slot so the spill
                    // array does not keep the closed resource alive past the
                    // `with` scope (register cleanup nils the register too).
                    proto.emit(insABx(.spillGet, CompilerState.disposeScratch, UInt16(slot)))
                    proto.emit(insABC(.dispose, 0, CompilerState.disposeScratch, 0))
                    proto.emit(insABx(.spillSet, CompilerState.disposeScratch, UInt16(slot)))
                }
            }
            i -= 1
        }
    }

    func patchJump(_ jmpPc: Int, _ targetPc: Int) {
        let offset = Int16(targetPc - (jmpPc + 1))
        let ins = proto.code[jmpPc]
        let op = OpCode(rawValue: UInt8(ins & 0xFF)) ?? .jmp
        let dst = UInt8((ins >> 8) & 0xFF)
        proto.code[jmpPc] = insABx(op, dst, UInt16(bitPattern: offset))
    }

    private func parseFfiTypeKw(_ node: AstNode) -> FfiType {
        guard node.kind == .val, node.val.tag == .kw else { return .voidType }
        switch vm.symName(node.val.aux) {
        case "f64":  return .f64
        case "i32":  return .i32
        case "i64":  return .i64
        case "u32":  return .u32
        case "u64":  return .u64
        case "ptr":  return .ptr
        case "cstr": return .cstr
        default:     return .voidType
        }
    }

    func compileFunction(nameSym: UInt32, hasSelf: Bool, clauses: [AstNode], onErr: AstNode?) -> FnProto { // scan:allow call-cycle guarded by compileExpr.maxCompileDepth
        // First attempt uses the historical register allocator, so every
        // function that fits inside the 250-register window keeps identical
        // codegen. Only a function that actually exhausts the window is
        // recompiled from scratch with spilling enabled.
        var spill = false
        let dumpName = getenv("PRISTINE_DUMP_PROTO").map { swiftString(cString: $0) }
        let dumpThis = dumpName == vm.symName(nameSym)
        while true {
            let structsBefore = vm.structs.count
            let fc = compileFunctionAttempt(nameSym: nameSym, hasSelf: hasSelf,
                                            clauses: clauses, onErr: onErr, spill: spill)
            if fc.error == nil {
                if dumpThis { dumpProto(fc.proto, vm) }
                return fc.proto
            }
            if !spill && fc.registerLimitHit {
                // `def-struct` appends to the VM-wide struct table while
                // compiling; drop the partial attempt's entries before the
                // spill retry so types are not registered twice.
                if vm.structs.count > structsBefore {
                    vm.structs.removeLast(vm.structs.count - structsBefore)
                }
                spill = true
                continue
            }
            fail(fc.error!)
            return fc.proto
        }
    }

    private func compileFunctionAttempt(nameSym: UInt32, hasSelf: Bool, // scan:allow function-length, complexity, call-cycle compile-time clause binding/dispatch; compileExpr bounds recursion
                                        clauses: [AstNode], onErr: AstNode?,
                                        spill: Bool) -> CompilerState {
        let fc = CompilerState(vm: vm, parent: self, nameSym: nameSym, spillMode: spill)
        fc.selfSym = nameSym
        fc.hasSelfSym = hasSelf
        if spill { fc.beginSpillPrologue() }

        guard !clauses.isEmpty else {
            fc.fail("function requires at least one clause")
            return fc
        }

        // Validate clause shapes and compute each clause's fixed arity. A
        // variadic clause ends in `& rest`; `&` itself is not a parameter.
        var clauseFixed: [Int] = []
        var clauseRest: [UInt32?] = []
        var fixedArities: Set<Int> = []
        var unguardedArities: Set<Int> = []
        var variadicIndex: Int? = nil
        var maxFixed = 0
        let singleClause = clauses.count == 1
        clauseFixed.reserveCapacity(clauses.count)
        clauseRest.reserveCapacity(clauses.count)

        for (idx, clause) in clauses.enumerated() {
            guard clause.kind == .list, !clause.items.isEmpty,
                  clause.items[0].kind == .vec else {
                fc.fail("function clause must start with a parameter vector")
                return fc
            }
            let params = clause.items[0]
            var ampIndex: Int? = nil
            for (i, item) in params.items.enumerated() {
                if item.kind == .val && item.val.tag == .sym && item.val.aux == vm.symAmp {
                    ampIndex = i
                    break
                }
            }

            var fixed = params.items.count
            var rest: UInt32? = nil
            if let amp = ampIndex {
                guard amp == params.items.count - 2,
                      params.items[amp + 1].kind == .val,
                      params.items[amp + 1].val.tag == .sym else {
                    fc.fail("variadic parameter list must end with '& name'")
                    return fc
                }
                guard variadicIndex == nil else {
                    fc.fail("function has more than one variadic clause")
                    return fc
                }
                variadicIndex = idx
                rest = params.items[amp + 1].val.aux
                fixed = amp
            } else if !singleClause {
                // Multiple clauses may share an arity only when earlier ones
                // are guarded: the unguarded clause is the fallback. An
                // unguarded clause followed by another clause of the same
                // arity makes the later clause unreachable.
                let hasGuard = clause.items.count >= 4 &&
                    clause.items[1].kind == .val && clause.items[1].val.tag == .kw &&
                    clause.items[1].val.aux == vm.kwWhen
                if fixedArities.contains(fixed) { // scan:allow DOD05 Set.contains on the arity set is O(1); scanner treats sets as dictionaries
                    if unguardedArities.contains(fixed) {
                        fc.fail("duplicate function arity \(fixed) after an unguarded clause")
                        return fc
                    }
                    if hasGuard {
                        // Guarded clauses are ordered and distinguishable.
                    } else {
                        unguardedArities.insert(fixed)
                    }
                } else {
                    fixedArities.insert(fixed)
                    if !hasGuard { unguardedArities.insert(fixed) }
                }
            }
            if fixed > 250 {
                fc.fail("function exceeds 250 parameters")
                return fc
            }
            clauseFixed.append(fixed)
            clauseRest.append(rest)
            maxFixed = max(maxFixed, fixed)
        }
        if let v = variadicIndex, v != clauses.count - 1 {
            fc.fail("the variadic clause must be last")
            return fc
        }

        fc.proto.arity = UInt8(maxFixed)
        for _ in 0..<maxFixed { _ = fc.allocReg() }

        for (clauseIndex, clause) in clauses.enumerated() {
            let params = clause.items[0]
            let fixed = clauseFixed[clauseIndex]
            let restSym = clauseRest[clauseIndex]
            let savedLocals = fc.locals.count
            let savedCleanups = fc.cleanups.count
            let savedTop = fc.regTop
            var nextClauseJmps: [Int] = []

            // Dispatch on the actual argument count without touching any
            // argument register: fixed clauses match exactly, a variadic
            // clause matches >= fixed. Keeping the test register-free is what
            // lets a later variadic clause still see its original extra args.
            if restSym == nil {
                nextClauseJmps.append(fc.proto.emit(insABx(.jmpIfArgcNe, UInt8(fixed), 0)))
            } else {
                nextClauseJmps.append(fc.proto.emit(insABx(.jmpIfArgcLt, UInt8(fixed), 0)))
            }

            // Capture the rest argument after the arity test and before any
            // compiler temporary is allocated: extra arguments live in
            // registers immediately above the fixed parameters, exactly where
            // temporaries would otherwise go.
            if let restSym, restSym != vm.symUnderscore {
                let restR = UInt8(fixed)
                fc.proto.emit(insABC(.restArgs, restR, UInt8(fixed), 0))
                fc.addLocal(restSym, .reg(restR))
                if fc.regTop <= restR {
                    fc.regTop = restR + 1
                    if Int(fc.regTop) > fc.proto.maxRegs { fc.proto.maxRegs = Int(fc.regTop) }
                }
            }

            for p in 0..<fixed {
                let pat = params.items[p]
                if pat.kind == .val && pat.val.tag == .sym {
                    if pat.val.aux != vm.symUnderscore {
                        fc.addLocal(pat.val.aux, .reg(UInt8(p)))
                    }
                } else if pat.kind == .val {
                    let litR = fc.allocReg()
                    let cmpR = fc.allocReg()
                    let kidx = fc.proto.addConst(pat.val)
                    fc.proto.emit(insABx(.loadConst, litR, kidx))
                    fc.proto.emit(insABC(.eq, cmpR, UInt8(p), litR))
                    nextClauseJmps.append(fc.proto.emit(insABx(.jmpIfFalse, cmpR, 0)))
                    fc.regTop = savedTop
                } else if pat.kind == .vec {
                    for (k, item) in pat.items.enumerated() where item.kind == .val && item.val.tag == .sym && item.val.aux != vm.symUnderscore {
                        let elemBase = fc.regTop
                        let elemR = fc.allocReg()
                        let fnR = fc.allocReg()
                        let a0 = fc.allocReg()
                        let a1 = fc.allocReg()
                        let kidx = fc.proto.addConst(.u64(UInt64(k)))
                        fc.proto.emit(insABC(.getGlobal, fnR, 0, 0))
                        fc.proto.emit(vm.symGet)
                        fc.proto.emit(insABC(.move, a0, UInt8(p), 0))
                        fc.proto.emit(insABx(.loadConst, a1, kidx))
                        fc.proto.emit(insABC(.call, elemR, fnR, 2))
                        if fc.spillMode {
                            fc.bindLocal(item.val.aux, from: elemR)
                            fc.regTop = elemBase
                        } else {
                            fc.regTop = elemR + 1
                            fc.addLocal(item.val.aux, .reg(elemR))
                        }
                    }
                } else if pat.kind == .map && pat.items.count >= 2 {
                    for item in pat.items[1].items where item.kind == .val && item.val.tag == .sym {
                        let fieldBase = fc.regTop
                        let fieldR = fc.allocReg()
                        fc.proto.emit(insABC(.getField, fieldR, UInt8(p), 0))
                        fc.proto.emit(item.val.aux)
                        if fc.spillMode {
                            fc.bindLocal(item.val.aux, from: fieldR)
                            fc.regTop = fieldBase
                        } else {
                            fc.addLocal(item.val.aux, .reg(fieldR))
                        }
                    }
                }
            }

            var bodyStart = 1
            if clause.items.count >= 4 && clause.items[1].kind == .val && clause.items[1].val.tag == .kw && clause.items[1].val.aux == vm.kwWhen {
                let gR = fc.allocReg()
                fc.compileExpr(clause.items[2], dst: gR, tail: false)
                nextClauseJmps.append(fc.proto.emit(insABx(.jmpIfFalse, gR, 0)))
                bodyStart = 3
            }

            let resReg = fc.allocReg()
            for b in bodyStart..<clause.items.count {
                let isLast = (b + 1 == clause.items.count)
                fc.compileExpr(clause.items[b], dst: resReg, tail: isLast && onErr == nil)
            }
            fc.emitCleanupsDownTo(savedCleanups)
            fc.proto.emit(insABC(.ret, 0, resReg, 0))

            let afterClause = fc.proto.code.count
            for j in nextClauseJmps { fc.patchJump(j, afterClause) }
            fc.locals.removeLast(fc.locals.count - savedLocals)
            fc.cleanups.removeLast(fc.cleanups.count - savedCleanups)
            fc.regTop = savedTop
        }

        let nomatchR = fc.allocReg()
        let errK = fc.proto.addConst(vm.makeErr("no-match", "no function clause matched arguments"))
        fc.proto.emit(insABx(.loadConst, nomatchR, errK))
        fc.proto.emit(insABC(.ret, 0, nomatchR, 0))

        if !fc.errJumpPatches.isEmpty || onErr != nil {
            let errHandlerPc = fc.proto.code.count
            for jmpPc in fc.errJumpPatches {
                let ins = fc.proto.code[jmpPc]
                let valR = UInt8((ins >> 16) & 0xFF)
                let off = UInt16(bitPattern: Int16(errHandlerPc - (jmpPc + 1)))
                fc.proto.code[jmpPc] = insABC(.retIfErr, UInt8(off & 0xFF), valR, UInt8(off >> 8)) // scan:allow DOD09 compiler patches its own proto.code; uniquely owned
            }
            if let onErr, onErr.items.count >= 3 {
                let errParams = onErr.items[1]
                let errSaved = fc.regTop
                let boundErr = fc.allocReg()
                fc.proto.emit(insABC(.loadErr, boundErr, 0, 0))
                if let p0 = errParams.items.first, p0.kind == .val && p0.val.tag == .sym {
                    if fc.spillMode {
                        fc.bindLocal(p0.val.aux, from: boundErr)
                        fc.regTop = errSaved
                    } else {
                        fc.addLocal(p0.val.aux, .reg(boundErr))
                    }
                }
                let hRes = fc.allocReg()
                for b in 2..<onErr.items.count {
                    fc.compileExpr(onErr.items[b], dst: hRes, tail: b + 1 == onErr.items.count)
                }
                fc.emitCleanupsDownTo(0)
                fc.proto.emit(insABC(.ret, 0, hRes, 0))
            } else {
                let errR = fc.allocReg()
                fc.proto.emit(insABC(.loadErr, errR, 0, 0))
                fc.proto.emit(insABC(.ret, 0, errR, 0))
            }
        }

        return fc
    }

    /// Recursion is bounded by `CompilerState.maxCompileDepth` in compileExpr.
    private func compileBindingList(_ binds: AstNode, isDispose: Bool) { // scan:allow function-length, call-cycle compiler binding walker; compileExpr bounds recursion
        var i = 0
        while i + 1 < binds.items.count {
            let pat = binds.items[i]
            let initExpr = binds.items[i + 1]
            if pat.kind == .val && pat.val.tag == .sym {
                if spillMode {
                    let saved = regTop
                    let tmp = allocReg()
                    proto.emit(insABC(.loadNil, tmp, 0, 0))
                    compileExpr(initExpr, dst: tmp, tail: false)
                    bindLocal(pat.val.aux, from: tmp, isDispose: isDispose)
                    regTop = saved
                } else {
                    let slot = allocReg()
                    proto.emit(insABC(.loadNil, slot, 0, 0))
                    compileExpr(initExpr, dst: slot, tail: false)
                    addLocal(pat.val.aux, .reg(slot), isDispose: isDispose)
                }
            } else if pat.kind == .vec {
                let saved = regTop
                let srcR = allocReg()
                compileExpr(initExpr, dst: srcR, tail: false)
                if !spillMode { addLocal(vm.symVecTmp, .reg(srcR)) }
                for (k, item) in pat.items.enumerated() where item.kind == .val && item.val.tag == .sym && item.val.aux != vm.symUnderscore {
                    let elemBase = regTop
                    let elemR = allocReg()
                    let saved = regTop
                    let fnR = allocReg()
                    let a0 = allocReg()
                    let a1 = allocReg()
                    let kidx = proto.addConst(.u64(UInt64(k)))
                    proto.emit(insABC(.getGlobal, fnR, 0, 0))
                    proto.emit(vm.symGet)
                    proto.emit(insABC(.move, a0, srcR, 0))
                    proto.emit(insABx(.loadConst, a1, kidx))
                    proto.emit(insABC(.call, elemR, fnR, 2))
                    if spillMode {
                        bindLocal(item.val.aux, from: elemR)
                        regTop = elemBase
                    } else {
                        regTop = saved
                        addLocal(item.val.aux, .reg(elemR))
                    }
                }
                if spillMode { regTop = saved }
            } else if pat.kind == .map && pat.items.count >= 2 {
                let saved = regTop
                let srcR = allocReg()
                compileExpr(initExpr, dst: srcR, tail: false)
                if !spillMode { addLocal(vm.symMapTmp, .reg(srcR)) }
                for item in pat.items[1].items where item.kind == .val && item.val.tag == .sym {
                    let fieldBase = regTop
                    let fieldR = allocReg()
                    proto.emit(insABC(.getField, fieldR, srcR, 0))
                    proto.emit(item.val.aux)
                    if spillMode {
                        bindLocal(item.val.aux, from: fieldR)
                        regTop = fieldBase
                    } else {
                        addLocal(item.val.aux, .reg(fieldR))
                    }
                }
                if spillMode { regTop = saved }
            }
            i += 2
        }
    }

    func compileExpr(_ node: AstNode, dst: UInt8, tail: Bool) { // scan:allow function-length, complexity, call-cycle compile-time special-form dispatch; exprDepth bounds recursion
        if error != nil { return }
        if exprDepth >= maxCompileDepth {
            fail("expression nesting exceeds compiler depth \(maxCompileDepth)")
            proto.emit(insABC(.loadNil, dst, 0, 0))
            return
        }
        exprDepth += 1
        defer { exprDepth -= 1 }
        if node.kind == .val {
            let v = node.val
            if v.tag == .nilVal { proto.emit(insABC(.loadNil, dst, 0, 0)); return }
            if v.tag == .bool { proto.emit(insABC(v.bits != 0 ? .loadTrue : .loadFalse, dst, 0, 0)); return }
            if v.tag == .sym {
                if let loc = findLocal(v.aux) {
                    loadRef(loc, into: dst)
                    return
                }
                if hasSelfSym && selfSym == v.aux {
                    proto.emit(insABC(.selfFn, dst, 0, 0))
                    return
                }
                if let uv = resolveUpvalue(v.aux) {
                    proto.emit(insABC(.getUpval, dst, uv, 0))
                    return
                }
                proto.emit(insABC(.getGlobal, dst, 0, 0))
                proto.emit(v.aux)
                return
            }
            let kidx = proto.addConst(v)
            proto.emit(insABx(.loadConst, dst, kidx))
            return
        }

        guard node.kind == .list, !node.items.isEmpty else {
            proto.emit(insABC(.loadNil, dst, 0, 0))
            return
        }

        let head = node.items[0]
        if head.kind == .val && head.val.tag == .sym {
            let sym = head.val.aux

            if sym == vm.symIterStep && node.items.count == 5 {
                let savedL = locals.count
                let savedC = cleanups.count
                if spillMode {
                    let saved = regTop
                    let itR = allocReg()
                    if let ref = findLocal(node.items[1].val.aux) {
                        loadRef(ref, into: itR)
                    } else {
                        proto.emit(insABC(.loadNil, itR, 0, 0))
                    }
                    let itemR = allocReg()
                    let scrR = allocReg()
                    let itemSlot = allocSpillSlot()
                    addLocal(node.items[2].val.aux, .spill(itemSlot))

                    let iterPc = proto.emit(insABC(.iterNext, itemR, itR, scrR))
                    let offPc = proto.emit(0)
                    proto.emit(insABx(.spillSet, itemR, UInt16(itemSlot)))
                    // The iterator register stays pinned for the loop-back
                    // jump; item/scratch registers above it are reusable.
                    regTop = itR + 1

                    compileExpr(node.items[4], dst: dst, tail: false) // scan:allow self-recursion exprDepth is checked at entry
                    emitCleanupsDownTo(savedC)
                    locals.removeLast(locals.count - savedL)
                    cleanups.removeLast(cleanups.count - savedC)

                    let donePc = proto.code.count
                    proto.code[offPc] = UInt32(bitPattern: Int32(donePc - (iterPc + 2)))
                    compileExpr(node.items[3], dst: dst, tail: false)
                    regTop = saved
                } else {
                    let itR: UInt8
                    if let ref = findLocal(node.items[1].val.aux), case .reg(let r) = ref {
                        itR = r
                    } else {
                        itR = 0
                    }
                    let itemR = allocReg()
                    let scrR = allocReg()
                    addLocal(node.items[2].val.aux, .reg(itemR))

                    let iterPc = proto.emit(insABC(.iterNext, itemR, itR, scrR))
                    let offPc = proto.emit(0)

                    compileExpr(node.items[4], dst: dst, tail: false)
                    emitCleanupsDownTo(savedC)
                    locals.removeLast(locals.count - savedL)
                    cleanups.removeLast(cleanups.count - savedC)

                    let donePc = proto.code.count
                    proto.code[offPc] = UInt32(bitPattern: Int32(donePc - (iterPc + 2)))
                    compileExpr(node.items[3], dst: dst, tail: false)
                }
                return
            }

            if sym == vm.symQuote && node.items.count == 2 {
                func quoteVal(_ n: AstNode) -> Val {
                    if n.kind == .val { return n.val }
                    var items: [Val] = []
                    items.reserveCapacity(n.items.count)
                    for child in n.items { items.append(quoteVal(child)) }
                    return .obj(ArrayObj(items))
                }
                let kidx = proto.addConst(quoteVal(node.items[1]))
                proto.emit(insABx(.loadConst, dst, kidx))
                return
            }

            if sym == vm.symDef && node.items.count >= 3 {
                compileExpr(node.items[2], dst: dst, tail: false)
                proto.emit(insABC(.defGlobal, dst, 0, 0))
                proto.emit(node.items[1].val.aux)
                return
            }

            if sym == vm.symDefSyntax && node.items.count >= 3 {
                compileExpr(node.items[2], dst: dst, tail: false)
                proto.emit(insABC(.defGlobal, dst, 0, 0))
                proto.emit(node.items[1].val.aux)
                return
            }

            if sym == vm.symDefCLib && node.items.count >= 4 {
                if vm.policy.safe && !vm.policy.allowFFI {
                    fail("def-c-lib is disabled in safe mode (use --trusted or --allow-ffi)")
                    proto.emit(insABC(.loadNil, dst, 0, 0))
                    return
                }
                let ns = vm.symName(node.items[1].val.aux)
                let libPath = (node.items[2].val.obj as? StrObj)?.str
                let handle = dlopenChecked(libPath, vm)
                guard let handle else {
                    let errK = proto.addConst(vm.makeErr("dlopen-err", "dlopen failed"))
                    proto.emit(insABx(.loadConst, dst, errK))
                    return
                }
                vm.dlHandles.append(handle)
                vm.ffiInUse = true
                for i in 3..<node.items.count {
                    let spec = node.items[i]
                    guard spec.kind == .vec, spec.items.count >= 4 else { continue }
                    let fnShort = vm.symName(spec.items[0].val.aux)
                    let retT = parseFfiTypeKw(spec.items[1])
                    let argTypes = spec.items[2].items.map { parseFfiTypeKw($0) }
                    let cSym = (spec.items[3].val.obj as? StrObj)?.str ?? ""
                    guard let symAddr = cSym.withCString({ dlsym(handle, $0) }) else {
                        let errK = proto.addConst(vm.makeErr("dlsym-err", cSym))
                        proto.emit(insABx(.loadConst, dst, errK))
                        return
                    }
                    let ffi = CFfiObj(symAddr: symAddr, retType: retT, argTypes: argTypes)
                    var fullName = ns
                    fullName += "/"
                    fullName += fnShort
                    vm.setGlobal(vm.intern(fullName), .ffiVal(ffi))
                }
                proto.emit(insABC(.loadTrue, dst, 0, 0))
                return
            }

            if sym == vm.symDefService && node.items.count >= 4 {
                var listenExpr: AstNode?
                var handlerExpr: AstNode?
                var limitExpr: AstNode?
                var i = 2
                let serviceItemCount = node.items.count
                while i + 1 < serviceItemCount {
                    if node.items[i].kind == .val && node.items[i].val.tag == .kw {
                        let kw = node.items[i].val.aux
                        if kw == vm.kwListen { listenExpr = node.items[i + 1] }
                        else if kw == vm.kwHandler { handlerExpr = node.items[i + 1] }
                        else if kw == vm.kwAcceptLimit { limitExpr = node.items[i + 1] }
                    }
                    i += 2
                }
                if let listenExpr, let handlerExpr {
                    let sInfo = vm.intern("__svc_info"), sSrv = vm.intern("__svc_srv")
                    let sH = vm.intern("__svc_handler"), sLim = vm.intern("__svc_limit")
                    let sCnt = vm.intern("__svc_cnt"), sConn = vm.intern("__svc_conn")
                    let line = node.line

                    let prog = AstNode(kind: .list, line: line, items: [
                        AstNode(kind: .val, line: line, val: .sym(vm.symLet)),
                        AstNode(kind: .vec, line: line, items: [
                            AstNode(kind: .val, line: line, val: .sym(sInfo)),
                            AstNode(kind: .list, line: line, items: [
                                AstNode(kind: .val, line: line, val: .sym(vm.symTryVal)),
                                AstNode(kind: .list, line: line, items: [
                                    AstNode(kind: .val, line: line, val: .sym(vm.intern("net/listen"))),
                                    listenExpr.clone()
                                ])
                            ]),
                            AstNode(kind: .val, line: line, val: .sym(sSrv)),
                            AstNode(kind: .list, line: line, items: [
                                AstNode(kind: .val, line: line, val: .sym(vm.intern("get"))),
                                AstNode(kind: .val, line: line, val: .sym(sInfo)),
                                AstNode(kind: .val, line: line, val: .kw(vm.intern("stream")))
                            ]),
                            AstNode(kind: .val, line: line, val: .sym(sH)),
                            handlerExpr.clone(),
                            AstNode(kind: .val, line: line, val: .sym(sLim)),
                            limitExpr?.clone() ?? AstNode(kind: .val, line: line, val: .u64(0))
                        ]),
                        AstNode(kind: .list, line: line, items: [
                            AstNode(kind: .val, line: line, val: .sym(vm.symDo)),
                            AstNode(kind: .list, line: line, items: [
                                AstNode(kind: .val, line: line, val: .sym(vm.symSpawn)),
                                AstNode(kind: .list, line: line, items: [
                                    AstNode(kind: .val, line: line, val: .sym(vm.symFn)),
                                    AstNode(kind: .vec, line: line),
                                    AstNode(kind: .list, line: line, items: [
                                        AstNode(kind: .val, line: line, val: .sym(vm.symWith)),
                                        AstNode(kind: .vec, line: line, items: [
                                            AstNode(kind: .val, line: line, val: .sym(sSrv)),
                                            AstNode(kind: .val, line: line, val: .sym(sSrv))
                                        ]),
                                        AstNode(kind: .list, line: line, items: [
                                            AstNode(kind: .val, line: line, val: .sym(vm.symLoop)),
                                            AstNode(kind: .vec, line: line, items: [
                                                AstNode(kind: .val, line: line, val: .sym(sCnt)),
                                                AstNode(kind: .val, line: line, val: .u64(0))
                                            ]),
                                            AstNode(kind: .list, line: line, items: [
                                                AstNode(kind: .val, line: line, val: .sym(vm.symIf)),
                                                AstNode(kind: .list, line: line, items: [
                                                    AstNode(kind: .val, line: line, val: .sym(vm.symIf)),
                                                    AstNode(kind: .list, line: line, items: [
                                                        AstNode(kind: .val, line: line, val: .sym(vm.intern(">"))),
                                                        AstNode(kind: .val, line: line, val: .sym(sLim)),
                                                        AstNode(kind: .val, line: line, val: .u64(0))
                                                    ]),
                                                    AstNode(kind: .list, line: line, items: [
                                                        AstNode(kind: .val, line: line, val: .sym(vm.intern(">="))),
                                                        AstNode(kind: .val, line: line, val: .sym(sCnt)),
                                                        AstNode(kind: .val, line: line, val: .sym(sLim))
                                                    ]),
                                                    AstNode(kind: .val, line: line, val: .bool(false))
                                                ]),
                                                AstNode(kind: .val, line: line, val: .kw(vm.intern("service-stopped"))),
                                                AstNode(kind: .list, line: line, items: [
                                                    AstNode(kind: .val, line: line, val: .sym(vm.symDo)),
                                                    AstNode(kind: .list, line: line, items: [
                                                        AstNode(kind: .val, line: line, val: .sym(vm.symLet)),
                                                        AstNode(kind: .vec, line: line, items: [
                                                            AstNode(kind: .val, line: line, val: .sym(sConn)),
                                                            AstNode(kind: .list, line: line, items: [
                                                                AstNode(kind: .val, line: line, val: .sym(vm.symTryVal)),
                                                                AstNode(kind: .list, line: line, items: [
                                                                    AstNode(kind: .val, line: line, val: .sym(vm.intern("net/accept"))),
                                                                    AstNode(kind: .val, line: line, val: .sym(sSrv))
                                                                ])
                                                            ])
                                                        ]),
                                                        AstNode(kind: .list, line: line, items: [
                                                            AstNode(kind: .val, line: line, val: .sym(vm.symSpawn)),
                                                            AstNode(kind: .list, line: line, items: [
                                                                AstNode(kind: .val, line: line, val: .sym(vm.symFn)),
                                                                AstNode(kind: .vec, line: line),
                                                                AstNode(kind: .list, line: line, items: [
                                                                    AstNode(kind: .val, line: line, val: .sym(vm.symWith)),
                                                                    AstNode(kind: .vec, line: line, items: [
                                                                        AstNode(kind: .val, line: line, val: .sym(sConn)),
                                                                        AstNode(kind: .val, line: line, val: .sym(sConn))
                                                                    ]),
                                                                    AstNode(kind: .list, line: line, items: [
                                                                        AstNode(kind: .val, line: line, val: .sym(sH)),
                                                                        AstNode(kind: .val, line: line, val: .sym(sConn))
                                                                    ])
                                                                ])
                                                            ])
                                                        ])
                                                    ]),
                                                    AstNode(kind: .list, line: line, items: [
                                                        AstNode(kind: .val, line: line, val: .sym(vm.symRecur)),
                                                        AstNode(kind: .list, line: line, items: [
                                                            AstNode(kind: .val, line: line, val: .sym(vm.intern("+"))),
                                                            AstNode(kind: .val, line: line, val: .sym(sCnt)),
                                                            AstNode(kind: .val, line: line, val: .u64(1))
                                                        ])
                                                    ])
                                                ])
                                            ])
                                        ])
                                    ])
                                ])
                            ]),
                            AstNode(kind: .val, line: line, val: .sym(sInfo))
                        ])
                    ])
                    compileExpr(prog, dst: dst, tail: false)
                    proto.emit(insABC(.defGlobal, dst, 0, 0))
                    proto.emit(node.items[1].val.aux)
                    return
                }
            }

            if sym == vm.symDefStruct && node.items.count >= 2 {
                let stSym = node.items[1].val.aux
                var fields: [StructFieldDesc] = []
                var off = 0
                var maxAlign = 1
                for i in 2..<node.items.count {
                    let fspec = node.items[i]
                    let fname = fspec.items[0].val.aux
                    var fsz = 8, falign = 8
                    var etag: ValTag = .nilVal
                    if fspec.items.count >= 2 && fspec.items[1].val.tag == .kw {
                        switch vm.symName(fspec.items[1].val.aux) {
                        case "u8":   fsz = 1; falign = 1; etag = .u8
                        case "i8":   fsz = 1; falign = 1; etag = .i8
                        case "u16":  fsz = 2; falign = 2; etag = .u16
                        case "i16":  fsz = 2; falign = 2; etag = .i16
                        case "u32":  fsz = 4; falign = 4; etag = .u32
                        case "i32":  fsz = 4; falign = 4; etag = .i32
                        case "f32":  fsz = 4; falign = 4; etag = .f32
                        case "u64":  fsz = 8; falign = 8; etag = .u64
                        case "i64":  fsz = 8; falign = 8; etag = .i64
                        case "f64":  fsz = 8; falign = 8; etag = .f64
                        case "bool": fsz = 1; falign = 1; etag = .bool
                        case "ptr":  fsz = 8; falign = 8; etag = .ptr
                        default: break
                        }
                    }
                    if falign > maxAlign { maxAlign = falign }
                    off = (off + (falign - 1)) & ~(falign - 1)
                    fields.append(StructFieldDesc(nameSym: fname, expectedTag: etag, offset: off, size: fsz))
                    off += fsz
                }
                let byteSize = (off + (maxAlign - 1)) & ~(maxAlign - 1)
                let desc = StructDesc(typeSym: stSym, byteSize: byteSize, alignment: maxAlign, fields: fields)
                vm.structs.append(desc)

                let kidx = proto.addConst(.obj(desc))
                let saved = regTop
                let fnR = allocReg()
                let a0 = allocReg()
                proto.emit(insABC(.getGlobal, fnR, 0, 0))
                proto.emit(vm.intern("struct/make-ctor"))
                proto.emit(insABx(.loadConst, a0, kidx))
                proto.emit(insABC(.call, dst, fnR, 1))
                regTop = saved
                proto.emit(insABC(.defGlobal, dst, 0, 0))
                proto.emit(stSym)
                return
            }

            if sym == vm.symDefn && node.items.count >= 3 {
                let fnName = node.items[1].val.aux
                var clauses: [AstNode] = []
                var onErr: AstNode?
                if node.items[2].kind == .vec {
                    clauses.append(AstNode(kind: .list, line: node.line, items: Array(node.items[2...])))
                } else {
                    for i in 2..<node.items.count {
                        let item = node.items[i]
                        if item.kind == .list && !item.items.isEmpty &&
                            item.items[0].kind == .val && item.items[0].val.tag == .kw && item.items[0].val.aux == vm.kwOnErr {
                            onErr = item
                        } else if item.kind == .list {
                            clauses.append(item)
                        }
                    }
                }
                let fp = compileFunction(nameSym: fnName, hasSelf: false, clauses: clauses, onErr: onErr)
                let kidx = proto.addConst(.obj(fp))
                proto.emit(insABx(.closure, dst, kidx))
                proto.emit(insABC(.defGlobal, dst, 0, 0))
                proto.emit(fnName)
                return
            }

            if sym == vm.symFn && node.items.count >= 3 {
                var idx = 1
                var fnName = vm.intern("<lambda>")
                var hasSelf = false
                if node.items[idx].kind == .val && node.items[idx].val.tag == .sym {
                    fnName = node.items[idx].val.aux
                    hasSelf = true
                    idx += 1
                }
                let syn = AstNode(kind: .list, line: node.line, items: Array(node.items[idx...]))
                let fp = compileFunction(nameSym: fnName, hasSelf: hasSelf, clauses: [syn], onErr: nil)
                let kidx = proto.addConst(.obj(fp))
                proto.emit(insABx(.closure, dst, kidx))
                return
            }

            if sym == vm.symDo {
                if node.items.count == 1 { proto.emit(insABC(.loadNil, dst, 0, 0)); return }
                for i in 1..<node.items.count {
                    compileExpr(node.items[i], dst: dst, tail: tail && (i + 1 == node.items.count))
                }
                return
            }

            if sym == vm.symIf && node.items.count >= 3 {
                let saved = regTop
                let cond = node.items[1]
                var fusedOffPc: Int? = nil
                var jmpElse: Int? = nil
                if cond.kind == .list && cond.items.count == 3 &&
                    cond.items[0].kind == .val && cond.items[0].val.tag == .sym {
                    let cname = vm.symName(cond.items[0].val.aux)
                    let fusedOp: OpCode?
                    switch cname {
                    case "=":  fusedOp = .eqJmp
                    case "<":  fusedOp = .ltJmp
                    case "<=": fusedOp = .leJmp
                    case ">":  fusedOp = .gtJmp
                    case ">=": fusedOp = .geJmp
                    default:   fusedOp = nil
                    }
                    if let fop = fusedOp {
                        let ra = allocReg()
                        let rb = allocReg()
                        compileExpr(cond.items[1], dst: ra, tail: false)
                        compileExpr(cond.items[2], dst: rb, tail: false)
                        regTop = saved
                        proto.emit(insABC(fop, ra, rb, 0))
                        fusedOffPc = proto.emit(0)
                    }
                }
                if fusedOffPc == nil {
                    let condR = allocReg()
                    compileExpr(cond, dst: condR, tail: false)
                    regTop = saved
                    jmpElse = proto.emit(insABx(.jmpIfFalse, condR, 0))
                }
                compileExpr(node.items[2], dst: dst, tail: tail)
                let jmpEnd = proto.emit(insABx(.jmp, 0, 0))
                if let offPc = fusedOffPc {
                    proto.code[offPc] = UInt32(bitPattern: Int32(proto.code.count - (offPc + 1)))
                } else if let j = jmpElse {
                    patchJump(j, proto.code.count)
                }
                if node.items.count >= 4 {
                    compileExpr(node.items[3], dst: dst, tail: tail)
                } else {
                    proto.emit(insABC(.loadNil, dst, 0, 0))
                }
                patchJump(jmpEnd, proto.code.count)
                return
            }

            if (sym == vm.symLet || sym == vm.symWith) && node.items.count >= 3 {
                let isWith = (sym == vm.symWith)
                let savedLocals = locals.count
                let savedCleanups = cleanups.count
                let savedTop = regTop
                compileBindingList(node.items[1], isDispose: isWith)
                for i in 2..<node.items.count {
                    compileExpr(node.items[i], dst: dst, tail: tail && !isWith && (i + 1 == node.items.count))
                }
                emitCleanupsDownTo(savedCleanups)
                locals.removeLast(locals.count - savedLocals)
                cleanups.removeLast(cleanups.count - savedCleanups)
                regTop = savedTop
                return
            }

            if sym == vm.symLoop && node.items.count >= 3 {
                let savedLocals = locals.count
                let savedCleanups = cleanups.count
                let savedTop = regTop
                let binds = node.items[1]
                let argCount = binds.items.count / 2
                var refs: [LocalRef] = []
                refs.reserveCapacity(argCount)
                var refSyms: [UInt32] = []
                refSyms.reserveCapacity(argCount)

                for i in 0..<argCount {
                    let bindSym = binds.items[i * 2].val.aux
                    if spillMode {
                        let bindingSaved = regTop
                        let slot = allocReg()
                        compileExpr(binds.items[i * 2 + 1], dst: slot, tail: false)
                        let sref = bindLocal(bindSym, from: slot)
                        regTop = bindingSaved
                        refs.append(sref)
                    } else {
                        let slot = allocReg()
                        compileExpr(binds.items[i * 2 + 1], dst: slot, tail: false)
                        addLocal(bindSym, .reg(slot))
                        refs.append(.reg(slot))
                    }
                    refSyms.append(bindSym)
                }

                let oldLoopPc = loopStartPc
                let oldRefs = loopArgRefs
                let oldSyms = loopArgSyms
                let oldInLoop = inLoop

                loopStartPc = proto.code.count
                loopArgRefs = refs
                loopArgSyms = refSyms
                inLoop = true

                for i in 2..<node.items.count {
                    compileExpr(node.items[i], dst: dst, tail: i + 1 == node.items.count)
                }

                loopStartPc = oldLoopPc
                loopArgRefs = oldRefs
                loopArgSyms = oldSyms
                inLoop = oldInLoop

                emitCleanupsDownTo(savedCleanups)
                locals.removeLast(locals.count - savedLocals)
                cleanups.removeLast(cleanups.count - savedCleanups)
                regTop = savedTop
                return
            }

            if sym == vm.symRecur {
                let count = node.items.count - 1
                let saved = regTop
                var targets: [LocalRef] = []
                targets.reserveCapacity(count)
                var targetSyms = [UInt32](repeating: 0, count: count)
                for i in 0..<count { // scan:allow DOD11 recur target indexing uses compiler-local arrays
                    if inLoop && i < loopArgRefs.count {
                        targets.append(loopArgRefs[i])
                        targetSyms[i] = loopArgSyms[i]
                    } else {
                        targets.append(.reg(UInt8(i)))
                        targetSyms[i] = symbolForReg(UInt8(i)) ?? 0
                    }
                }

                // Schedule assignments so that a target is not overwritten
                // before an expression that still reads its old value. This
                // removes the temporary-copy dance for the common
                // (recur (+ i 1) (+ acc i)) shape.
                var indeg = [Int](repeating: 0, count: count)
                var adj = [[Int]](repeating: [], count: count)
                for i in 0..<count where targetSyms[i] != 0 {
                    for j in 0..<count where i != j && targetSyms[j] != 0 {
                        if astReferences(node.items[i + 1], targetSyms[j]) {
                            adj[i].append(j)
                            indeg[j] += 1
                        }
                    }
                }
                var queue: [Int] = []
                for i in 0..<count where indeg[i] == 0 { queue.append(i) }
                var order: [Int] = []
                var qi = 0
                while qi < queue.count { // scan:allow DOD16 the work queue grows dynamically, so its count is the loop bound
                    let u = queue[qi]; qi += 1
                    order.append(u)
                    for v in adj[u] {
                        indeg[v] -= 1
                        if indeg[v] == 0 { queue.append(v) }
                    }
                }

                if order.count == count {
                    for i in order {
                        regTop = saved
                        switch targets[i] {
                        case .reg(let r):
                            compileExpr(node.items[i + 1], dst: r, tail: false)
                        case .spill(let slot):
                            let tr = allocReg()
                            compileExpr(node.items[i + 1], dst: tr, tail: false)
                            proto.emit(insABx(.spillSet, tr, UInt16(slot)))
                        }
                    }
                } else {
                    // Cycle (e.g. (recur b a)): use the parallel-copy path.
                    let tmpBase = regTop
                    for i in 0..<count {
                        let tr = allocReg()
                        compileExpr(node.items[i + 1], dst: tr, tail: false)
                    }
                    for i in 0..<count {
                        storeRef(targets[i], from: tmpBase + UInt8(i))
                    }
                }
                regTop = saved
                let targetPc = inLoop ? loopStartPc : 0
                let backOff = UInt16(bitPattern: Int16(targetPc - (proto.code.count + 1)))
                proto.emit(insABx(.jmp, 0, backOff))
                return
            }

            if sym == vm.symTryVal && node.items.count == 2 {
                compileExpr(node.items[1], dst: dst, tail: false)
                let hasDispose = cleanups.contains { $0.isDispose }
                if hasDispose {
                    let saved = regTop
                    let okR = allocReg()
                    proto.emit(insABC(.isErr, okR, dst, 0))
                    proto.emit(insABC(.not, okR, okR, 0))
                    let skipErr = proto.emit(insABx(.jmpIfFalse, okR, 0))
                    let jmpOk = proto.emit(insABx(.jmp, 0, 0))
                    patchJump(skipErr, proto.code.count)
                    emitCleanupsDownTo(0)
                    errJumpPatches.append(proto.emit(insABC(.retIfErr, 0, dst, 0)))
                    patchJump(jmpOk, proto.code.count)
                    regTop = saved
                } else {
                    errJumpPatches.append(proto.emit(insABC(.retIfErr, 0, dst, 0)))
                }
                return
            }

            if sym == vm.symOk && node.items.count == 2 {
                compileExpr(node.items[1], dst: dst, tail: false)
                proto.emit(insABC(.makeOk, dst, dst, 0))
                return
            }

            if sym == vm.symErr && node.items.count >= 3 {
                let saved = regTop
                let rCode = allocReg()
                let rMsg = allocReg()
                compileExpr(node.items[1], dst: rCode, tail: false)
                compileExpr(node.items[2], dst: rMsg, tail: false)
                proto.emit(insABC(.makeErr, dst, rCode, rMsg))
                regTop = saved
                return
            }

            if sym == vm.symIsErr && node.items.count == 2 {
                compileExpr(node.items[1], dst: dst, tail: false)
                proto.emit(insABC(.isErr, dst, dst, 0))
                return
            }

            if sym == vm.symMatch && node.items.count >= 4 {
                let saved = regTop
                let subjR = allocReg()
                compileExpr(node.items[1], dst: subjR, tail: false)
                let clauseRegBase = regTop
                var endJmps: [Int] = []
                var i = 2
                let matchItemCount = node.items.count
                while i + 1 < matchItemCount {
                    let pat = node.items[i]
                    let body = node.items[i + 1]
                    let savedLoc = locals.count
                    let savedCln = cleanups.count
                    if spillMode { regTop = clauseRegBase }

                    if pat.kind == .val && pat.val.tag == .kw && pat.val.aux == vm.kwElse {
                        compileExpr(body, dst: dst, tail: tail)
                        break
                    }
                    let flagR = allocReg()
                    proto.emit(insABC(.isErr, flagR, subjR, 0))
                    if pat.kind == .list && pat.items.count >= 2 && pat.items[0].val.tag == .sym && pat.items[0].val.aux == vm.symOk {
                        let okFlag = allocReg()
                        proto.emit(insABC(.not, okFlag, flagR, 0))
                        let skip = proto.emit(insABx(.jmpIfFalse, okFlag, 0))
                        if pat.items[1].kind == .val && pat.items[1].val.tag == .sym {
                            let vr = allocReg()
                            proto.emit(insABC(.move, vr, subjR, 0))
                            if spillMode {
                                bindLocal(pat.items[1].val.aux, from: vr)
                                regTop = clauseRegBase
                            } else {
                                addLocal(pat.items[1].val.aux, .reg(vr))
                            }
                        }
                        compileExpr(body, dst: dst, tail: tail)
                        emitCleanupsDownTo(savedCln)
                        locals.removeLast(locals.count - savedLoc)
                        cleanups.removeLast(cleanups.count - savedCln)
                        endJmps.append(proto.emit(insABx(.jmp, 0, 0)))
                        patchJump(skip, proto.code.count)
                    } else if pat.kind == .list && pat.items.count >= 2 && pat.items[0].val.tag == .sym && pat.items[0].val.aux == vm.symErr {
                        let skip = proto.emit(insABx(.jmpIfFalse, flagR, 0))
                        if pat.items[1].kind == .val && pat.items[1].val.tag == .sym {
                            let er = allocReg()
                            proto.emit(insABC(.move, er, subjR, 0))
                            if spillMode {
                                bindLocal(pat.items[1].val.aux, from: er)
                                regTop = clauseRegBase
                            } else {
                                addLocal(pat.items[1].val.aux, .reg(er))
                            }
                        }
                        compileExpr(body, dst: dst, tail: tail)
                        emitCleanupsDownTo(savedCln)
                        locals.removeLast(locals.count - savedLoc)
                        cleanups.removeLast(cleanups.count - savedCln)
                        endJmps.append(proto.emit(insABx(.jmp, 0, 0)))
                        patchJump(skip, proto.code.count)
                    }
                    i += 2
                }
                for j in endJmps { patchJump(j, proto.code.count) }
                regTop = saved
                return
            }

            // Pass 4: Compile-Time Constant Folding + Fast-Path Binary Operators
            var binOp: OpCode? = nil
            if node.items.count == 3 {
                if sym == vm.symAdd { binOp = .add }
                else if sym == vm.symSub { binOp = .sub }
                else if sym == vm.symMul { binOp = .mul }
                else if sym == vm.symDiv { binOp = .div }
                else if sym == vm.symMod { binOp = .mod }
                else if sym == vm.symEq { binOp = .eq }
                else if sym == vm.symLt { binOp = .lt }
                else if sym == vm.symLe { binOp = .le }
                else if sym == vm.symGt { binOp = .gt }
                else if sym == vm.symGe { binOp = .ge }
            }
            if let op = binOp {
                let lhs = node.items[1], rhs = node.items[2]
                if lhs.kind == .val && rhs.kind == .val && lhs.val.isNumber && rhs.val.isNumber {
                    let folded: Val? = switch op {
                    case .add: vmArithAdd(lhs.val, rhs.val)
                    case .sub: vmArithSub(lhs.val, rhs.val)
                    case .mul: vmArithMul(lhs.val, rhs.val)
                    case .eq:  .bool(lhs.val == rhs.val)
                    case .lt:  .bool(valCompare(lhs.val, rhs.val) < 0)
                    case .le:  .bool(valCompare(lhs.val, rhs.val) <= 0)
                    case .gt:  .bool(valCompare(lhs.val, rhs.val) > 0)
                    case .ge:  .bool(valCompare(lhs.val, rhs.val) >= 0)
                    default:   nil
                    }
                    if let folded {
                        let kidx = proto.addConst(folded)
                        proto.emit(insABx(.loadConst, dst, kidx))
                        return
                    }
                }
                let saved = regTop
                let ra = allocReg()
                let rb = allocReg()
                compileExpr(lhs, dst: ra, tail: false)
                compileExpr(rhs, dst: rb, tail: false)
                proto.emit(insABC(op, dst, ra, rb))
                regTop = saved
                return
            }
        }

        if head.kind == .val && head.val.tag == .kw && node.items.count == 2 {
            let saved = regTop
            let objR = allocReg()
            compileExpr(node.items[1], dst: objR, tail: false)
            proto.emit(insABC(.getField, dst, objR, 0))
            proto.emit(head.val.aux)
            regTop = saved
            return
        }

        let saved = regTop
        let fnReg = allocReg()
        guard error == nil else { regTop = saved; return }
        let argCount = node.items.count - 1
        // Registers are UInt8-addressed and the compiler currently caps at
        // 250 live registers. Reject oversized calls *before* doing UInt8
        // arithmetic on fnReg; otherwise a 200-argument call can trap the
        // compiler instead of returning a compile error. Spilled functions
        // reserve register 250 for the spill array (and 251 for dispose
        // scratch), so call arguments must stay below that.
        let regCap = spillMode ? 249 : 250
        guard argCount <= 255, Int(fnReg) + argCount <= regCap else {
            fail("function exceeds 250 live virtual registers")
            regTop = saved
            return
        }
        let argc = UInt8(argCount)
        for _ in 0..<argc {
            _ = allocReg()
            if error != nil { regTop = saved; return }
        }

        var isGlobalCall = false
        if head.kind == .val && head.val.tag == .sym {
            let hs = head.val.aux
            if findLocal(hs) == nil && !(hasSelfSym && selfSym == hs) && !resolvesUpvalue(hs) {
                isGlobalCall = true
            }
        }

        if !isGlobalCall {
            compileExpr(head, dst: fnReg, tail: false)
        }
        for i in 0..<argc {
            compileExpr(node.items[Int(i) + 1], dst: fnReg + 1 + i, tail: false)
        }
        let hasDispose = cleanups.contains { $0.isDispose }
        if isGlobalCall {
            if tail && !hasDispose {
                proto.emit(insABC(.tailCallGlobal, 0, fnReg, argc))
            } else {
                proto.emit(insABC(.callGlobal, dst, fnReg, argc))
            }
            proto.emit(head.val.aux)
        } else if tail && !hasDispose {
            proto.emit(insABC(.tailCall, dst, fnReg, argc))
        } else {
            proto.emit(insABC(.call, dst, fnReg, argc))
        }
        regTop = saved
    }
}

/* ============================================================================
 * 12. TOP-LEVEL EVALUATION PIPELINE, EMBEDDED STDLIB & VERIFICATION SUITE
 * ============================================================================ */

extension VM {
    func evalSource(_ source: String) -> Val { // scan:allow function-length top-level compile/eval pipeline; each phase is explicit
        let reader = Reader(vm: self, source: source)
        var lastRes: Val = .nil
        var reusableTask: VMTask? = nil

        while true {
            reader.skipWhitespace()
            if reader.pos >= reader.bytes.count { break }
            guard let rawAst = reader.readForm() else {
                if let err = reader.error { return makeErr("syntax-error", err) }
                break
            }

            let expAst = pass2Expand(rawAst)
            let isMacroDef = expAst.kind == .list && expAst.items.count >= 3 &&
                expAst.items[0].kind == .val && expAst.items[0].val.tag == .sym &&
                expAst.items[0].val.aux == symDefSyntax
            let macroSym = isMacroDef ? expAst.items[1].val.aux : 0

            let structsBefore = structs.count
            let comp = CompilerState(vm: self, parent: nil, nameSym: symTopLevel)
            var dst = comp.allocReg()
            comp.compileExpr(expAst, dst: dst, tail: false)
            var finalComp = comp
            if comp.registerLimitHit && comp.error != nil {
                // The top-level form itself exhausted the register window.
                // Recompile it with spilling instead of failing the script.
                if structs.count > structsBefore {
                    structs.removeLast(structs.count - structsBefore)
                }
                let c2 = CompilerState(vm: self, parent: nil,
                                       nameSym: symTopLevel, spillMode: true)
                c2.beginSpillPrologue()
                dst = c2.allocReg()
                c2.compileExpr(expAst, dst: dst, tail: false)
                finalComp = c2
            }
            finalComp.proto.emit(insABC(.halt, 0, dst, 0))

            if let cerr = finalComp.error {
                return makeErr("compile-error", cerr)
            }

            guard let r = reactor else { return .nil }
            let scriptCl = ClosureObj(proto: finalComp.proto)
            let task: VMTask
            if let existing = reusableTask {
                existing.reset(entry: scriptCl)
                task = existing
            } else {
                task = VMTask(vm: self, reactor: r, entry: scriptCl)
                reusableTask = task
            }
            r.activeTasks += 1
            r.enqueueReady(task)

            if getenv("PRISTINE_EVAL_DEBUG") != nil {
                fputsStderr("eval form at line \(rawAst.line)\n")
            }
            lastRes = r.run(rootTask: task)
            if isMacroDef, let macCl = lastRes.obj as? ClosureObj {
                macros[macroSym] = macCl
                // The def-syntax global assignment already tracks this
                // closure; repeat here so any future direct macro-table write
                // cannot create an unregistered cycle.
                trackClosureIfNeeded(macCl)
            }
            // Safe point: never inside `exec`. `maybeCollectCycles` clears the
            // completed task's registers/frames only when it actually scans;
            // otherwise the next `reset` does it, avoiding per-form work.
            maybeCollectCycles(lastResult: lastRes, task: reusableTask)
            if lastRes.isErr { break }
        }
        reusableTask?.releaseCompletedState()
        collectCyclesAtExit(lastResult: lastRes, task: nil)
        return lastRes
    }
}

private let coreStdlibLisp = """
(def io-mode-flags {:read 1u32 :write 2u32 :create 4u32 :truncate 8u32 :append 16u32})

(defn io/encode-modes [modes]
  (iter/reduce (fn [acc m] (bit-or acc (get io-mode-flags m 0u32))) 0u32 modes))

(defn io/open [uri modes]
  (sys.io/open uri (io/encode-modes modes)))

(defn io/write-all
  ([stream buf off rem]
   (if (= rem 0u64)
     (ok :done)
     (let [n (sys.io/write? stream buf off rem)]
       (if (= n 0u64)
         (err :eof "unexpected EOF during write-all")
         (io/write-all stream buf (+ off n) (- rem n)))))))

(defn io/write-buf [stream buf]
  (io/write-all stream buf 0u64 (len buf)))

(defn stream/chunks [stream chunk-size]
  (let [buf (u8-array chunk-size)]
    (iter/from-fn
      (fn []
        (let [n (sys.io/read? stream buf 0u64 chunk-size)]
          (if (= n 0u64)
            :iter/done
            (slice buf 0u64 n)))))))

(defn stream/map    [f src]      (iter/map f src))
(defn stream/filter [pred src]   (iter/filter pred src))
(defn stream/take   [n src]      (iter/take n src))
(defn stream/reduce [f init src] (iter/reduce f init src))

(defn stream/with-retry [max-tries delay-ms io-fn arg1]
  (loop [attempt 1u32]
    (match (io-fn arg1)
      (ok v)  (ok v)
      (err e) (if (< attempt max-tries)
                (do (sys.time/sleep delay-ms)
                    (recur (+ attempt 1u32)))
                (err e)))))

(defn stream/tee [side-stream src]
  (stream/map (fn [chunk]
                (io/write-buf? side-stream chunk)
                chunk)
              src))

(defn stream/sink [dst-stream src]
  (stream/reduce (fn [_ chunk]
                   (io/write-buf? dst-stream chunk)
                   :ok)
                 :ok
                 src))

(defn stream/splice [src dst max-bytes]
  (let [zc (sys.io/splice src dst max-bytes)]
    (if (= zc nil)
      (stream/sink dst (stream/chunks src 4096u64))
      (ok zc))))
"""

private let demoProgramLisp = """
(println "======================================================================")
(println " PRISTINE (Swift 6.4 Native ARC) — Declarative LISP & Async Stream Reactor")
(println "======================================================================")

;; 1. Signed & Unsigned Primitives + Zero-Copy ByteBuf Views
(def sum-u8 (+ 200u8 100u8)) ;; Constant-folded wrap -> 44u8
(def raw-bytes (str->u8 "HEADER:PRISTINE-SWIFT-ZERO-COPY"))
(def payload-view (u8-view raw-bytes 7u64 22u64))
(def crc (c.crypto/crc32 payload-view))
(println "[1] Unsigned 200u8+100u8 =" sum-u8 "| View:" payload-view
         "(" (u8->str payload-view) ") | crc32 =" crc)

;; 2. Dynamic C Shared Library FFI (`def-c-lib` via dlopen/dlsym)
(def-c-lib cstd nil
  [strlen :i32 [:cstr] "strlen"])
(println "[2] Dynamic C FFI (cstd/strlen \\"swift64-ffi\\") =" (cstd/strlen "swift64-ffi"))

;; 3. C-ABI `def-struct`, Multi-`?` Error Preservation Across `with` & `:on-err`
(def-struct PacketHeader
  [magic   :u32]
  [flags   :u16]
  [payload :u64])

(def hdr (PacketHeader 0xCAFEBABEu32 7u16 9876543210u64))
(println "[3] Struct:" hdr "| sizeof =" (struct/sizeof hdr) "| raw ptr =" (struct/ptr hdr))

(defn step-ok  [x] (ok (+ x 10)))
(defn step-bad [_] (err :second-step-failed "multi-try error preserved across with"))

(defn multi-try-with-cleanup []
  (with [m (io/open? "mem://scratch" #{:read :write})]
    (let [a (step-ok? 5)
          b (step-bad? a)]
      (ok b)))
  (:on-err [e]
   e))
(println "    Multi-`?` + `with` + `:on-err` result =" (multi-try-with-cleanup))

;; 4. Native Swift ARC Zeroing Weak References & Cycle-Free Named Recursive Lambda
(def w-ref
  (let [ephemeral {:secret 99}]
    (weak ephemeral)))
(def countdown
  (fn self-fn [n acc]
    (if (= n 0)
      acc
      (self-fn (- n 1) (+ acc n)))))
(println "[4] Native Swift Weak Ref after scope exit ->" w-ref "| deref =" (deref w-ref)
         "| OP_SELF lambda =" (countdown 10 0))

;; 5. Declarative Graph `query` & Hygienic ER Macro (`def-syntax`)
(def-syntax unless (fn [form rename compare]
  (let [cond-expr (get form 1)
        body-expr (get form 2)
        if-sym    (rename 'if)]
    `(~if-sym ~cond-expr nil ~body-expr))))

(def net-graph
  #graph{:edge-1 [[:core-1 2u64] [:core-2 7u64]]
         :core-1 [[:db-1   4u64] [:core-2 1u64]]
         :core-2 [[:db-1   2u64]]})

(println "[5] Declarative Graph Query (:shortest-path) ->"
         (query net-graph :shortest-path [:edge-1 :db-1]))
(println "    Hygienic ER Macro `unless` ->" (unless false :executed-cleanly))

;; 6. Declarative `def-service` Handling Concurrent TCP Clients + Disk File WAL
(def wal-path "/tmp/pristine_swift_wal.bin")
(def wal-uri  (str "file://" wal-path))

(def-service echo-wal-svc
  :listen "tcp://127.0.0.1:0"
  :accept-limit 2u64
  :handler (fn [conn]
             (with [wal (io/open? wal-uri #{:write :create :append})]
               (~> (stream/chunks conn 32u64)
                   (stream/tee wal)
                   (stream/sink conn)))))

(def svc-port (get echo-wal-svc :port))
(def svc-uri  (str "tcp://127.0.0.1:" (to-str svc-port)))

(with [init-wal (io/open? wal-uri #{:write :create :truncate})]
  :truncated)

(spawn (fn []
  (with [c1 (stream/with-retry 5u32 2u64 (fn [u] (io/open u #{:read :write})) svc-uri)]
    (io/write-buf? c1 (str->u8 "[Client-1]"))
    (let [ebuf (u8-array 32u64)]
      (sys.io/read? c1 ebuf 0u64 32u64)))))

(spawn (fn []
  (with [c2 (stream/with-retry 5u32 2u64 (fn [u] (io/open u #{:read :write})) svc-uri)]
    (io/write-buf? c2 (str->u8 "[Client-2]"))
    (let [ebuf (u8-array 32u64)]
      (sys.io/read? c2 ebuf 0u64 32u64)))))

(sys.time/sleep 15u64)
(with [disk-in (io/open? wal-uri #{:read})]
  (let [rbuf (u8-array 128u64)
        n    (sys.io/read? disk-in rbuf 0u64 128u64)
        txt  (u8->str rbuf n)]
    (println "[6] Concurrent `def-service` -> Disk WAL (" n "bytes):" txt)))

;; 7. Tight Numeric Loop Throughput Benchmark (O(1) Globals + Unboxed Int64)
(defn fib-iter [n]
  (loop [i 0 a 0 b 1]
    (if (= i n)
      a
      (recur (+ i 1) b (+ a b)))))

(def t0 (sys.time/now-ms))
(def bench-acc
  (loop [k 0 acc 0]
    (if (= k 20000)
      acc
      (recur (+ k 1) (+ acc (fib-iter 30))))))
(def t1 (sys.time/now-ms))
(println "[7] 20,000x fib(30) =" bench-acc "in" (- t1 t0) "ms")
(ok :all-swift64-pure-arc-tests-passed)
"""

/// Process entry point used by the thin `PristineCLI` executable target.
/// Kept inside PristineCore so the CLI can call internal VM/format/reader helpers
/// without widening the module's public surface.
private struct CLIOptions {
    var args: [String]
    var strictErrors: Bool
    var safeSetting: Bool?
    var gcStats: Bool
    var requireRevocation: Bool
    var policyBuilder: SecurityPolicyBuilder
}

private func parseCLI(_ rawArgs: [String]) -> CLIOptions { // scan:allow function-length, complexity option switch; one arm per flag
    var args: [String] = []
    args.reserveCapacity(rawArgs.count)
    var strictErrors = false
    var safeSetting: Bool? = nil
    var gcStats = false
    var requireRevocation = false
    var policyBuilder = SecurityPolicyBuilder()
    var i = 1

    func requireValue(_ flag: String) -> String {
        guard i + 1 < rawArgs.count else {
            fputsStderr("pristine: \(flag) requires a value\n")
            exit(2)
        }
        let value = rawArgs[i + 1]
        i += 2
        return value
    }

    while i < rawArgs.count {
        switch rawArgs[i] {
        case "-h", "--help":
            printUsage()
            exit(0)
        case "--version":
            print("pristine 0.5.0 (Swift 6 register VM)")
            exit(0)
        case "--strict-errors":
            strictErrors = true
            i += 1
        case "--no-strict-errors":
            strictErrors = false
            i += 1
        case "--gc-stats":
            gcStats = true
            i += 1
        case "--require-revocation":
            requireRevocation = true
            i += 1
        case "--safe":
            safeSetting = true
            i += 1
        case "--trusted":
            safeSetting = false
            i += 1
        case "--allow-ffi":
            policyBuilder.allowFFI = true
            i += 1
        case "--allow-read":
            policyBuilder.addReadRoot(requireValue("--allow-read"))
        case "--allow-write":
            policyBuilder.addWriteRoot(requireValue("--allow-write"))
        case "--allow-host":
            policyBuilder.addHost(requireValue("--allow-host"))
        case "--allow-bind":
            policyBuilder.addBind(requireValue("--allow-bind"))
        case "--":
            if i + 1 < rawArgs.count { args.append(contentsOf: rawArgs[(i + 1)...]) }
            i = rawArgs.count
        default:
            args.append(rawArgs[i])
            i += 1
        }
    }
    return CLIOptions(args: args, strictErrors: strictErrors,
                      safeSetting: safeSetting, gcStats: gcStats,
                      requireRevocation: requireRevocation,
                      policyBuilder: policyBuilder)
}

private func runREPL(_ vm: VM) {
    print("PRISTINE (Swift 6.4 Native ARC) Interactive REPL (Ctrl-D to exit)")
    var buffer = ""
    while true {
        print(buffer.isEmpty ? "pristine> " : "... ", terminator: "")
        fflush(nil)
        guard let line = readLine(strippingNewline: false) else {
            if !buffer.isEmpty {
                print(vm.formatVal(vm.evalSource(buffer)))
            }
            print("")
            return
        }
        var blank = true
        for scalar in line.unicodeScalars { // scan:allow DOD06 REPL blank-line check scans Unicode scalars; not a hot path
            if scalar != " " && scalar != "\t" && scalar != "\n" && scalar != "\r" {
                blank = false
                break
            }
        }
        if buffer.isEmpty && blank { continue }
        buffer += line
        let res = vm.evalSource(buffer)
        if isIncompleteSourceError(res) { continue }
        print(vm.formatVal(res))
        buffer = ""
    }
}

private func readProgram(path: String) -> String {
    guard let fp = fopen(path, "rb") else {
        perror("fopen")
        exit(1)
    }
    var st = stat()
    if fstat(fileno(fp), &st) == 0 && (UInt32(st.st_mode) & 0o170000) == 0o040000 {
        fputsStderr("fopen: is a directory\n")
        fclose(fp)
        exit(1)
    }
    fseek(fp, 0, SEEK_END)
    let sz = ftell(fp)
    guard sz >= 0 else {
        perror("ftell")
        fclose(fp)
        exit(1)
    }
    fseek(fp, 0, SEEK_SET)
    var buf = [UInt8](repeating: 0, count: max(0, sz))
    let rd = buf.withUnsafeMutableBytes { raw in
        fread(raw.baseAddress, 1, sz, fp)
    }
    if rd < sz && ferror(fp) != 0 {
        perror("fread")
        fclose(fp)
        exit(1)
    }
    fclose(fp)
    guard let text = String(bytes: buf.prefix(rd), encoding: .utf8) else {
        fputsStderr("pristine: source is not valid UTF-8\n")
        exit(1)
    }
    return text
}

public func pristineMain() { // scan:allow function-length CLI entry point; setup is explicit
    let reactor = Reactor()
    let vm = VM(reactor: reactor)

    vm.suppressGlobalTracking = true
    let stdRes = vm.evalSource(coreStdlibLisp)
    vm.suppressGlobalTracking = false
    if stdRes.isErr {
        // PORTABILITY: Glibc exposes stderr as a mutable global var that
        // Swift 6 strict concurrency rejects; write(2) is equivalent.
        #if canImport(Darwin)
        fputs("Failed to initialize core stdlib: \(vm.formatVal(stdRes))\n", stderr)
        #else
        let msg = "Failed to initialize core stdlib: \(vm.formatVal(stdRes))\n"
        _ = msg.withCString { write(2, $0, strlen($0)) }
        #endif
        exit(1)
    }
    // Stdlib loading is not part of the user program's error budget.
    vm.errorCount = 0

    let options = parseCLI(CommandLine.arguments)
    var policyBuilder = options.policyBuilder
    if !policyBuilder.errors.isEmpty {
        for message in policyBuilder.errors {
            fputsStderr("pristine: \(message)\n")
        }
        exit(2)
    }

    vm.requireRevocation = options.requireRevocation
    let args = options.args
    let strictErrors = options.strictErrors
    // Scripts and -e expressions default to the safe policy; the built-in
    // demo and the interactive REPL are trusted because they are not
    // untrusted input. `--safe`/`--trusted` override either default.
    let isDemo = args.isEmpty
    let isRepl = args.first == "--repl"
    let useSafe = options.safeSetting ?? (!isDemo && !isRepl)
    policyBuilder.safe = useSafe
    vm.policy = policyBuilder.build()

    if isRepl {
        runREPL(vm)
        if options.gcStats { vm.printGCStats() }
        return
    }

    func finish(_ res: Val, printExitResult: Bool) {
        if printExitResult {
            print("Exit Result: \(vm.formatVal(res))")
        } else {
            print(vm.formatVal(res))
        }
        if options.gcStats { vm.printGCStats() }
        if res.isErr { exit(1) }
        if strictErrors && vm.errorCount > 0 {
            let msg = "pristine: --strict-errors: \(vm.errorCount) error value(s) observed\n"
            #if canImport(Darwin)
            fputs(msg, stderr)
            #else
            _ = msg.withCString { write(2, $0, strlen($0)) }
            #endif
            exit(1)
        }
        exit(0)
    }

    if args.count >= 2 && args[0] == "-e" {
        finish(vm.evalSource(args[1]), printExitResult: false)
    }

    let program = args.first.map { readProgram(path: $0) } ?? demoProgramLisp
    finish(vm.evalSource(program), printExitResult: true)
}

private func isIncompleteSourceError(_ value: Val) -> Bool {
    guard let err = value.obj as? ErrObj else { return false }
    let message = err.message
    return message.contains("unclosed delimiter before EOF") ||
        message.contains("unexpected EOF after") ||
        message.contains("invalid dispatch literal body") ||
        message.contains("unterminated string literal")
}

private func printUsage() {
    print("""
    pristine — Swift 6 register-VM Lisp

    Usage:
      pristine [options] [file.lisp]
      pristine -e '(+ 1 2)'
      pristine --repl

    Options:
      -e EXPR            evaluate one expression and print the result
      --repl             interactive read-eval-print loop
      --strict-errors    exit nonzero if any error value was created
      --no-strict-errors final-result-only error status (default)
      --gc-stats         print ARC cycle-collector statistics to stderr
      --require-revocation
                         TLS clients require OCSP/CRL revocation data; server
                         client-cert verification requires a CRL
      --safe             deny FFI/raw pointers and require allowlists
      --trusted          disable the safe policy (scripts default to safe)
      --allow-read DIR   allow reading files under DIR (repeatable)
      --allow-write DIR  allow writing files under DIR (repeatable)
      --allow-host SPEC  allow tls/tcp connects to host[:port] (repeatable)
      --allow-bind SPEC  allow listening on host:port (repeatable)
      --allow-ffi        allow def-c-lib under --safe
      --version          print version
      -h, --help         this help

    With no file or -e, the built-in demo/verification suite runs.
    """)
}
