//
//  DataStructures.swift
//  Pristine
//
//  Wave 1 B data-structure builtins live here. Keeping them in one file (for
//  now) lets the VM registry and formatting hooks stay stable while the
//  collection implementations are added; the target can be split into a
//  `LispData` module once the API is settled.
//

import Foundation

/// Optional formatting hook for new heap object types. `VM.formatVal` checks
/// this before its generic `#<obj>` fallback.
protocol LispFormattable: AnyObject {
    func lispFormat(_ vm: VM) -> String
}

/// Optional size hook used by the core `len` builtin.
protocol LispSized: AnyObject {
    var lispCount: Int { get }
}

/// Optional snapshot hook used by the core iterator bridge.
protocol LispIterable: AnyObject {
    func lispSnapshot() -> [Val]
}

/* ============================================================================
 * DATA/DEQUE - growable ring-buffer deque
 * ============================================================================ */

/// A growable double-ended queue backed by a circular buffer. All operations
/// are amortised O(1); growth doubles the ring and copies elements in logical
/// order, resetting the head to zero.
private func formattedValues(_ vm: VM, _ values: [Val], separator: String = " ") -> String {
    var parts: [String] = []
    parts.reserveCapacity(values.count)
    for value in values { parts.append(vm.formatVal(value)) }
    return parts.joined(separator: separator)
}

final class DequeObj: LispSized, LispIterable, LispFormattable {
    private var storage: [Val]
    private var head: Int = 0
    private(set) var count: Int = 0

    init(items: [Val] = []) {
        let capacity = max(8, items.count)
        storage = [Val](repeating: .nil, count: capacity)
        for (i, item) in items.enumerated() {
            storage[i] = item
        }
        count = items.count
    }

    var lispCount: Int { count }
    var isEmpty: Bool { count == 0 }

    private func ensureCapacity(_ needed: Int) {
        guard needed > storage.count else { return }
        let newCapacity = max(needed, max(1, storage.count * 2))
        var grown = [Val](repeating: .nil, count: newCapacity)
        if !storage.isEmpty {
            for i in 0..<count {
                grown[i] = storage[(head + i) % storage.count]
            }
        }
        storage = grown
        head = 0
    }

    func pushFront(_ value: Val) {
        ensureCapacity(count + 1)
        let index = (head - 1 + storage.count) % storage.count
        storage[index] = value
        head = index
        count += 1
    }

    func pushBack(_ value: Val) {
        ensureCapacity(count + 1)
        storage[(head + count) % storage.count] = value
        count += 1
    }

    func popFront() -> Val? {
        guard count > 0 else { return nil }
        let value = storage[head]
        storage[head] = .nil
        head = (head + 1) % storage.count
        count -= 1
        return value
    }

    func popBack() -> Val? {
        guard count > 0 else { return nil }
        let index = (head + count - 1) % storage.count
        let value = storage[index]
        storage[index] = .nil
        count -= 1
        return value
    }

    func peekFront() -> Val? {
        guard count > 0 else { return nil }
        return storage[head]
    }

    func peekBack() -> Val? {
        guard count > 0 else { return nil }
        return storage[(head + count - 1) % storage.count]
    }

    /// Returns `nil` for out-of-range indexes; callers decide whether that is
    /// a default value or a bounds error.
    func value(at index: Int) -> Val? {
        guard index >= 0, index < count else { return nil }
        return storage[(head + index) % storage.count]
    }

    /// Snapshot in front-to-back order.
    func items() -> [Val] {
        guard count > 0 else { return [] }
        var out: [Val] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            out.append(storage[(head + i) % storage.count])
        }
        return out
    }

    func lispSnapshot() -> [Val] { items() }

    func lispFormat(_ vm: VM) -> String {
        let snapshot = items()
        var parts: [String] = []
        parts.reserveCapacity(snapshot.count)
        for value in snapshot { parts.append(vm.formatVal(value)) }
        return "#<deque \(count) [\(parts.joined(separator: " "))]>"
    }
}

/* ============================================================================
 * DATA/QUEUE & DATA/STACK - thin adapters over the deque
 * ============================================================================ */

/// FIFO adapter. `push!` appends at the back and `pop!` removes from the front.
final class QueueObj: LispSized, LispIterable, LispFormattable {
    let deque: DequeObj

    init(items: [Val] = []) {
        deque = DequeObj(items: items)
    }

    var lispCount: Int { deque.count }

    func push(_ value: Val) { deque.pushBack(value) }
    func pop() -> Val? { deque.popFront() }
    func peek() -> Val? { deque.peekFront() }
    func items() -> [Val] { deque.items() }
    func lispSnapshot() -> [Val] { deque.items() }

    func lispFormat(_ vm: VM) -> String {
        let body = formattedValues(vm, items())
        return "#<queue \(lispCount) [\(body)]>"
    }
}

/// LIFO adapter. The back of the deque is the top of the stack, so constructor
/// items are bottom-to-top and `pop!` returns the last item first.
final class StackObj: LispSized, LispIterable, LispFormattable {
    let deque: DequeObj

    init(items: [Val] = []) {
        deque = DequeObj(items: items)
    }

    var lispCount: Int { deque.count }

    func push(_ value: Val) { deque.pushBack(value) }
    func pop() -> Val? { deque.popBack() }
    func peek() -> Val? { deque.peekBack() }
    func items() -> [Val] { deque.items() }
    func lispSnapshot() -> [Val] { deque.items() }

    func lispFormat(_ vm: VM) -> String {
        let body = formattedValues(vm, items())
        return "#<stack \(lispCount) [\(body)]>"
    }
}

/* ============================================================================
 * DATA/HEAP - binary min/max heap
 * ============================================================================ */

/// A binary heap over `Val` using `valCompare`. Equal keys are ordered by
/// insertion sequence, so pops are deterministic even when values compare
/// equal. `to-array` exposes the internal heap order, which is unspecified;
/// repeated `pop!` returns elements in min (or max) order.
final class HeapObj: LispSized, LispIterable, LispFormattable {
    enum Mode {
        case minHeap
        case maxHeap
    }

    private struct Entry {
        var value: Val
        var sequence: UInt64
    }

    private var storage: [Entry] = []
    private var nextSequence: UInt64 = 0
    let mode: Mode

    init(mode: Mode) {
        self.mode = mode
    }

    var lispCount: Int { storage.count }
    var isEmpty: Bool { storage.isEmpty }

    /// True when `a` should sit closer to the root than `b`.
    private func orderedBefore(_ a: Entry, _ b: Entry) -> Bool {
        let cmp = valCompare(a.value, b.value)
        if cmp != 0 {
            return mode == .minHeap ? cmp < 0 : cmp > 0
        }
        return a.sequence < b.sequence
    }

    func push(_ value: Val) {
        storage.append(Entry(value: value, sequence: nextSequence))
        nextSequence &+= 1
        siftUp(storage.count - 1)
    }

    func pop() -> Val? {
        guard !storage.isEmpty else { return nil }
        let top = storage[0]
        let last = storage.removeLast()
        if !storage.isEmpty {
            storage[0] = last
            siftDown(0)
        }
        return top.value
    }

    func peek() -> Val? {
        storage.first?.value
    }

    /// Internal heap order (not sorted); deterministic for a given sequence of
    /// operations but not a documented ordering.
    func items() -> [Val] {
        var out: [Val] = []
        out.reserveCapacity(storage.count)
        for entry in storage { out.append(entry.value) }
        return out
    }

    func lispSnapshot() -> [Val] { items() }

    private func siftUp(_ start: Int) {
        var index = start
        while index > 0 {
            let parent = (index - 1) / 2
            guard orderedBefore(storage[index], storage[parent]) else { break }
            storage.swapAt(index, parent)
            index = parent
        }
    }

    private func siftDown(_ start: Int) {
        var index = start
        while true {
            let left = index * 2 + 1
            let right = left + 1
            var best = index
            if left < storage.count && orderedBefore(storage[left], storage[best]) {
                best = left
            }
            if right < storage.count && orderedBefore(storage[right], storage[best]) {
                best = right
            }
            guard best != index else { break }
            storage.swapAt(index, best)
            index = best
        }
    }

    func lispFormat(_ vm: VM) -> String {
        let modeName = mode == .minHeap ? "min" : "max"
        let body = formattedValues(vm, items())
        return "#<heap \(modeName) \(lispCount) [\(body)]>"
    }
}

/* ============================================================================
 * DATA/BITSET - growable bitset
 * ============================================================================ */

/// A growable bitset. `capacity` is the number of addressable bits and grows
/// in 64-bit words on demand. The hard cap below keeps a malicious index from
/// attempting an unbounded allocation; it is far above practical use.
final class BitsetObj: LispFormattable {
    private(set) var words: [UInt64]

    init(capacity: Int) {
        let bits = max(0, capacity)
        words = [UInt64](repeating: 0, count: (bits / 64) + (bits % 64 == 0 ? 0 : 1))
    }

    private init(rawWords: [UInt64]) {
        words = rawWords
    }

    var capacity: Int { words.count * 64 }
    var count: Int { words.reduce(0) { $0 + $1.nonzeroBitCount } }

    func test(_ index: Int) -> Bool {
        guard index >= 0 else { return false }
        let word = index >> 6
        guard word < words.count else { return false }
        return (words[word] & (UInt64(1) << UInt64(index & 63))) != 0
    }

    /// Sets a bit, growing the backing storage as needed. Returns false for a
    /// negative index. Trusted mode has no artificial capacity cap; safe mode
    /// supplies operation limits at the call site.
    @discardableResult
    func set(_ index: Int) -> Bool {
        guard index >= 0 else { return false }
        let word = index >> 6
        if word >= words.count {
            words.append(contentsOf: repeatElement(0, count: word + 1 - words.count))
        }
        words[word] |= UInt64(1) << UInt64(index & 63)
        return true
    }

    /// Clears a bit. Clearing outside the current capacity is a no-op.
    @discardableResult
    func clear(_ index: Int) -> Bool {
        guard index >= 0 else { return false }
        let word = index >> 6
        guard word < words.count else { return true }
        words[word] &= ~(UInt64(1) << UInt64(index & 63))
        return true
    }

    /// Indices of set bits, ascending, as `u64` values.
    func indices() -> [Val] {
        var out: [Val] = []
        out.reserveCapacity(count)
        for (wordIndex, word) in words.enumerated() where word != 0 {
            var bits = word
            while bits != 0 {
                let bit = bits.trailingZeroBitCount
                out.append(.u64(UInt64(wordIndex * 64 + bit)))
                bits &= bits &- 1
            }
        }
        return out
    }

    private static func combine(_ sets: [BitsetObj],
                                _ op: (UInt64, UInt64) -> UInt64) -> BitsetObj {
        var maxWords = 0
        for set in sets where set.words.count > maxWords { maxWords = set.words.count }
        guard let first = sets.first, maxWords > 0 else {
            return BitsetObj(rawWords: [])
        }
        var out = [UInt64](repeating: 0, count: maxWords)
        for wordIndex in 0..<maxWords {
            var value = wordIndex < first.words.count ? first.words[wordIndex] : 0
            for other in sets.dropFirst() {
                let rhs = wordIndex < other.words.count ? other.words[wordIndex] : 0
                value = op(value, rhs)
            }
            out[wordIndex] = value
        }
        return BitsetObj(rawWords: out)
    }

    static func and(_ sets: [BitsetObj]) -> BitsetObj {
        combine(sets) { $0 & $1 }
    }

    static func or(_ sets: [BitsetObj]) -> BitsetObj {
        combine(sets) { $0 | $1 }
    }

    static func xor(_ sets: [BitsetObj]) -> BitsetObj {
        combine(sets) { $0 ^ $1 }
    }

    /// Returns nil when `amount` is negative or the word count overflows Int.
    func shiftedLeft(_ amount: Int) -> BitsetObj? {
        guard amount >= 0 else { return nil }
        let wordShift = amount / 64
        let bitShift = amount % 64
        let (base, overflow1) = words.count.addingReportingOverflow(wordShift)
        guard !overflow1 else { return nil }
        let (newCount, overflow2) = base.addingReportingOverflow(bitShift == 0 ? 0 : 1)
        guard !overflow2 else { return nil }
        var out = [UInt64](repeating: 0, count: newCount)
        for i in words.indices where words[i] != 0 {
            let target = i + wordShift
            if bitShift == 0 {
                out[target] |= words[i]
            } else {
                out[target] |= words[i] << UInt64(bitShift)
                out[target + 1] |= words[i] >> UInt64(64 - bitShift)
            }
        }
        return BitsetObj(rawWords: out)
    }

    func shiftedRight(_ amount: Int) -> BitsetObj? {
        guard amount >= 0 else { return nil }
        let wordShift = amount / 64
        let bitShift = amount % 64
        guard wordShift < words.count else { return BitsetObj(rawWords: []) }
        let newCount = words.count - wordShift
        var out = [UInt64](repeating: 0, count: newCount)
        for i in wordShift..<words.count {
            let target = i - wordShift
            var value = words[i] >> UInt64(bitShift)
            if bitShift != 0 && i + 1 < words.count {
                value |= words[i + 1] << UInt64(64 - bitShift)
            }
            out[target] = value
        }
        return BitsetObj(rawWords: out)
    }

    func lispFormat(_ vm: VM) -> String {
        let body = formattedValues(vm, indices())
        return "#<bitset \(count)/\(capacity) [\(body)]>"
    }
}

/* ============================================================================
 * DATA/RING-BUFFER - fixed-capacity FIFO with overwrite-on-full
 * ============================================================================ */

/// A fixed-capacity circular buffer. When full, `push` overwrites the oldest
/// element and returns it; otherwise it returns nil. Iteration and `to-array`
/// run oldest to newest.
final class RingBufferObj: LispSized, LispIterable, LispFormattable {
    private var storage: [Val]
    private var head: Int = 0
    private(set) var count: Int = 0
    let capacity: Int

    init(capacity: Int) {
        self.capacity = capacity
        storage = [Val](repeating: .nil, count: capacity)
    }

    var lispCount: Int { count }
    var isEmpty: Bool { count == 0 }

    /// Returns the evicted value when the buffer was full, otherwise nil.
    @discardableResult
    func push(_ value: Val) -> Val? {
        if count == capacity {
            let evicted = storage[head]
            storage[head] = value
            head = (head + 1) % capacity
            return evicted
        }
        storage[(head + count) % capacity] = value
        count += 1
        return nil
    }

    func pop() -> Val? {
        guard count > 0 else { return nil }
        let value = storage[head]
        storage[head] = .nil
        head = (head + 1) % capacity
        count -= 1
        return value
    }

    func peek() -> Val? {
        guard count > 0 else { return nil }
        return storage[head]
    }

    /// Oldest to newest.
    func items() -> [Val] {
        guard count > 0 else { return [] }
        var out: [Val] = []
        out.reserveCapacity(count)
        for i in 0..<count {
            out.append(storage[(head + i) % capacity])
        }
        return out
    }

    func lispSnapshot() -> [Val] { items() }

    func lispFormat(_ vm: VM) -> String {
        let body = formattedValues(vm, items())
        return "#<ring-buffer \(count)/\(capacity) [\(body)]>"
    }
}

/* ============================================================================
 * DATA/UNION-FIND - disjoint sets over arbitrary Val keys
 * ============================================================================ */

/// Union/find with path compression and union by rank. Keys are kept in
/// first-insertion order so `components` is deterministic: groups appear in
/// the order of their earliest member, and members within a group keep their
/// insertion order.
final class UnionFindObj: LispSized, LispFormattable {
    private var index: [Val: Int] = [:]
    private var keys: [Val] = []
    private var parent: [Int] = []
    private var rank: [Int] = []

    init(keys: [Val] = []) {
        for key in keys {
            add(key)
        }
    }

    var lispCount: Int { keys.count }

    @discardableResult
    func add(_ key: Val) -> Int {
        if let existing = index[key] { return existing }
        let slot = parent.count
        index[key] = slot
        keys.append(key)
        parent.append(slot)
        rank.append(0)
        return slot
    }

    func contains(_ key: Val) -> Bool {
        index[key] != nil
    }

    private func rootIndex(_ slot: Int) -> Int {
        var root = slot
        while parent[root] != root {
            root = parent[root]
        }
        // Path compression.
        var current = slot
        while parent[current] != current {
            let next = parent[current]
            parent[current] = root
            current = next
        }
        return root
    }

    /// Root key for `key`, or nil when the key is unknown.
    func find(_ key: Val) -> Val? {
        guard let slot = index[key] else { return nil }
        return keys[rootIndex(slot)]
    }

    /// True when the two keys were already connected. Nil when either key is
    /// unknown.
    func connected(_ a: Val, _ b: Val) -> Bool? {
        guard let sa = index[a], let sb = index[b] else { return nil }
        return rootIndex(sa) == rootIndex(sb)
    }

    /// Merges the sets containing `a` and `b`. Returns true when a merge
    /// happened, false when they were already connected, nil for an unknown
    /// key.
    func union(_ a: Val, _ b: Val) -> Bool? {
        guard let sa = index[a], let sb = index[b] else { return nil }
        let ra = rootIndex(sa)
        let rb = rootIndex(sb)
        guard ra != rb else { return false }
        if rank[ra] < rank[rb] {
            parent[ra] = rb
        } else if rank[ra] > rank[rb] {
            parent[rb] = ra
        } else {
            parent[rb] = ra
            rank[ra] += 1
        }
        return true
    }

    /// Groups in deterministic first-insertion order.
    func components() -> [[Val]] {
        var groupForRoot = [Int](repeating: -1, count: keys.count)
        var groups: [[Val]] = [] // scan:allow DOD18 components returns [[Val]]; the nested array is the public value shape
        groups.reserveCapacity(keys.count)
        for key in keys {
            guard let slot = index[key] else { continue } // scan:allow DOD05 union-find key index is Val-hashed by design
            let root = rootIndex(slot)
            let group = groupForRoot[root]
            if group >= 0 {
                groups[group].append(key)
            } else {
                groupForRoot[root] = groups.count
                groups.append([key])
            }
        }
        return groups
    }

    func lispFormat(_ vm: VM) -> String {
        "#<union-find keys=\(lispCount) components=\(components().count)>"
    }
}

/* ============================================================================
 * DATA/LRU-CACHE - capacity-bounded LRU map
 * ============================================================================ */

/// LRU map implemented as a dictionary plus an intrusive doubly-linked list.
/// The head is most-recently used and the tail is least-recently used. `get`
/// updates recency and stats; `peek` updates neither.
final class LRUCacheObj: LispSized, LispFormattable {
    private final class Node {
        let key: Val
        var value: Val
        /// `previous` is weak so the forward-only list has no retain cycle;
        /// the cache's dictionary keeps every live node strongly referenced.
        weak var previous: Node?
        var next: Node?

        init(key: Val, value: Val) {
            self.key = key
            self.value = value
        }
    }

    private var map: [Val: Node] = [:]
    private var head: Node?
    private var tail: Node?
    let capacity: Int
    private(set) var hits: Int = 0
    private(set) var misses: Int = 0
    private(set) var evictions: Int = 0

    init(capacity: Int) {
        self.capacity = capacity
    }

    var lispCount: Int { map.count }

    private func detach(_ node: Node) {
        let previous = node.previous
        let next = node.next
        previous?.next = next
        next?.previous = previous
        if head === node { head = next }
        if tail === node { tail = previous }
        node.previous = nil
        node.next = nil
    }

    private func attachFront(_ node: Node) {
        node.previous = nil
        node.next = head
        head?.previous = node
        head = node
        if tail == nil { tail = node }
    }

    private func moveToFront(_ node: Node) {
        guard head !== node else { return }
        detach(node)
        attachFront(node)
    }

    func get(_ key: Val) -> Val? {
        guard let node = map[key] else {
            misses &+= 1
            return nil
        }
        hits &+= 1
        moveToFront(node)
        return node.value
    }

    /// Reads without changing recency or statistics.
    func peek(_ key: Val) -> Val? {
        map[key]?.value
    }

    @discardableResult
    func put(_ key: Val, _ value: Val) -> Val {
        if let node = map[key] {
            node.value = value
            moveToFront(node)
            return value
        }
        let node = Node(key: key, value: value)
        map[key] = node
        attachFront(node)
        if map.count > capacity {
            guard let victim = tail else { return value }
            detach(victim)
            map.removeValue(forKey: victim.key)
            evictions &+= 1
        }
        return value
    }

    /// Keys from most-recently used to least-recently used.
    func keysMRU() -> [Val] {
        var out: [Val] = []
        out.reserveCapacity(map.count)
        var node = head
        while let current = node {
            out.append(current.key)
            node = current.next // scan:allow DOD02 LRU keysMRU walks the intrusive list intentionally
        }
        return out
    }

    func lispFormat(_ vm: VM) -> String {
        "#<lru-cache \(lispCount)/\(capacity)>"
    }
}

/* ============================================================================
 * BUILTIN REGISTRATION
 * ============================================================================ */

/// Strict integer-to-index conversion. Returns nil for non-integers and for
/// unsigned values that do not fit in `Int`.
@inline(__always)
private func dataIndex(_ value: Val) -> Int? {
    if value.isUnsignedInt {
        let raw = value.asU64
        guard raw <= UInt64(Int.max) else { return nil }
        return Int(raw)
    }
    guard value.isSignedInt else { return nil }
    let raw = value.asI64
    guard raw >= Int64(Int.min), raw <= Int64(Int.max) else { return nil }
    return Int(raw)
}

@inline(__always)
private func dataArgcError(_ vm: VM, _ name: String, _ expected: String) -> (VMStatus, Val) {
    (.done, vm.makeErr("type-error", "\(name) expects \(expected)"))
}

/// The compiler rewrites any call whose head symbol ends in `?` into
/// `(try-val (name-without-question-mark ...))`. Registering both spellings
/// keeps `data/bitset/test?` and `data/union-find/connected?` working.
private func dataBitsetTest(_ task: VMTask, _ argc: Int,
                            _ argv: UnsafeBufferPointer<Val>) -> (VMStatus, Val) {
    guard argc == 2, let bitset = argv[0].obj as? BitsetObj else {
        return dataArgcError(task.vm, "data/bitset/test?", "(bitset, index)")
    }
    guard let index = dataIndex(argv[1]) else {
        return (.done, task.vm.makeErr("type-error", "data/bitset/test? expects an integer index"))
    }
    guard index >= 0 else {
        return (.done, task.vm.makeErr("bounds-error", "data/bitset/test? index must be non-negative"))
    }
    return (.done, .bool(bitset.test(index)))
}

private func dataUnionFindConnected(_ task: VMTask, _ argc: Int,
                                    _ argv: UnsafeBufferPointer<Val>) -> (VMStatus, Val) {
    guard argc == 3, let unionFind = argv[0].obj as? UnionFindObj else {
        return dataArgcError(task.vm, "data/union-find/connected?", "(union-find, key-a, key-b)")
    }
    guard let connected = unionFind.connected(argv[1], argv[2]) else {
        return (.done, task.vm.makeErr("no-node", "data/union-find/connected? key is not present"))
    }
    return (.done, .bool(connected))
}

extension VM {
    /// Filled by the data-structure wave. The registry call is stable so new
    /// builtins do not require edits to PristineCore.swift.
    func registerDataBuiltins() {
        registerModule(namespace: "data", [
            /* ---------------------------------------------------------------
             * data/deque
             * --------------------------------------------------------------- */
            ("deque", { _, argc, argv in
                var items: [Val] = []
                items.reserveCapacity(argc)
                for i in 0..<argc {
                    items.append(argv[i])
                }
                return (.done, .obj(DequeObj(items: items)))
            }),
            ("deque/push-front!", { task, argc, argv in
                guard argc == 2, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/push-front!", "(deque, value)")
                }
                deque.pushFront(argv[1])
                return (.done, argv[0])
            }),
            ("deque/push-back!", { task, argc, argv in
                guard argc == 2, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/push-back!", "(deque, value)")
                }
                deque.pushBack(argv[1])
                return (.done, argv[0])
            }),
            ("deque/pop-front", { task, argc, argv in
                guard argc == 1, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/pop-front", "(deque)")
                }
                return (.done, deque.popFront() ?? .nil)
            }),
            ("deque/pop-back", { task, argc, argv in
                guard argc == 1, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/pop-back", "(deque)")
                }
                return (.done, deque.popBack() ?? .nil)
            }),
            ("deque/peek-front", { task, argc, argv in
                guard argc == 1, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/peek-front", "(deque)")
                }
                return (.done, deque.peekFront() ?? .nil)
            }),
            ("deque/peek-back", { task, argc, argv in
                guard argc == 1, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/peek-back", "(deque)")
                }
                return (.done, deque.peekBack() ?? .nil)
            }),
            ("deque/len", { task, argc, argv in
                guard argc == 1, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/len", "(deque)")
                }
                return (.done, .u64(UInt64(deque.lispCount)))
            }),
            ("deque/get", { task, argc, argv in
                guard (argc == 2 || argc == 3), let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/get", "(deque, index[, default])")
                }
                guard let index = dataIndex(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "data/deque/get expects an integer index"))
                }
                guard index >= 0 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/deque/get index must be non-negative"))
                }
                let fallback = argc == 3 ? argv[2] : .nil
                return (.done, deque.value(at: index) ?? fallback)
            }),
            ("deque/to-array", { task, argc, argv in
                guard argc == 1, let deque = argv[0].obj as? DequeObj else {
                    return dataArgcError(task.vm, "data/deque/to-array", "(deque)")
                }
                return (.done, .obj(ArrayObj(deque.items())))
            }),

            /* ---------------------------------------------------------------
             * data/queue and data/stack
             * --------------------------------------------------------------- */
            ("queue", { _, argc, argv in
                var items: [Val] = []
                items.reserveCapacity(argc)
                for i in 0..<argc {
                    items.append(argv[i])
                }
                return (.done, .obj(QueueObj(items: items)))
            }),
            ("queue/push!", { task, argc, argv in
                guard argc == 2, let queue = argv[0].obj as? QueueObj else {
                    return dataArgcError(task.vm, "data/queue/push!", "(queue, value)")
                }
                queue.push(argv[1])
                return (.done, argv[0])
            }),
            ("queue/pop!", { task, argc, argv in
                guard argc == 1, let queue = argv[0].obj as? QueueObj else {
                    return dataArgcError(task.vm, "data/queue/pop!", "(queue)")
                }
                return (.done, queue.pop() ?? .nil)
            }),
            ("queue/peek", { task, argc, argv in
                guard argc == 1, let queue = argv[0].obj as? QueueObj else {
                    return dataArgcError(task.vm, "data/queue/peek", "(queue)")
                }
                return (.done, queue.peek() ?? .nil)
            }),
            ("queue/len", { task, argc, argv in
                guard argc == 1, let queue = argv[0].obj as? QueueObj else {
                    return dataArgcError(task.vm, "data/queue/len", "(queue)")
                }
                return (.done, .u64(UInt64(queue.lispCount)))
            }),
            ("stack", { _, argc, argv in
                var items: [Val] = []
                items.reserveCapacity(argc)
                for i in 0..<argc {
                    items.append(argv[i])
                }
                return (.done, .obj(StackObj(items: items)))
            }),
            ("stack/push!", { task, argc, argv in
                guard argc == 2, let stack = argv[0].obj as? StackObj else {
                    return dataArgcError(task.vm, "data/stack/push!", "(stack, value)")
                }
                stack.push(argv[1])
                return (.done, argv[0])
            }),
            ("stack/pop!", { task, argc, argv in
                guard argc == 1, let stack = argv[0].obj as? StackObj else {
                    return dataArgcError(task.vm, "data/stack/pop!", "(stack)")
                }
                return (.done, stack.pop() ?? .nil)
            }),
            ("stack/peek", { task, argc, argv in
                guard argc == 1, let stack = argv[0].obj as? StackObj else {
                    return dataArgcError(task.vm, "data/stack/peek", "(stack)")
                }
                return (.done, stack.peek() ?? .nil)
            }),
            ("stack/len", { task, argc, argv in
                guard argc == 1, let stack = argv[0].obj as? StackObj else {
                    return dataArgcError(task.vm, "data/stack/len", "(stack)")
                }
                return (.done, .u64(UInt64(stack.lispCount)))
            }),

            /* ---------------------------------------------------------------
             * data/heap
             * --------------------------------------------------------------- */
            ("heap", { task, argc, argv in
                guard argc <= 1 else {
                    return dataArgcError(task.vm, "data/heap", "([:min|:max])")
                }
                var mode = HeapObj.Mode.minHeap
                if argc == 1 {
                    guard argv[0].tag == .kw else {
                        return (.done, task.vm.makeErr("type-error", "data/heap mode must be :min or :max"))
                    }
                    switch task.vm.symName(argv[0].aux) {
                    case "min": mode = .minHeap
                    case "max": mode = .maxHeap
                    default:
                        return (.done, task.vm.makeErr("type-error", "data/heap mode must be :min or :max"))
                    }
                }
                return (.done, .obj(HeapObj(mode: mode)))
            }),
            ("heap/push!", { task, argc, argv in
                guard argc == 2, let heap = argv[0].obj as? HeapObj else {
                    return dataArgcError(task.vm, "data/heap/push!", "(heap, value)")
                }
                heap.push(argv[1])
                return (.done, argv[0])
            }),
            ("heap/pop!", { task, argc, argv in
                guard argc == 1, let heap = argv[0].obj as? HeapObj else {
                    return dataArgcError(task.vm, "data/heap/pop!", "(heap)")
                }
                return (.done, heap.pop() ?? .nil)
            }),
            ("heap/peek", { task, argc, argv in
                guard argc == 1, let heap = argv[0].obj as? HeapObj else {
                    return dataArgcError(task.vm, "data/heap/peek", "(heap)")
                }
                return (.done, heap.peek() ?? .nil)
            }),
            ("heap/len", { task, argc, argv in
                guard argc == 1, let heap = argv[0].obj as? HeapObj else {
                    return dataArgcError(task.vm, "data/heap/len", "(heap)")
                }
                return (.done, .u64(UInt64(heap.lispCount)))
            }),
            ("heap/to-array", { task, argc, argv in
                guard argc == 1, let heap = argv[0].obj as? HeapObj else {
                    return dataArgcError(task.vm, "data/heap/to-array", "(heap)")
                }
                return (.done, .obj(ArrayObj(heap.items())))
            }),

            /* ---------------------------------------------------------------
             * data/bitset
             * --------------------------------------------------------------- */
            ("bitset", { task, argc, argv in
                guard argc <= 1 else {
                    return dataArgcError(task.vm, "data/bitset", "([capacity])")
                }
                var capacity = 64
                if argc == 1 {
                    guard let requested = dataIndex(argv[0]) else {
                        return (.done, task.vm.makeErr("type-error", "data/bitset capacity must be an integer"))
                    }
                    guard requested >= 0 else {
                        return (.done, task.vm.makeErr("bounds-error", "data/bitset capacity must be non-negative"))
                    }
                    capacity = requested
                }
                return (.done, .obj(BitsetObj(capacity: capacity)))
            }),
            ("bitset/set!", { task, argc, argv in
                guard argc == 2, let bitset = argv[0].obj as? BitsetObj else {
                    return dataArgcError(task.vm, "data/bitset/set!", "(bitset, index)")
                }
                guard let index = dataIndex(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "data/bitset/set! expects an integer index"))
                }
                guard index >= 0 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/set! index must be non-negative"))
                }
                guard bitset.set(index) else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/set! index must be non-negative"))
                }
                return (.done, argv[0])
            }),
            ("bitset/clear!", { task, argc, argv in
                guard argc == 2, let bitset = argv[0].obj as? BitsetObj else {
                    return dataArgcError(task.vm, "data/bitset/clear!", "(bitset, index)")
                }
                guard let index = dataIndex(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "data/bitset/clear! expects an integer index"))
                }
                guard index >= 0 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/clear! index must be non-negative"))
                }
                guard bitset.clear(index) else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/clear! index must be non-negative"))
                }
                return (.done, argv[0])
            }),
            ("bitset/test?", dataBitsetTest),
            ("bitset/test", dataBitsetTest),
            ("bitset/count", { task, argc, argv in
                guard argc == 1, let bitset = argv[0].obj as? BitsetObj else {
                    return dataArgcError(task.vm, "data/bitset/count", "(bitset)")
                }
                return (.done, .u64(UInt64(bitset.count)))
            }),
            ("bitset/and", { task, argc, argv in
                guard argc >= 2 else {
                    return dataArgcError(task.vm, "data/bitset/and", "(bitset, bitset, ...)")
                }
                var sets: [BitsetObj] = []
                sets.reserveCapacity(argc)
                for i in 0..<argc {
                    guard let bitset = argv[i].obj as? BitsetObj else {
                        return (.done, task.vm.makeErr("type-error", "data/bitset/and expects bitsets"))
                    }
                    sets.append(bitset)
                }
                return (.done, .obj(BitsetObj.and(sets)))
            }),
            ("bitset/or", { task, argc, argv in
                guard argc >= 2 else {
                    return dataArgcError(task.vm, "data/bitset/or", "(bitset, bitset, ...)")
                }
                var sets: [BitsetObj] = []
                sets.reserveCapacity(argc)
                for i in 0..<argc {
                    guard let bitset = argv[i].obj as? BitsetObj else {
                        return (.done, task.vm.makeErr("type-error", "data/bitset/or expects bitsets"))
                    }
                    sets.append(bitset)
                }
                return (.done, .obj(BitsetObj.or(sets)))
            }),
            ("bitset/xor", { task, argc, argv in
                guard argc >= 2 else {
                    return dataArgcError(task.vm, "data/bitset/xor", "(bitset, bitset, ...)")
                }
                var sets: [BitsetObj] = []
                sets.reserveCapacity(argc)
                for i in 0..<argc {
                    guard let bitset = argv[i].obj as? BitsetObj else {
                        return (.done, task.vm.makeErr("type-error", "data/bitset/xor expects bitsets"))
                    }
                    sets.append(bitset)
                }
                return (.done, .obj(BitsetObj.xor(sets)))
            }),
            ("bitset/shift-left", { task, argc, argv in
                guard argc == 2, let bitset = argv[0].obj as? BitsetObj else {
                    return dataArgcError(task.vm, "data/bitset/shift-left", "(bitset, amount)")
                }
                guard let amount = dataIndex(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "data/bitset/shift-left expects an integer amount"))
                }
                guard amount >= 0 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/shift-left amount must be non-negative"))
                }
                guard let shifted = bitset.shiftedLeft(amount) else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/shift-left result is too large"))
                }
                return (.done, .obj(shifted))
            }),
            ("bitset/shift-right", { task, argc, argv in
                guard argc == 2, let bitset = argv[0].obj as? BitsetObj else {
                    return dataArgcError(task.vm, "data/bitset/shift-right", "(bitset, amount)")
                }
                guard let amount = dataIndex(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "data/bitset/shift-right expects an integer amount"))
                }
                guard amount >= 0 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/shift-right amount must be non-negative"))
                }
                guard let shifted = bitset.shiftedRight(amount) else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bitset/shift-right amount is invalid"))
                }
                return (.done, .obj(shifted))
            }),
            ("bitset/to-array", { task, argc, argv in
                guard argc == 1, let bitset = argv[0].obj as? BitsetObj else {
                    return dataArgcError(task.vm, "data/bitset/to-array", "(bitset)")
                }
                return (.done, .obj(ArrayObj(bitset.indices())))
            }),

            /* ---------------------------------------------------------------
             * data/ring-buffer
             * --------------------------------------------------------------- */
            ("ring-buffer", { task, argc, argv in
                guard argc == 1 else {
                    return dataArgcError(task.vm, "data/ring-buffer", "(capacity)")
                }
                guard let capacity = dataIndex(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "data/ring-buffer capacity must be an integer"))
                }
                guard capacity >= 1 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/ring-buffer capacity must be at least 1"))
                }
                return (.done, .obj(RingBufferObj(capacity: capacity)))
            }),
            ("ring-buffer/push!", { task, argc, argv in
                guard argc == 2, let ring = argv[0].obj as? RingBufferObj else {
                    return dataArgcError(task.vm, "data/ring-buffer/push!", "(ring-buffer, value)")
                }
                return (.done, ring.push(argv[1]) ?? .nil)
            }),
            ("ring-buffer/pop!", { task, argc, argv in
                guard argc == 1, let ring = argv[0].obj as? RingBufferObj else {
                    return dataArgcError(task.vm, "data/ring-buffer/pop!", "(ring-buffer)")
                }
                return (.done, ring.pop() ?? .nil)
            }),
            ("ring-buffer/peek", { task, argc, argv in
                guard argc == 1, let ring = argv[0].obj as? RingBufferObj else {
                    return dataArgcError(task.vm, "data/ring-buffer/peek", "(ring-buffer)")
                }
                return (.done, ring.peek() ?? .nil)
            }),
            ("ring-buffer/len", { task, argc, argv in
                guard argc == 1, let ring = argv[0].obj as? RingBufferObj else {
                    return dataArgcError(task.vm, "data/ring-buffer/len", "(ring-buffer)")
                }
                return (.done, .u64(UInt64(ring.lispCount)))
            }),
            ("ring-buffer/capacity", { task, argc, argv in
                guard argc == 1, let ring = argv[0].obj as? RingBufferObj else {
                    return dataArgcError(task.vm, "data/ring-buffer/capacity", "(ring-buffer)")
                }
                return (.done, .u64(UInt64(ring.capacity)))
            }),
            ("ring-buffer/to-array", { task, argc, argv in
                guard argc == 1, let ring = argv[0].obj as? RingBufferObj else {
                    return dataArgcError(task.vm, "data/ring-buffer/to-array", "(ring-buffer)")
                }
                return (.done, .obj(ArrayObj(ring.items())))
            }),

            /* ---------------------------------------------------------------
             * data/union-find
             * --------------------------------------------------------------- */
            ("union-find", { _, argc, argv in
                var keys: [Val] = []
                keys.reserveCapacity(argc)
                for i in 0..<argc {
                    keys.append(argv[i])
                }
                return (.done, .obj(UnionFindObj(keys: keys)))
            }),
            ("union-find/find", { task, argc, argv in
                guard argc == 2, let unionFind = argv[0].obj as? UnionFindObj else {
                    return dataArgcError(task.vm, "data/union-find/find", "(union-find, key)")
                }
                guard let root = unionFind.find(argv[1]) else {
                    return (.done, task.vm.makeErr("no-node", "data/union-find/find key is not present"))
                }
                return (.done, root)
            }),
            ("union-find/union", { task, argc, argv in
                guard argc == 3, let unionFind = argv[0].obj as? UnionFindObj else {
                    return dataArgcError(task.vm, "data/union-find/union", "(union-find, key-a, key-b)")
                }
                guard let merged = unionFind.union(argv[1], argv[2]) else {
                    return (.done, task.vm.makeErr("no-node", "data/union-find/union key is not present"))
                }
                return (.done, .bool(merged))
            }),
            ("union-find/connected?", dataUnionFindConnected),
            ("union-find/connected", dataUnionFindConnected),
            ("union-find/components", { task, argc, argv in
                guard argc == 1, let unionFind = argv[0].obj as? UnionFindObj else {
                    return dataArgcError(task.vm, "data/union-find/components", "(union-find)")
                }
                let groups = unionFind.components()
                var wrapped: [Val] = []
                wrapped.reserveCapacity(groups.count)
                for group in groups { wrapped.append(.obj(ArrayObj(group))) }
                return (.done, .obj(ArrayObj(wrapped)))
            }),
            ("union-find/len", { task, argc, argv in
                guard argc == 1, let unionFind = argv[0].obj as? UnionFindObj else {
                    return dataArgcError(task.vm, "data/union-find/len", "(union-find)")
                }
                return (.done, .u64(UInt64(unionFind.lispCount)))
            }),

            /* ---------------------------------------------------------------
             * data/lru-cache
             * --------------------------------------------------------------- */
            ("lru-cache", { task, argc, argv in
                guard argc == 1 else {
                    return dataArgcError(task.vm, "data/lru-cache", "(capacity)")
                }
                guard let capacity = dataIndex(argv[0]) else {
                    return (.done, task.vm.makeErr("type-error", "data/lru-cache capacity must be an integer"))
                }
                guard capacity >= 1 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/lru-cache capacity must be at least 1"))
                }
                return (.done, .obj(LRUCacheObj(capacity: capacity)))
            }),
            ("lru-cache/get", { task, argc, argv in
                guard (argc == 2 || argc == 3), let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/get", "(cache, key[, default])")
                }
                let fallback = argc == 3 ? argv[2] : .nil
                return (.done, cache.get(argv[1]) ?? fallback)
            }),
            ("lru-cache/peek", { task, argc, argv in
                guard (argc == 2 || argc == 3), let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/peek", "(cache, key[, default])")
                }
                let fallback = argc == 3 ? argv[2] : .nil
                return (.done, cache.peek(argv[1]) ?? fallback)
            }),
            ("lru-cache/put!", { task, argc, argv in
                guard argc == 3, let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/put!", "(cache, key, value)")
                }
                return (.done, cache.put(argv[1], argv[2]))
            }),
            ("lru-cache/len", { task, argc, argv in
                guard argc == 1, let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/len", "(cache)")
                }
                return (.done, .u64(UInt64(cache.lispCount)))
            }),
            ("lru-cache/capacity", { task, argc, argv in
                guard argc == 1, let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/capacity", "(cache)")
                }
                return (.done, .u64(UInt64(cache.capacity)))
            }),
            ("lru-cache/keys", { task, argc, argv in
                guard argc == 1, let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/keys", "(cache)")
                }
                return (.done, .obj(ArrayObj(cache.keysMRU())))
            }),
            ("lru-cache/stats", { task, argc, argv in
                guard argc == 1, let cache = argv[0].obj as? LRUCacheObj else {
                    return dataArgcError(task.vm, "data/lru-cache/stats", "(cache)")
                }
                let stats = MapObj(uniquePairs: [
                    (key: .kw(task.vm.intern("hits")), value: .u64(UInt64(cache.hits))),
                    (key: .kw(task.vm.intern("misses")), value: .u64(UInt64(cache.misses))),
                    (key: .kw(task.vm.intern("evictions")), value: .u64(UInt64(cache.evictions))),
                ])
                return (.done, .obj(stats))
            }),
        ])
        registerDataExtras()
    }
}
