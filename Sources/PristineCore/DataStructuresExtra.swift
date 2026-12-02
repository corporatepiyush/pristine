//
//  DataStructuresExtra.swift
//  Pristine
//
//  Trie and bloom-filter builtins. Kept separate from DataStructures.swift so
//  the collection tranche stays reviewable; `registerDataBuiltins` calls the
//  extra registry after its core entries.
//

/* ============================================================================
 * DATA/TRIE - string-keyed prefix tree
 * ============================================================================ */

private final class TrieNode {
    var children: [Character: TrieNode] = [:]
    var value: Val?
}

final class TrieObj: LispSized, LispFormattable {
    fileprivate let root = TrieNode()
    private(set) var count: Int = 0

    var lispCount: Int { count }

    func insert(_ key: String, _ value: Val) {
        var node = root
        for ch in key {
            if let next = node.children[ch] { // scan:allow DOD02,DOD05 trie traversal uses Character-keyed child maps; Unicode keys require hashing
                node = next
            } else {
                let next = TrieNode() // scan:allow DOD03,DOD17 a new trie node is required for each new edge
                node.children[ch] = next // scan:allow DOD09 mutating a local trie node's child map is uniquely owned
                node = next
            }
        }
        if node.value == nil { count += 1 }
        node.value = value
    }

    func lookup(_ key: String) -> Val? {
        var node = root
        for ch in key {
            guard let next = node.children[ch] else { return nil } // scan:allow DOD02,DOD05 trie traversal uses Character-keyed child maps; Unicode keys require hashing
            node = next
        }
        return node.value
    }

    @discardableResult
    func delete(_ key: String) -> Bool {
        var path: [(parent: TrieNode, ch: Character, node: TrieNode)] = []
        path.reserveCapacity(key.count)
        var node = root
        for ch in key {
            guard let next = node.children[ch] else { return false } // scan:allow DOD02,DOD05 trie traversal uses Character-keyed child maps; Unicode keys require hashing
            path.append((node, ch, next))
            node = next
        }
        guard node.value != nil else { return false }
        node.value = nil
        count -= 1
        while let step = path.popLast() {
            if !step.node.children.isEmpty || step.node.value != nil { break }
            step.parent.children.removeValue(forKey: step.ch)
        }
        return true
    }

    func keys(prefix: String = "") -> [String] {
        var node = root
        for ch in prefix {
            guard let next = node.children[ch] else { return [] } // scan:allow DOD02,DOD05 trie traversal uses Character-keyed child maps; Unicode keys require hashing
            node = next
        }
        var out: [String] = []
        out.reserveCapacity(count)
        var stack: [(String, TrieNode)] = [(prefix, node)]
        stack.reserveCapacity(max(16, count))
        while let (path, current) = stack.popLast() {
            if current.value != nil { out.append(path) }
            for (ch, child) in current.children {
                stack.append((path + String(ch), child)) // scan:allow DOD03 keys() materializes path strings at the output boundary
            }
        }
        out.sort()
        return out
    }

    func lispFormat(_ vm: VM) -> String {
        "#<trie count=\(count)>"
    }
}

/* ============================================================================
 * DATA/BLOOM-FILTER - probabilistic membership
 * ============================================================================ */

final class BloomObj: LispSized, LispFormattable {
    let bitCount: Int
    let hashCount: Int
    private var bits: [UInt64]
    private(set) var inserted: Int = 0

    init(capacity: Int, hashCount: Int) {
        let bitsWanted = max(64, capacity * 8)
        self.bitCount = (bitsWanted + 63) / 64 * 64
        self.hashCount = hashCount
        self.bits = [UInt64](repeating: 0, count: bitCount / 64)
    }

    var lispCount: Int { inserted }

    private func hashSeed(_ text: String) -> UInt64 {
        var h: UInt64 = 0xcbf29ce484222325
        for byte in text.utf8 {
            h ^= UInt64(byte)
            h = h &* 0x100000001b3
        }
        return h
    }

    @inline(__always)
    private func nextBit(_ state: inout UInt64) -> Int {
        state ^= state >> 30
        state = state &* 0xbf58476d1ce4e5b9
        state ^= state >> 27
        state = state &* 0x94d049bb133111eb
        state ^= state >> 31
        return Int(state % UInt64(bitCount))
    }

    /// Returns true when the value was not already (probably) present.
    @discardableResult
    func add(_ text: String) -> Bool {
        var wasNew = false
        var state = hashSeed(text)
        for _ in 0..<hashCount {
            let bit = nextBit(&state)
            let word = bit >> 6
            let mask = UInt64(1) << UInt64(bit & 63)
            if (bits[word] & mask) == 0 {
                wasNew = true
                bits[word] |= mask
            }
        }
        if wasNew { inserted += 1 }
        return wasNew
    }

    func mightContain(_ text: String) -> Bool {
        var state = hashSeed(text)
        for _ in 0..<hashCount {
            let bit = nextBit(&state)
            let word = bit >> 6
            let mask = UInt64(1) << UInt64(bit & 63)
            if (bits[word] & mask) == 0 { return false }
        }
        return true
    }

    func lispFormat(_ vm: VM) -> String {
        "#<bloom-filter inserted=\(inserted) bits=\(bitCount) hashes=\(hashCount)>"
    }
}

extension VM {
    func registerDataExtras() {
        registerModule(namespace: "data", [
            ("trie", { _, _, _ in (.done, .obj(TrieObj())) }),
            ("trie/insert", { task, argc, argv in
                guard argc == 3, let trie = argv[0].obj as? TrieObj, let key = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "data/trie/insert expects (trie, string-key, value)"))
                }
                trie.insert(key.str, argv[2])
                return (.done, argv[0])
            }),
            ("trie/lookup", { task, argc, argv in
                guard argc == 2 || argc == 3, let trie = argv[0].obj as? TrieObj,
                      let key = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "data/trie/lookup expects (trie, string-key[, default])"))
                }
                return (.done, trie.lookup(key.str) ?? (argc == 3 ? argv[2] : .nil))
            }),
            ("trie/has", { _, argc, argv in
                guard argc == 2, let trie = argv[0].obj as? TrieObj, let key = argv[1].obj as? StrObj else {
                    return (.done, .bool(false))
                }
                return (.done, .bool(trie.lookup(key.str) != nil))
            }),
            ("trie/delete", { task, argc, argv in
                guard argc == 2, let trie = argv[0].obj as? TrieObj, let key = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "data/trie/delete expects (trie, string-key)"))
                }
                return (.done, .bool(trie.delete(key.str)))
            }),
            ("trie/keys", { task, argc, argv in
                guard argc >= 1, argc <= 2, let trie = argv[0].obj as? TrieObj else {
                    return (.done, task.vm.makeErr("type-error", "data/trie/keys expects (trie[, prefix])"))
                }
                var prefix = ""
                if argc == 2 {
                    guard let p = argv[1].obj as? StrObj else {
                        return (.done, task.vm.makeErr("type-error", "data/trie/keys prefix must be a string"))
                    }
                    prefix = p.str
                }
                return (.done, .obj(ArrayObj(trie.keys(prefix: prefix).map { .obj(StrObj($0)) })))
            }),
            ("trie/len", { task, argc, argv in
                guard argc == 1, let trie = argv[0].obj as? TrieObj else {
                    return (.done, task.vm.makeErr("type-error", "data/trie/len expects (trie)"))
                }
                return (.done, .u64(UInt64(trie.count)))
            }),
            ("bloom-filter", { task, argc, argv in
                guard argc >= 1, argc <= 2 else {
                    return (.done, task.vm.makeErr("type-error", "data/bloom-filter expects (capacity[, hash-count])"))
                }
                let capacity = Int(argv[0].asI64)
                let hashes = argc == 2 ? Int(argv[1].asI64) : 4
                guard capacity >= 1 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bloom-filter capacity must be >= 1"))
                }
                guard hashes >= 1, hashes <= 64 else {
                    return (.done, task.vm.makeErr("bounds-error", "data/bloom-filter hash-count must be 1...64"))
                }
                return (.done, .obj(BloomObj(capacity: capacity, hashCount: hashes)))
            }),
            ("bloom-filter/add!", { task, argc, argv in
                guard argc == 2, let bloom = argv[0].obj as? BloomObj else {
                    return (.done, task.vm.makeErr("type-error", "data/bloom-filter/add! expects (filter, value)"))
                }
                _ = bloom.add(task.vm.formatVal(argv[1]))
                return (.done, argv[0])
            }),
            ("bloom-filter/might-contain", { task, argc, argv in
                guard argc == 2, let bloom = argv[0].obj as? BloomObj else {
                    return (.done, task.vm.makeErr("type-error", "data/bloom-filter/might-contain? expects (filter, value)"))
                }
                return (.done, .bool(bloom.mightContain(task.vm.formatVal(argv[1]))))
            }),
            ("bloom-filter/len", { task, argc, argv in
                guard argc == 1, let bloom = argv[0].obj as? BloomObj else {
                    return (.done, task.vm.makeErr("type-error", "data/bloom-filter/len expects (filter)"))
                }
                return (.done, .u64(UInt64(bloom.inserted)))
            }),
            ("bloom-filter/bits", { task, argc, argv in
                guard argc == 1, let bloom = argv[0].obj as? BloomObj else {
                    return (.done, task.vm.makeErr("type-error", "data/bloom-filter/bits expects (filter)"))
                }
                return (.done, .u64(UInt64(bloom.bitCount)))
            })
        ])
    }
}
