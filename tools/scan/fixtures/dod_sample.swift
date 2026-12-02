// DOD scanner fixture. This file is intentionally NOT part of the build and is
// not required to compile; each block is a positive example for one detector.
// Run: gawk -v selftest=1 -f tools/scan/lib.gawk -f tools/scan/dod_scan.gawk

final class Node {
    var next: Node?
    var payload: Int
    init(_ payload: Int) { self.payload = payload }
}

struct Particle {
    var x: Double
    var y: Double
    var vx: Double
    var vy: Double
}

struct BigRecord {
    var a: Int
    var b: Int
    var c: Int
    var d: Int
    var e: Int
}

struct Padded {
    var flag: UInt8
    var value: UInt64
    var tail: UInt8
}

final class PlainData {
    var a: Int
    var b: Int
    init(_ a: Int, _ b: Int) { self.a = a; self.b = b }
}

final class Bag {
    var items: [Int] = []
    func addAll(_ xs: [Int]) {
        for x in xs {
            self.items.append(x)
        }
    }
}

indirect enum Chain {
    case leaf
    case branch(Chain, Chain)
}

var nodeList: [Node] = []
var matrix: [[Int]] = []

func sumX(_ particles: [Particle]) -> Double {
    var ps: [Particle] = particles
    var total = 0.0
    for p in ps {
        total += p.x
    }
    return total
}

func walk(_ head: Node?) -> Int {
    var n = head
    var sum = 0
    while let cur = n {
        sum += cur.payload
        n = cur.next
    }
    return sum
}

func allocations(_ values: [Int]) -> Int {
    var total = 0
    for v in values {
        let tmp = Array(values)
        total += tmp.count + v
    }
    return total
}

final class Runner {
    func arcLoop(_ items: [Int], _ body: @escaping () -> Void) {
        for _ in items {
            let f = { [weak self] in body() }
            f()
        }
    }
}

func lookups(_ keys: [String], _ table: [String: Int]) -> Int {
    var t: [String: Int] = table
    var total = 0
    for k in keys {
        total += t[k] ?? 0
    }
    return total
}

func strings(_ names: [String]) -> [String] {
    var out: [String] = []
    for n in names {
        out.append("hello \(n)")
        let bytes = Array(n.utf8)
        if bytes.isEmpty { continue }
    }
    return out
}

func casts(_ values: [Any]) -> Int {
    var n = 0
    for v in values {
        if let s = v as? String { n += s.count }
    }
    return n
}

func nestedOptional() {
    let nested: Optional<Optional<Int>> = nil
    _ = nested
}

func smallBuffer() {
    var addr = [UInt8](repeating: 0, count: 16)
    addr[0] = 1
}

func copy(_ src: [Int], _ dst: inout [Int]) {
    for i in 0..<src.count {
        dst[i] = src[i]
    }
}

func bigs(_ n: Int) -> Int {
    var s = 0
    for i in 0..<n {
        let b = BigRecord(a: i, b: i, c: i, d: i, e: i)
        s += b.a
    }
    return s
}

func maps(_ xs: [[Int]]) -> Int {
    var n = 0
    for x in xs {
        n += x.map { $0 + 1 }.count
    }
    return n
}

func sorts(_ xs: [Int]) -> [Int] {
    return xs.sorted { $0 < $1 }
}

func counts(_ xs: [Int]) -> Int {
    var i = 0
    while i < xs.count {
        i += 1
    }
    return i
}

func nodes(_ n: Int) -> Int {
    var c = 0
    for _ in 0..<n {
        let node = Node(c)
        c += node.payload
    }
    return c
}

func dispatch(_ op: Int) -> Int {
    switch op {
    case 0: return 1
    case 1: return 2
    case 2: return 3
    case 3: return 4
    case 4: return 5
    case 5: return 6
    case 6: return 7
    case 7: return 8
    case 8: return 9
    case 9: return 10
    case 10: return 11
    case 11: return 12
    case 12: return 13
    case 13: return 14
    case 14: return 15
    case 15: return 16
    default: return 0
    }
}

func vadd(_ a: [Int], _ b: [Int], _ c: inout [Int]) {
    for i in 0..<a.count {
        c[i] = a[i] + b[i]
    }
}

func bridging(_ chunks: [[UInt8]]) -> Int {
    var n = 0
    for c in chunks {
        let d = Data(bytes: c, count: c.count)
        n += d.count
    }
    return n
}

func interning(_ names: [String]) -> UInt32 {
    var last: UInt32 = 0
    for n in names {
        last = intern(n)
    }
    return last
}

func locked(_ xs: [Int]) {
    let lock = NSLock()
    for _ in xs {
        lock.lock()
        lock.unlock()
    }
}

func readToken(_ bytes: [UInt8]) -> String {
    var out: [UInt8] = []
    for b in bytes {
        out.append(b)
    }
    return String(decoding: out, as: UTF8.self)
}

func drain(_ xs: [Int]) -> Int {
    var q = xs
    var s = 0
    while !q.isEmpty {
        s += q.removeFirst()
    }
    return s
}

func pushFront(_ xs: [Int]) -> [Int] {
    var a = xs
    for x in xs {
        a.insert(x, at: 0)
    }
    return a
}

func duplicate(_ xs: [Int]) -> Bool {
    var seen: [Int] = []
    for x in xs {
        if seen.contains(x) { return true }
        seen.append(x)
    }
    return false
}

func fused(_ xs: [Int]) -> [Int] {
    return xs.filter { $0 > 0 }.map { $0 * 2 }
}
