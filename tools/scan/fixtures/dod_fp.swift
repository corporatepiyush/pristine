// DOD precision fixture. Not part of the build.
final class ArrayObj {
    var items: [Int] = []
    init(_ items: [Int]) { self.items = items }
}

final class ClosureObj {
    var value: Int = 0
}

final class IterObj {
    var kind: Int = 0
}

func iterStepStackless(_ it: IterObj) -> (Int, ArrayObj?) {
    while true {
        switch it.kind {
        case 0:
            let pair = ArrayObj([1, 2])
            return (0, pair)
        case 1:
            return (1, nil)
        default:
            return (-1, nil)
        }
    }
}

func exec(_ op: Int) -> ClosureObj? {
    while true {
        switch op {
        case 0:
            let c = ClosureObj()
            return c
        default:
            return nil
        }
    }
}

func realLoop(_ n: Int) -> Int {
    var total = 0
    for _ in 0..<n {
        let tmp = ArrayObj([1])
        total += tmp.items[0]
    }
    return total
}

func waivedAlloc(_ n: Int) -> Int {
    var total = 0
    for _ in 0..<n {
        let tmp = ArrayObj([1]) // scan:allow DOD03, DOD17 fixture: intentional scratch buffer
        total += tmp.items[0]
    }
    return total
}

func compileExpr(_ node: ArrayObj) -> Int {
    for i in 3..<node.items.count {
        let s = String(decoding: [UInt8](), as: UTF8.self)
        _ = s
    }
    return node.items.count
}

func readAtom(_ bytes: [UInt8]) -> String {
    var out: [UInt8] = []
    for b in bytes {
        out.append(b)
    }
    return String(decoding: out, as: UTF8.self)
}
