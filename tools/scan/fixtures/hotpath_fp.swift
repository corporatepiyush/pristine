// Hot-path precision fixture. Not part of the build.
func reserveThenAppend(_ xs: [Int]) -> [Int] {
    var out: [Int] = []
    out.reserveCapacity(xs.count)
    for x in xs {
        out.append(x)
    }
    return out
}

func nestedLoops(_ rows: [[Int]]) -> Int {
    var total = 0
    for row in rows {
        for v in row {
            let tmp = Array(repeating: v, count: 2)
            total += tmp[0]
        }
    }
    let after = String(1)
    return total + after.count
}

func closureLoop(_ rows: [[Int]]) -> Int {
    var total = 0
    rows.forEach { row in
        let tmp = Array(repeating: row.count, count: 2)
        total += tmp[0]
    }
    return total
}

func internChanging(_ entries: [(String, Int)]) {
    for (name, value) in entries {
        let full = "\(name)/\(value)"
        setGlobal(intern(full), value)
    }
}

func internConstant(_ n: Int) {
    for i in 0..<n {
        setGlobal(intern("k"), i)
    }
}
