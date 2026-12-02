//
//  StdlibExtras.swift
//  Pristine
//
//  Small, dependency-free utilities over Swift's stdlib: math, string, and
//  array helpers. These intentionally stay out of PristineCore.swift so the VM
//  hot path remains focused on execution.
//

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

private func findSubstring(_ haystack: Substring, _ needle: String) -> Range<Substring.Index>? {
    if needle.isEmpty { return haystack.startIndex..<haystack.startIndex }
    var index = haystack.startIndex
    while index < haystack.endIndex {
        if haystack[index...].hasPrefix(needle) {
            return index..<haystack.index(index, offsetBy: needle.count)
        }
        index = haystack.index(after: index)
    }
    return nil
}

private func splitString(_ value: String, separator: String) -> [String] {
    if separator.isEmpty {
        var parts: [String] = []
        parts.reserveCapacity(value.count)
        for ch in value { parts.append(String(ch)) } // scan:allow DOD03 splitString materializes a String per character only for the empty separator
        return parts
    }
    var parts: [String] = []
    parts.reserveCapacity(8)
    var rest = value[...]
    while let range = findSubstring(rest, separator) {
        parts.append(String(rest[..<range.lowerBound]))
        rest = rest[range.upperBound...]
    }
    parts.append(String(rest))
    return parts
}

private func replaceString(_ value: String, target: String, with replacement: String) -> String {
    if target.isEmpty { return value }
    var out = ""
    var rest = value[...]
    while let range = findSubstring(rest, target) {
        out += rest[..<range.lowerBound]
        out += replacement
        rest = rest[range.upperBound...]
    }
    out += rest
    return out
}

private func stringValue(_ v: Val, _ vm: VM) -> String? {
    if let s = v.obj as? StrObj { return s.str }
    return vm.formatVal(v)
}

private func numberValue(_ v: Val) -> Double? {
    v.isNumber ? v.asF64 : nil
}

extension VM {
    func registerStdlibExtras() {
        let mathEntries: [(String, LispCFn)] = [
            ("abs", { task, argc, argv in
                guard argc == 1 else { return (.done, task.vm.makeErr("type-error", "math/abs expects one argument")) }
                let v = argv[0]
                if v.isUnsignedInt { return (.done, v) }
                if v.isSignedInt {
                    let x = v.asI64
                    guard x != Int64.min else { return (.done, task.vm.makeErr("overflow", "math/abs overflows Int64")) }
                    return (.done, .i64(x < 0 ? -x : x))
                }
                if v.isFloat { return (.done, .f64(abs(v.asF64))) }
                return (.done, task.vm.makeErr("type-error", "math/abs expects a number"))
            }),
            ("sqrt", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/sqrt expects a number")) }
                guard x >= 0 else { return (.done, task.vm.makeErr("domain-error", "math/sqrt expects a non-negative number")) }
                return (.done, .f64(x.squareRoot()))
            }),
            ("pow", { task, argc, argv in
                guard argc == 2, let x = numberValue(argv[0]), let y = numberValue(argv[1]) else {
                    return (.done, task.vm.makeErr("type-error", "math/pow expects two numbers"))
                }
                return (.done, .f64(pow(x, y)))
            }),
            ("floor", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/floor expects a number")) }
                return (.done, .f64(x.rounded(.down)))
            }),
            ("ceil", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/ceil expects a number")) }
                return (.done, .f64(x.rounded(.up)))
            }),
            ("round", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/round expects a number")) }
                return (.done, .f64(x.rounded()))
            }),
            ("min", { task, argc, argv in
                guard argc >= 1 else { return (.done, task.vm.makeErr("type-error", "math/min expects at least one argument")) }
                var best = argv[0]
                for i in 1..<argc where valCompare(argv[i], best) < 0 { best = argv[i] }
                return (.done, best)
            }),
            ("max", { task, argc, argv in
                guard argc >= 1 else { return (.done, task.vm.makeErr("type-error", "math/max expects at least one argument")) }
                var best = argv[0]
                for i in 1..<argc where valCompare(argv[i], best) > 0 { best = argv[i] }
                return (.done, best)
            }),
            ("sin", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/sin expects a number")) }
                return (.done, .f64(sin(x)))
            }),
            ("cos", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/cos expects a number")) }
                return (.done, .f64(cos(x)))
            }),
            ("tan", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/tan expects a number")) }
                return (.done, .f64(tan(x)))
            }),
            ("log", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/log expects a number")) }
                guard x > 0 else { return (.done, task.vm.makeErr("domain-error", "math/log expects a positive number")) }
                return (.done, .f64(log(x)))
            }),
            ("exp", { task, argc, argv in
                guard argc == 1, let x = numberValue(argv[0]) else { return (.done, task.vm.makeErr("type-error", "math/exp expects a number")) }
                return (.done, .f64(exp(x)))
            }),
            ("pi", { _, _, _ in (.done, .f64(Double.pi)) })
        ]
        registerModule(namespace: "math", mathEntries)

        let stringEntries: [(String, LispCFn)] = [
            ("split", { task, argc, argv in
                guard argc == 2, let s = argv[0].obj as? StrObj, let sep = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str/split expects (string, separator)"))
                }
                let parts = splitString(s.str, separator: sep.str)
                return (.done, .obj(ArrayObj(parts.map { .obj(StrObj($0)) })))
            }),
            ("join", { task, argc, argv in
                guard argc == 2, let a = argv[0].obj as? ArrayObj, let sep = argv[1].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str/join expects (array, separator)"))
                }
                var parts: [String] = []
                parts.reserveCapacity(a.items.count)
                for item in a.items {
                    guard let part = stringValue(item, task.vm) else { return (.done, .nil) }
                    parts.append(part)
                }
                return (.done, .obj(StrObj(parts.joined(separator: sep.str))))
            }),
            ("trim", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str/trim expects a string"))
                }
                var trimmed = s.str[...]
                while let first = trimmed.first, first.isWhitespace { trimmed.removeFirst() }
                while let last = trimmed.last, last.isWhitespace { trimmed.removeLast() }
                return (.done, .obj(StrObj(String(trimmed))))
            }),
            ("upper", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str/upper expects a string"))
                }
                return (.done, .obj(StrObj(s.str.uppercased())))
            }),
            ("lower", { task, argc, argv in
                guard argc == 1, let s = argv[0].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str/lower expects a string"))
                }
                return (.done, .obj(StrObj(s.str.lowercased())))
            }),
            ("replace", { task, argc, argv in
                guard argc == 3, let s = argv[0].obj as? StrObj, let target = argv[1].obj as? StrObj,
                      let replacement = argv[2].obj as? StrObj else {
                    return (.done, task.vm.makeErr("type-error", "str/replace expects (string, target, replacement)"))
                }
                return (.done, .obj(StrObj(replaceString(s.str, target: target.str, with: replacement.str))))
            }),
            ("starts-with", { _, argc, argv in
                guard argc == 2, let s = argv[0].obj as? StrObj, let prefix = argv[1].obj as? StrObj else {
                    return (.done, .bool(false))
                }
                return (.done, .bool(s.str.hasPrefix(prefix.str)))
            }),
            ("ends-with", { _, argc, argv in
                guard argc == 2, let s = argv[0].obj as? StrObj, let suffix = argv[1].obj as? StrObj else {
                    return (.done, .bool(false))
                }
                return (.done, .bool(s.str.hasSuffix(suffix.str)))
            }),
            ("contains", { _, argc, argv in
                guard argc == 2, let s = argv[0].obj as? StrObj, let needle = argv[1].obj as? StrObj else {
                    return (.done, .bool(false))
                }
                return (.done, .bool(findSubstring(s.str[...], needle.str) != nil))
            }),
            ("index-of", { _, argc, argv in
                guard argc == 2, let s = argv[0].obj as? StrObj, let needle = argv[1].obj as? StrObj else {
                    return (.done, .nil)
                }
                guard let range = findSubstring(s.str[...], needle.str) else { return (.done, .nil) }
                return (.done, .u64(UInt64(s.str.distance(from: s.str.startIndex, to: range.lowerBound))))
            })
        ]
        registerModule(namespace: "str", stringEntries)

        let arrayEntries: [(String, LispCFn)] = [
            ("sort", { task, argc, argv in
                guard argc == 1, let a = argv[0].obj as? ArrayObj else {
                    return (.done, task.vm.makeErr("type-error", "array/sort expects an array"))
                }
                a.items.sort { valCompare($0, $1) < 0 }
                return (.done, argv[0])
            }),
            ("sorted", { task, argc, argv in
                guard argc == 1, let a = argv[0].obj as? ArrayObj else {
                    return (.done, task.vm.makeErr("type-error", "array/sorted expects an array"))
                }
                return (.done, .obj(ArrayObj(a.items.sorted { valCompare($0, $1) < 0 })))
            }),
            ("reverse", { task, argc, argv in
                guard argc == 1, let a = argv[0].obj as? ArrayObj else {
                    return (.done, task.vm.makeErr("type-error", "array/reverse expects an array"))
                }
                return (.done, .obj(ArrayObj(Array(a.items.reversed()))))
            }),
            ("concat", { task, argc, argv in
                var out: [Val] = []
                for i in 0..<argc {
                    guard let a = argv[i].obj as? ArrayObj else {
                        return (.done, task.vm.makeErr("type-error", "array/concat expects arrays"))
                    }
                    out.append(contentsOf: a.items)
                }
                return (.done, .obj(ArrayObj(out)))
            }),
            ("contains", { _, argc, argv in
                guard argc == 2, let a = argv[0].obj as? ArrayObj else { return (.done, .bool(false)) }
                return (.done, .bool(a.items.contains(argv[1])))
            }),
            ("index-of", { _, argc, argv in
                guard argc >= 2, let a = argv[0].obj as? ArrayObj else { return (.done, .nil) }
                if let idx = a.items.firstIndex(of: argv[1]) { return (.done, .u64(UInt64(idx))) }
                return (.done, argc >= 3 ? argv[2] : .nil)
            }),
            ("distinct", { task, argc, argv in
                guard argc == 1, let a = argv[0].obj as? ArrayObj else {
                    return (.done, task.vm.makeErr("type-error", "array/distinct expects an array"))
                }
                var seen = Set<Val>()
                var out: [Val] = []
                out.reserveCapacity(a.items.count)
                for item in a.items where seen.insert(item).inserted { out.append(item) }
                return (.done, .obj(ArrayObj(out)))
            }),
            ("flatten", { task, argc, argv in
                guard argc == 1, let a = argv[0].obj as? ArrayObj else {
                    return (.done, task.vm.makeErr("type-error", "array/flatten expects an array"))
                }
                var out: [Val] = []
                for item in a.items {
                    if let inner = item.obj as? ArrayObj { out.append(contentsOf: inner.items) }
                    else { out.append(item) }
                }
                return (.done, .obj(ArrayObj(out)))
            })
        ]
        registerModule(namespace: "array", arrayEntries)
    }
}
