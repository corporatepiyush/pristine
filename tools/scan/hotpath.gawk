# Hot-path scanner: allocations, copies, interning, and narrowing conversions
# inside loops or VM/compiler/reader functions. These are optimization and
# resource-control candidates, not correctness errors.
#
# Loop ranges are tracked with a brace-depth stack, so nested loops and
# closure bodies (map/filter/forEach/...) open and close independently. A
# `.append` in a function that already reserved capacity is not reported, and
# `intern(...)` is reported only when the argument is provably constant (a
# string literal, an ALL_CAPS constant, or a `let NAME = "..."`).
#
# Usage: gawk -f lib.gawk -f hotpath.gawk [--] file.swift ...
function is_hot(fn) {
    return fn == "exec" || fn == "compileExpr" || fn == "compileFunction" ||
           fn == "readForm" || fn == "iterStep" || fn == "iterStepStackless" ||
           fn == "formatVal" || fn == "evalSource" || fn == "invokeCFfi" ||
           fn == "registerTLSBuiltins" || fn == "resolveAddresses"
}

# Registration/installation tables and fixture builders run once at startup or
# in tests; their loops are not hot paths.
function is_cold(fn) {
    return fn == "deinit" || fn ~ /^register/ || fn ~ /^install/ ||
           fn ~ /^(make|build).*Fixture/ || fn ~ /TestCase/
}

# Collect `let/var NAME = "literal"` names; a later intern(NAME) is hoistable.
function collect_const_strings(n,    i, m) {
    delete CONST_STR
    for (i = 1; i <= n; i++) {
        # Interpolated strings are computed per iteration, not constants.
        if (L[i] ~ /\\\(/) continue
        if (match(L[i], /(^|[ \t])(let|var)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*"/, m))
            CONST_STR[m[3]] = 1
    }
}

# Local array declarations; append-growth findings are limited to receivers we
# can see are arrays (property mutation is DOD09's job).
function collect_array_names(n,    i, m) {
    delete ARRAY_NAME
    for (i = 1; i <= n; i++) {
        if (match(L[i], /(^|[ \t])(let|var)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*:[ \t]*\[/, m))
            ARRAY_NAME[m[3]] = 1
        else if (match(L[i], /(^|[ \t])(let|var)[ \t]+([A-Za-z_][A-Za-z0-9_]*)[ \t]*=[ \t]*\[/, m))
            ARRAY_NAME[m[3]] = 1
    }
}

function append_in_loop(code,    m) {
    if (code ~ /\.append\(contentsOf:/) return 1
    if (match(code, /(^|[^A-Za-z0-9_.])([A-Za-z_][A-Za-z0-9_]*)[ \t]*\.append[ \t]*\(/, m))
        return (m[2] in ARRAY_NAME)
    return 0
}

# True when the intern() argument is a compile-time constant and therefore
# hoistable. An interpolated string is not constant even though it starts with
# a quote.
function intern_is_constant(s,    m, arg) {
    if (!match(s, /intern[ \t]*\([ \t]*([^)]*)/, m)) return 0
    arg = trim(m[1])
    if (arg ~ /^"[^"]*\\\(/) return 0
    if (arg ~ /^"/ || arg ~ /^[A-Z][A-Z0-9_]*$/) return 1
    if (arg in CONST_STR) return 1
    return 0
}

function loop_starts(code) {
    if (code ~ /(^|[ \t])(for|while)[ \t]+/) return 1
    if (code ~ /(^|[ \t])repeat[ \t]*\{/) return 1
    if (code ~ /\.(forEach|map|filter|compactMap|flatMap|reduce)[ \t]*[({]/) return 1
    return 0
}

function closure_opener(code) {
    return code ~ /\.(forEach|map|filter|compactMap|flatMap|reduce)[ \t]*[({]/
}

function one_shot_arm() {
    return (swN > 0 && SW_DISPATCH[swN] && loopN > 0 && LOOP_DISPATCH[loopN])
}

BEGIN {
    findings = 0
    waived = 0
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        n = load_file(file, L)
        collect_const_strings(n)
        collect_array_names(n)
        depth = 0; fn = ""; fnDepth = 0; fnOpened = 0
        loopN = 0; swN = 0; reserved = 0
        for (i = 1; i <= n; i++) {
            raw = L[i]
            code = strip_code(raw)
            name = def_name(code)
            if (name != "" && (fn == "" || !fnOpened)) {
                fn = name; fnDepth = depth; fnOpened = (code ~ /\{/) ? 1 : 0
                loopN = 0; swN = 0; reserved = 0
            }

            justOpened = 0
            if (loop_starts(code)) {
                loopN++
                LOOP_AT[loopN] = depth
                LOOP_OPENED[loopN] = (index(code, "{") > 0)
                LOOP_DISPATCH[loopN] = (code ~ /(^|[ \t])while[ \t]+(true|1|budget[ \t]*>[ \t]*0)[ \t]*\{/ ||
                                        code ~ /for[ \t]*\([ \t]*;[ \t]*;[ \t]*\)/) ? 1 : 0
                justOpened = 1
            }

            if (code ~ /(^|[ \t])switch[ \t]+/ && fn != "") {
                swN++
                SW_AT[swN] = depth
                SW_DISPATCH[swN] = 0
                for (j = 1; j <= loopN; j++)
                    if (LOOP_DISPATCH[j] && LOOP_AT[j] < depth) SW_DISPATCH[swN] = 1
            }

            if (loopN > 0 && !one_shot_arm() && !is_cold(fn) &&
                !(justOpened && closure_opener(code))) {
                if (code ~ /\.map[ \t]*\{|\.filter[ \t]*\{|\.sorted[ \t]*\{|\.reduce[ \t]*\(/) {
                    add_finding(is_hot(fn) ? "medium" : "low", "loop-closure", file, i,
                        (fn == "" ? "loop" : fn) " allocates a closure/array via higher-order call in a loop")
                }
                if (code ~ /(^|[^A-Za-z0-9_])Array[ \t]*\(/ ||
                    code ~ /Array[ \t]*\(repeating:/) {
                    add_finding(is_hot(fn) ? "high" : "medium", "loop-array-copy", file, i,
                        "array allocation/copy inside a loop; consider reserveCapacity or a reusable buffer")
                }
                if (code ~ /(^|[^A-Za-z0-9_])String[ \t]*\(/) {
                    add_finding(is_hot(fn) ? "medium" : "low", "loop-string", file, i,
                        "string construction inside a loop; consider a byte/string builder")
                }
                if (!reserved && append_in_loop(code))
                    add_finding("low", "loop-append", file, i,
                        "append in a loop; reserveCapacity when the bound is known")
                if (code ~ /intern[ \t]*\(/ && intern_is_constant(raw))
                    add_finding(is_hot(fn) ? "high" : "medium", "loop-intern", file, i,
                        "symbol interning inside a loop; hoist/cache the symbol id")
                if (code ~ /withUnsafeBufferPointer|withUnsafeMutableBufferPointer/)
                    add_finding(is_hot(fn) ? "medium" : "low", "loop-unsafe", file, i,
                        "unsafe buffer closure per iteration; verify the pointer does not escape")
            }

            if (code ~ /\.reserveCapacity[ \t]*\(/) reserved = 1

            if (fn != "" && is_hot(fn)) {
                if (code ~ /UInt8[ \t]*\(/ && code ~ /truncatingIfNeeded|asU64|asI64/) {
                    add_finding("medium", "narrowing", file, i,
                        fn " narrows a register/arity value to UInt8; keep the checked-range invariant")
                }
                if (code ~ /Int[ \t]*\(.*(asU64|asI64)/ &&
                    code ~ /ByteBufObj|Array\(repeating|reserveCapacity|count:/) {
                    add_finding("high", "unchecked-size", file, i,
                        "user-controlled size converted to Int before allocation; enforce an explicit bound")
                }
                if (code ~ /\.map[ \t]*\{|\.filter[ \t]*\{/ && fn == "exec")
                    add_finding("high", "vm-op-allocation", file, i,
                        "higher-order allocation on the VM dispatch path")
            }

            opens = count_char(code, "{")
            closes = count_char(code, "}")
            depth += opens - closes
            if (depth < 0) depth = 0
            if (fn != "" && !fnOpened && depth > fnDepth) fnOpened = 1
            if (loopN > 0 && !LOOP_OPENED[loopN] && depth > LOOP_AT[loopN])
                LOOP_OPENED[loopN] = 1
            while (loopN > 0 && LOOP_OPENED[loopN] && depth <= LOOP_AT[loopN]) loopN--
            while (swN > 0 && depth <= SW_AT[swN]) swN--
            if (fn != "" && fnOpened && depth <= fnDepth) {
                fn = ""; fnOpened = 0; loopN = 0; swN = 0; reserved = 0
            }
        }
    }
    print_findings("Hot-path optimization candidates")
}
