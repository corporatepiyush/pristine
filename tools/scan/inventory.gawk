# Parser/interpreter inventory: function size, complexity, nesting, recursion,
# unbounded loops, hidden configuration, and TODO markers.
#
# Complexity does not count `case` labels: a switch used as an opcode/type
# dispatch table is one decision, not one per arm. The known hot dispatch
# functions (exec, iterStepStackless, formatVal) and any function that is
# dominated by a single large switch are reported as `info` "hot dispatch
# loop" instead of a high complexity finding; genuinely branchy logic keeps
# its high severity.
#
# Usage: gawk -f lib.gawk -f inventory.gawk [--] file.swift ...
function is_dispatch_name(fn) {
    return fn == "exec" || fn == "iterStepStackless" || fn == "formatVal"
}

BEGIN {
    findings = 0
    waived = 0
    total_lines = 0
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        n = load_file(file, L)
        total_lines += n
        if (n > 3000) add_finding("info", "file-size", file, 1,
            sprintf("%d lines; split or document the hot module boundary", n))
        depth = 0; fn = ""; fnStart = 0; fnDepth = 0; fnOpened = 0
        decisions = 0; caseCount = 0; switchCount = 0
        recursionFlagged = 0; deepFlagged = 0
        for (i = 1; i <= n; i++) {
            raw = L[i]
            code = strip_code(raw)
            if (length(raw) > 160 && raw !~ /scan:allow/)
                add_finding("low", "long-line", file, i,
                    sprintf("%d chars; consider extracting a named value", length(raw)))
            if (raw ~ /TODO|FIXME|HACK|XXX/)
                add_finding("info", "todo", file, i, trim(raw))
            if (code ~ /while[ \t]*\([ \t]*(true|1)[ \t]*\)/ ||
                code ~ /for[ \t]*\([ \t]*;[ \t]*;[ \t]*\)/)
                add_finding("medium", "unbounded-loop", file, i,
                    "unbounded loop; verify there is a hard limit or cancellation path")
            name = def_name(code)
            if (name != "" && (fn == "" || !fnOpened)) {
                fn = name; fnStart = i; fnDepth = depth
                fnOpened = (code ~ /\{/) ? 1 : 0
                decisions = 0; caseCount = 0; switchCount = 0
                recursionFlagged = 0; deepFlagged = 0
                if (name == "readForm" || name == "pass2Expand" ||
                    name == "compileExpr" || name == "compileFunction" ||
                    name == "parse" || name == "evalSource")
                    add_finding("info", "recursive-parser", file, i,
                        name " is on the recursive reader/compiler path; keep an explicit depth bound and stack test")
            } else if (fn != "" && name != "" && name != fn && fnOpened &&
                       fn != "init" && fn != "deinit") {
                add_finding("info", "nested-function", file, i,
                    "function " name " declared while " fn " is open; verify brace tracking")
            }

            cdec = count_matches(code,
                "(^|[^A-Za-z0-9_])(if|for|while|guard|switch|catch)([^A-Za-z0-9_]|$)")
            decisions += cdec
            if (code ~ /(^|[ \t])switch[ \t]+/) switchCount++
            if (code ~ /^[ \t]*case[ \t]/) caseCount++
            if (fn != "" && !recursionFlagged && fn != "init" && fn != "deinit") {
                if (code !~ /(^|[ \t])func[ \t]+/ &&
                    (code ~ ("(^|[^A-Za-z0-9_.])" fn "[ \t]*\\(") ||
                     code ~ ("self\\." fn "[ \t]*\\("))) {
                    add_finding("medium", "self-recursion", file, i,
                        fn " calls itself; confirm a depth bound or tail-call path")
                    recursionFlagged = 1
                }
            }

            opens = count_char(code, "{")
            closes = count_char(code, "}")
            depth += opens - closes
            if (depth < 0) depth = 0
            if (fn != "" && !fnOpened && depth > fnDepth) fnOpened = 1
            if (fn != "" && !deepFlagged && depth - fnDepth > 7) {
                add_finding("medium", "deep-nesting", file, i,
                    sprintf("%s reaches nesting depth %d", fn, depth - fnDepth))
                deepFlagged = 1
            }

            if (fn != "" && fnOpened && depth <= fnDepth) {
                len = i - fnStart + 1
                sev_len = (fn ~ /^register/ && len < 120) ? "" : ((fn ~ /^register/) ? "info" : (len > 120 ? "high" : (len > 60 ? "medium" : "")))
                if (sev_len != "")
                    add_finding(sev_len, "function-length", file, fnStart,
                        sprintf("%s is %d lines%s", fn, len,
                            fn ~ /^register/ ? " (registration table; splitting is optional)" : "; split along data/control boundaries"))
                dispatch = (is_dispatch_name(fn) && caseCount >= 12) ||
                           (caseCount >= 16 && switchCount <= 1 && caseCount >= decisions)
                if (dispatch) {
                    if (caseCount >= 12)
                        add_finding("info", "dispatch", file, fnStart,
                            sprintf("%s is a %d-case dispatch switch; hot dispatch loop with %d non-case branch points (case labels excluded)", fn, caseCount, decisions))
                } else {
                    branchPoints = decisions + caseCount
                    sev_cx = (fn ~ /^register/ && branchPoints < 40) ? "" : ((fn ~ /^register/) ? "info" : (branchPoints > 25 ? "high" : (branchPoints > 15 ? "medium" : "")))
                    if (sev_cx != "")
                        add_finding(sev_cx, "complexity", file, fnStart,
                            sprintf("%s has ~%d branch points; add table/state-machine coverage", fn, branchPoints))
                }
                fn = ""; fnOpened = 0
            }
        }
        if (fn != "" && fnOpened)
            add_finding("info", "unclosed-function", file, fnStart,
                "brace analysis did not close " fn "; heuristic only")
    }
    print_findings("Parser/interpreter inventory")
    print "Lines scanned: " total_lines
}
