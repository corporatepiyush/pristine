# Call-graph / recursion scanner. Builds a heuristic function graph across the
# scanned Swift sources, reports cycles, and highlights cycles on the reader,
# expander, compiler, AST conversion, and iterator paths. A cycle without an
# explicit depth/budget guard is a stack-safety review item.
#
# A cycle whose members include a single large switch dispatch (the value
# formatting path is the canonical case) is structural dispatch, not an
# accidental recursion, and is not reported. Explicit
# `// scan:allow call-cycle reason` comments are honored on the function line.
#
# Usage: gawk -f lib.gawk -f callgraph.gawk [--] file.swift ...
function guarded(fn) {
    if (fn == "compileBindingList") return 1  # bounded by compileExpr's exprDepth
    return BODY[fn] ~ /(max[Dd]epth|max_depth|[Dd]epth|budget|limit|remaining|stackDepth)/
}

function parserish(fn) {
    return fn ~ /^(readForm|read|pass2Expand|expand|compileExpr|compileFunction|compileBindingList|astToVal|valToAst|expandQuasiquote|clone|iterStepStackless|iterStep|evalSource)$/ ||
           fn ~ /^(parse|scan|compile|expand|quote|walk|visit)/
}

function dfs(node, start, depth,    key, list, n, a, k, nxt, j) {
    if (depth > 64) return 0
    key = node SUBSEP start
    if (key in VISITING) return 0
    VISITING[key] = 1
    PATH[depth] = node
    list = ADJ[node]
    sub(/^\034/, "", list)
    n = split(list, a, SUBSEP)
    for (k = 1; k <= n; k++) {
        nxt = a[k]
        if (nxt == start) {
            for (j = 0; j <= depth; j++) CYCLE_MARK[PATH[j]] = 1
            CYCLE_MARK[start] = 1
            return 1
        }
        if (dfs(nxt, start, depth + 1)) return 1
    }
    return 0
}

# A cycle that is driven by a single large switch is dispatch, not accidental
# recursion. Value formatting (formatVal <-> lispFormat) is the common case.
function cycle_is_dispatch(    m) {
    for (m in CYCLE_MARK) {
        if (FN_SWITCHES[m] == 1 && FN_CASES[m] >= 12) return 1
    }
    return 0
}

# A guard on any member bounds the whole cycle (compileExpr's exprDepth is the
# common example: compileFunction and compileFunctionAttempt inherit it).
function cycle_guarded(    m) {
    for (m in CYCLE_MARK)
        if (guarded(m)) return 1
    return 0
}

BEGIN {
    findings = 0
    waived = 0
    files = ARGC - 1
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        n = load_file(file, TMP)
        depth = 0; fn = ""; fnDepth = 0; fnOpened = 0; defLine = 0
        swN = 0
        for (i = 1; i <= n; i++) {
            code = strip_code(TMP[i])
            name = def_name(code)
            if (name != "" && (fn == "" || !fnOpened)) {
                fn = name; fnDepth = depth
                fnOpened = (code ~ /\{/) ? 1 : 0
                defLine = i
                FNFILE[fn] = file; FNLINE[fn] = i
                if (!(fn in BODY)) BODY[fn] = ""
            }
            if (code ~ /(^|[ \t])switch[ \t]+/ && fn != "") {
                swN++
                SW_AT[swN] = depth
                SW_FN[swN] = fn
                FN_SWITCHES[fn]++
            }
            if (swN > 0 && depth == SW_AT[swN] + 1 && code ~ /(^|[ \t])case[ \t]/)
                FN_CASES[SW_FN[swN]]++
            if (fn != "") {
                BODY[fn] = BODY[fn] " " code
                # Do not treat the function's own name in its signature as a
                # self-call; start at the body brace on a one-line definition.
                rest = code
                if (i == defLine) {
                    if (index(code, "{") > 0) sub(/^[^{]*\{/, "", rest)
                    else rest = ""
                }
                while (match(rest, /([A-Za-z_][A-Za-z0-9_]*)[ \t]*\(/, m)) {
                    callee = m[1]
                    dotcall = (RSTART > 1 && substr(rest, RSTART - 1, 1) == ".")
                    # A method call on another instance (`deque.items()`)
                    # is not a direct recursive self-call; only allow self/super.
                    if (callee == fn && dotcall && !parserish(fn) &&
                        substr(rest, 1, RSTART - 2) !~ /(self|super)\.$/) {
                        rest = substr(rest, RSTART + RLENGTH)
                        continue
                    }
                    if (callee != "if" && callee != "for" &&
                        callee != "while" && callee != "switch" && callee != "guard" &&
                        callee != "func" && callee != "init" && callee != "return")
                        ADJ[fn] = ADJ[fn] SUBSEP callee
                    rest = substr(rest, RSTART + RLENGTH)
                }
            }
            opens = count_char(code, "{")
            closes = count_char(code, "}")
            depth += opens - closes
            if (depth < 0) depth = 0
            while (swN > 0 && depth <= SW_AT[swN]) swN--
            if (fn != "" && !fnOpened && depth > fnDepth) fnOpened = 1
            if (fn != "" && fnOpened && depth <= fnDepth) { fn = ""; fnOpened = 0 }
        }
    }

    count = 0
    for (start in FNFILE) ORDER[++count] = start
    asort(ORDER)
    for (oi = 1; oi <= count; oi++) {
        start = ORDER[oi]
        delete VISITING
        delete PATH
        delete CYCLE_MARK
        if (!dfs(start, start, 0)) continue
        if (cycle_is_dispatch()) continue
        isGuarded = cycle_guarded()
        sev = parserish(start) ? (isGuarded ? "medium" : "high") : "info"
        add_finding(sev, "call-cycle", FNFILE[start], FNLINE[start],
            start " participates in a recursive call cycle" (parserish(start) ?
                (isGuarded ? " (has a depth/budget guard)" : " (no depth/budget guard found)") : ""))
    }
    print_findings("Call graph and recursion")
    print "Functions scanned: " length(FNFILE)
}
