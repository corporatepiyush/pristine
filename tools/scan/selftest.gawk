#!/usr/bin/env -S gawk -E
#
# Fixture-driven assertions for scanner precision and the inline waiver parser.
# Pure gawk (no shell wrapper); invokes the scanners through system()/getline.
#
#   make scan-selftest
#   LC_ALL=C gawk -f tools/scan/selftest.gawk
#
# Each check is an independent assertion. Exit status is 1 if any fail.

function q(s,    t) {
    t = s
    gsub(/'/, "'\\''", t)
    return "'" t "'"
}

function run(cmd,    out, line) {
    out = ""
    while ((cmd | getline line) > 0) out = out line "\n"
    close(cmd)
    return out
}

# 1-based line number of the first line containing needle, or 0.
function line_of(path, needle,    line, i) {
    i = 0
    while ((getline line < path) > 0) {
        i++
        if (index(line, needle) > 0) { close(path); return i }
    }
    close(path)
    return 0
}

# A finding line looks like: "- [high] path:LINE — category: message".
# Match the severity/file/line prefix so the ## Waived summary (which prints
# "first: path:LINE") cannot satisfy the check.
function finding_at(out, path, line) {
    if (line <= 0) return 0
    return index(out, "] " path ":" line " —") > 0
}

function high_at(out, path, line) {
    if (line <= 0) return 0
    return index(out, "[high] " path ":" line " —") > 0
}

function has(out, needle) {
    return index(out, needle) > 0
}

function check(name, ok, detail) {
    tests++
    if (ok) {
        pass++
        print "PASS " name
    } else {
        fail++
        print "FAIL " name (detail == "" ? "" : " — " detail)
    }
}

function scanner(name, fixture, locale,    cmd) {
    cmd = (locale == "" ? "" : "LC_ALL=C ") "gawk -f tools/scan/lib.gawk -f tools/scan/" \
        name ".gawk -- " q(fixture) " 2>&1"
    return run(cmd)
}

function project_scanner(fixture,    cmd) {
    cmd = "gawk -v validation=" q(fixture "/docs/VALIDATION.md") \
        " -f tools/scan/lib.gawk -f tools/scan/project_scan.gawk -- " \
        q(fixture "/README.md") " " q(fixture "/LICENSE") " " q(fixture "/docs/VALIDATION.md") " " \
        q(fixture "/specs/tla/Good.tla") " " q(fixture "/specs/tla/Good.cfg") " " \
        q(fixture "/specs/tla/run-good.sh") " " q(fixture "/specs/tla/Orphan.tla") " " \
        q(fixture "/tests/lisp/Paired.lisp") " " q(fixture "/tests/lisp/Orphan.lisp") " " \
        q(fixture "/tests/expected/Paired.out") " " q(fixture "/tests/expected/Paired.status") " 2>&1"
    return run(cmd)
}

BEGIN {
    dir = "tools/scan/fixtures"
    tests = 0; pass = 0; fail = 0

    # ------------------------------------------------------------------
    # Waiver parser: valid line waiver, file waiver, multi-rule waiver,
    # missing reason -> invalid-waiver finding (never silent), active
    # un-waived high finding still visible.
    # ------------------------------------------------------------------
    f = dir "/waiver_sample.swift"
    out = scanner("security", f, "")
    l_wrap = line_of(f, "fatalError(\"a\")")
    l_active = line_of(f, "try! risky()")
    l_invalid = line_of(f, "fatalError(\"b\")")
    l_multi = line_of(f, "fatalError(\"c\"); system")
    l_named = line_of(f, "fatalError(\"d\"); system")
    l_weak = line_of(f, "scan:allow trap because")
    l_file = line_of(f, "String(cString: ptr)")
    check("waiver: valid line waiver suppresses the finding",
        l_wrap > 0 && !finding_at(out, f, l_wrap))
    check("waiver: unwaived high finding remains active",
        l_active > 0 && finding_at(out, f, l_active) && has(out, "[high]"))
    check("waiver: missing reason is an invalid-waiver finding",
        l_invalid > 0 && finding_at(out, f, l_invalid) && has(out, "invalid-waiver"))
    check("waiver: multi-rule waiver suppresses both rules",
        l_multi > 0 && !finding_at(out, f, l_multi))
    check("waiver: only the named rule is suppressed on a mixed line",
        l_named > 0 && !has(out, f ":" l_named " — trap") &&
        has(out, f ":" l_named " — process-escape"))
    check("waiver: file-scope waiver suppresses the named rule",
        l_file > 0 && !finding_at(out, f, l_file))
    check("waiver: weak reason is visible as a finding",
        l_weak > 0 && finding_at(out, f, l_weak) && has(out, "weak-waiver"))
    check("waiver: total is reported and includes every waived rule",
        has(out, "Waived: 6") && has(out, "`trap` × 4") &&
        has(out, "`process-escape` × 1") && has(out, "`deprecated-cstring` × 1"))
    check("waiver: ## Waived summary is present",
        has(out, "## Waived"))

    # ------------------------------------------------------------------
    # Security false positives.
    # ------------------------------------------------------------------
    f = dir "/security_fp.swift"
    out = scanner("security", f, "")
    l_swift = line_of(f, "swiftString(cString: ptr)")
    l_cstr = line_of(f, "let b = String(cString: ptr)")
    l_ssl = line_of(f, "SSL_VERIFY_NONE")
    l_home = line_of(f, "getenv(\"HOME\")")
    l_xdg = line_of(f, "getenv(\"XDG_DATA_HOME\")")
    l_tmp = line_of(f, "getenv(\"TMPDIR\")")
    l_lang = line_of(f, "getenv(\"LANG\")")
    l_dbg = line_of(f, "getenv(\"PRISTINE_TLS_DEBUG\")")
    l_dump = line_of(f, "getenv(\"PRISTINE_DUMP_PROTO\")")
    l_depth = line_of(f, "getenv(\"PRISTINE_READER_MAX_DEPTH\")")
    l_policy = line_of(f, "getenv(\"PRISTINE_ALLOW_FFI\")")
    l_unsafe = line_of(f, "getenv(unsafeName)")
    l_safe = line_of(f, "getenv(safeName)")
    check("security: swiftString(cString:) is not String(cString:)",
        l_swift > 0 && !finding_at(out, f, l_swift))
    check("security: real String(cString:) is still flagged",
        l_cstr > 0 && finding_at(out, f, l_cstr))
    check("security: SSL_VERIFY_NONE guarded by opts.insecure is not flagged",
        l_ssl > 0 && !finding_at(out, f, l_ssl))
    check("security: HOME/XDG_*/TMPDIR/LANG reads are not policy findings",
        l_home > 0 && l_xdg > 0 && l_tmp > 0 && l_lang > 0 &&
        !finding_at(out, f, l_home) && !finding_at(out, f, l_xdg) &&
        !finding_at(out, f, l_tmp) && !finding_at(out, f, l_lang))
    check("security: LISP debug/diagnostic knobs are not policy findings",
        l_dbg > 0 && l_dump > 0 && l_depth > 0 &&
        !finding_at(out, f, l_dbg) && !finding_at(out, f, l_dump) &&
        !finding_at(out, f, l_depth))
    check("security: real policy env read remains flagged",
        l_policy > 0 && finding_at(out, f, l_policy) && has(out, "env-read"))
    check("security: env helper with unresolved callers remains flagged",
        l_unsafe > 0 && finding_at(out, f, l_unsafe))
    check("security: env helper whose literal callers are harmless is suppressed",
        l_safe > 0 && !finding_at(out, f, l_safe))
    check("security: unsafe cast remains flagged", has(out, "unsafe-cast"))

    # ------------------------------------------------------------------
    # Hot-path loop ranges, reserveCapacity, intern constness.
    # ------------------------------------------------------------------
    f = dir "/hotpath_fp.swift"
    out = scanner("hotpath", f, "")
    l_res = line_of(f, "out.append(x)")
    l_after = line_of(f, "let after = String(1)")
    l_arr = line_of(f, "Array(repeating: v, count: 2)")
    l_closure = line_of(f, "Array(repeating: row.count, count: 2)")
    l_change = line_of(f, "intern(full)")
    l_const = line_of(f, "intern(\"k\")")
    check("hotpath: append after reserveCapacity is not flagged",
        l_res > 0 && !finding_at(out, f, l_res))
    check("hotpath: String outside a loop is not loop-string",
        l_after > 0 && !finding_at(out, f, l_after))
    check("hotpath: nested-loop array allocation is flagged",
        l_arr > 0 && finding_at(out, f, l_arr) && has(out, "loop-array-copy"))
    check("hotpath: closure-body allocation is tracked as a loop",
        l_closure > 0 && finding_at(out, f, l_closure))
    check("hotpath: intern(variable) is not reported as hoistable",
        l_change > 0 && !finding_at(out, f, l_change))
    check("hotpath: intern(constant) is reported",
        l_const > 0 && finding_at(out, f, l_const) && has(out, "loop-intern"))

    # ------------------------------------------------------------------
    # Inventory dispatch switch vs genuinely branchy logic.
    # ------------------------------------------------------------------
    f = dir "/inventory_fp.swift"
    out = scanner("inventory", f, "")
    l_dispatch = line_of(f, "func dispatchTable(")
    l_branchy = line_of(f, "func branchy(")
    check("inventory: dispatch switch is info, not high complexity",
        l_dispatch > 0 && has(out, "dispatch: dispatchTable") &&
        !high_at(out, f, l_dispatch))
    check("inventory: genuinely branchy function keeps high complexity",
        l_branchy > 0 && high_at(out, f, l_branchy) &&
        has(out, "complexity: branchy"))

    # ------------------------------------------------------------------
    # Resource ownership transfer.
    # ------------------------------------------------------------------
    f = dir "/resources_fp.swift"
    out = scanner("resources", f, "")
    l_accept = line_of(f, "func accepted(")
    l_err = line_of(f, "func acceptedError(")
    l_leak = line_of(f, "func leaks(")
    l_load = line_of(f, "func loadLibrary(")
    l_dlleak = line_of(f, "func leakLibrary(")
    check("resources: fd passed to StreamObj is a transfer",
        l_accept > 0 && !finding_at(out, f, l_accept))
    check("resources: error-path close is a release",
        l_err > 0 && !finding_at(out, f, l_err))
    check("resources: true fd leak stays flagged",
        l_leak > 0 && finding_at(out, f, l_leak) && has(out, "fd-ownership"))
    check("resources: dlopen handle appended to dlHandles is a transfer",
        l_load > 0 && !finding_at(out, f, l_load))
    check("resources: dlopen without transfer/close stays flagged",
        l_dlleak > 0 && finding_at(out, f, l_dlleak))

    # ------------------------------------------------------------------
    # Call graph: dispatch cycles suppressed, real recursion retained,
    # explicit waiver honored.
    # ------------------------------------------------------------------
    f = dir "/callgraph_fp.swift"
    out = scanner("callgraph", f, "")
    l_fact = line_of(f, "func fact(")
    l_fmt = line_of(f, "func formatVal(")
    l_waived = line_of(f, "func waivedRec(")
    check("callgraph: real recursive cycle remains",
        l_fact > 0 && finding_at(out, f, l_fact) && has(out, "call-cycle: fact"))
    check("callgraph: single-switch dispatch cycle is suppressed",
        l_fmt > 0 && !finding_at(out, f, l_fmt) && !has(out, "call-cycle: formatVal"))
    check("callgraph: explicit call-cycle waiver is honored",
        l_waived > 0 && !finding_at(out, f, l_waived) &&
        has(out, "Waived: 1"))

    # ------------------------------------------------------------------
    # DOD: semantic opcode results and one-shot dispatch arms.
    # ------------------------------------------------------------------
    f = dir "/dod_fp.swift"
    out = scanner("dod_scan", f, "C")
    l_pair = line_of(f, "let pair = ArrayObj")
    l_closure = line_of(f, "let c = ClosureObj")
    l_real = line_of(f, "let tmp = ArrayObj")
    l_compile = line_of(f, "let s = String(decoding")
    l_reader = line_of(f, "out.append(b)")
    l_dodwaive = line_of(f, "scan:allow DOD03, DOD17")
    check("dod: iterator opcode result allocation is not a finding",
        l_pair > 0 && !finding_at(out, f, l_pair))
    check("dod: one-shot dispatch-arm closure allocation is not a finding",
        l_closure > 0 && !finding_at(out, f, l_closure))
    check("dod: real per-iteration allocation stays flagged",
        l_real > 0 && finding_at(out, f, l_real) && has(out, "DOD03"))
    check("dod: compile-time FFI/declaration String(decoding:) is not flagged",
        l_compile > 0 && !finding_at(out, f, l_compile))
    check("dod: reader/parser allocation findings are retained",
        l_reader > 0 && finding_at(out, f, l_reader) && has(out, "DOD25"))
    check("dod: multi-rule waiver suppresses DOD03/DOD17 and is counted",
        l_dodwaive > 0 && !finding_at(out, f, l_dodwaive) &&
        has(out, "Waived: 2"))

    # ------------------------------------------------------------------
    # Project consistency: stale counts, leaked paths, audit claims,
    # line references, worktree pointers, and TLA wiring.
    # ------------------------------------------------------------------
    fixture = dir "/project"
    f = fixture "/README.md"
    out = project_scanner(fixture)
    l_stale = line_of(f, "81 Swift tests")
    l_abs = line_of(f, "/Users/example/private/worktree")
    l_claim = line_of(f, "production-ready runtime")
    l_line = line_of(f, "PristineCore.swift:123")
    l_wt = line_of(f, "lives in this worktree")
    l_good = line_of(fixture "/specs/tla/Good.tla", "MODULE Good")
    l_orphan = line_of(fixture "/specs/tla/Orphan.tla", "MODULE Orphan")
    l_paired = line_of(fixture "/tests/lisp/Paired.lisp", "(println")
    l_license = line_of(f, "License: MIT")
    l_orphan_test = line_of(fixture "/tests/lisp/Orphan.lisp", "(println")
    check("project: stale count is flagged",
        l_stale > 0 && finding_at(out, f, l_stale) && has(out, "doc-stale-count"))
    check("project: absolute host path is flagged",
        l_abs > 0 && finding_at(out, f, l_abs) && has(out, "doc-absolute-path"))
    check("project: unqualified audit claim is high",
        l_claim > 0 && high_at(out, f, l_claim) && has(out, "doc-audit-claim"))
    check("project: source line reference is info",
        l_line > 0 && finding_at(out, f, l_line) && has(out, "doc-line-ref"))
    check("project: ephemeral worktree pointer is flagged",
        l_wt > 0 && finding_at(out, f, l_wt) && has(out, "doc-worktree-ref"))
    check("project: TLA model with config and runner is not flagged",
        l_good > 0 && !finding_at(out, fixture "/specs/tla/Good.tla", l_good))
    check("project: orphan TLA model is flagged",
        l_orphan > 0 && finding_at(out, fixture "/specs/tla/Orphan.tla", l_orphan) &&
        has(out, "tla-missing-config") && has(out, "tla-unrun"))
    check("project: README plus MIT LICENSE is not flagged",
        l_license > 0 && !has(out, "license-missing"))
    check("project: paired golden test is not flagged",
        l_paired > 0 && !finding_at(out, fixture "/tests/lisp/Paired.lisp", l_paired))
    check("project: golden script without expected output is flagged",
        l_orphan_test > 0 && finding_at(out, fixture "/tests/lisp/Orphan.lisp", l_orphan_test) &&
        has(out, "test-pair"))

    print ""
    printf "%d/%d checks passed; %d failed\n", pass, tests, fail
    exit (fail > 0 ? 1 : 0)
}
