# Project-consistency scanner: documentation counts, audit claims, leaked
# paths, stale line references, and TLA+ model wiring.
#
# This scanner deliberately looks at files a Swift scanner cannot see:
# README/docs, specs/tla, run scripts, and Makefile wiring. It is a review
# queue, not a proof. Counts are canonical in docs/VALIDATION.md.
#
# Usage:
#   gawk -v validation=docs/VALIDATION.md -f tools/scan/lib.gawk \
#        -f tools/scan/project_scan.gawk -- README.md docs/*.md specs/tla/*
#
# Rules:
#   doc-stale-count       current-state docs disagree with docs/VALIDATION.md
#   doc-audit-claim       unqualified "audited"/"production-ready"/"secure" claim
#   doc-absolute-path     host/worktree absolute path committed in docs
#   doc-line-ref          source line reference (info; line numbers rot)
#   doc-worktree-ref      doc says code lives "in this worktree"
#   doc-nonclaim          security-facing doc lost its "not audited" statement
#   license-missing       README is not paired with an MIT LICENSE file
#   tla-missing-config    a .tla model has no matching .cfg
#   tla-unrun             no run script/Makefile target references the .tla model
#   validation-key        docs/VALIDATION.md is missing a canonical count

function is_doc(path) {
    return path ~ /(^|\/)README\.md$/ || path ~ /(^|\/)docs\/[^\/]+\.md$/
}

function is_generated_doc(path) {
    return path ~ /docs\/SCAN_REPORT\.md$/
}

function is_current_state_doc(path) {
    return path ~ /docs\/(STATUS|REMAINING_WORK|AUDIT|X509|TLS_REVOCATION)\.md$/
}

function history_line(line) {
    return tolower(line) ~ /merged|merge|historical|at merge|previous|before|was |old /
}

function canonical(key) {
    return CANON[key] + 0
}

function has_canonical(key) {
    return (key in CANON)
}

function count_claim(path, lineno, line, key, value) {
    if (!has_canonical(key)) return
    if (value == canonical(key)) return
    add_finding("medium", "doc-stale-count", path, lineno,
        key " count is " value "; canonical is " canonical(key) " (docs/VALIDATION.md)")
}

function count_patterns(path, lineno, line,    m, seen) {
    if (history_line(line)) return
    seen = 0
    if (match(line, /([0-9]+)[ \t]*\/[ \t]*[0-9]+[ \t]+golden/, m)) {
        count_claim(path, lineno, line, "golden", m[1] + 0); seen = 1
    }
    if (!seen && match(line, /([0-9]+)[ \t]+golden/, m)) {
        count_claim(path, lineno, line, "golden", m[1] + 0); seen = 1
    }
    if (match(line, /([0-9]+)[ \t]+Swift/, m))
        count_claim(path, lineno, line, "swift", m[1] + 0)
    if (match(line, /([0-9]+)[ \t]*\/[ \t]*[0-9]+[ \t]+(Swift[ \t]+)?library/, m))
        count_claim(path, lineno, line, "swift", m[1] + 0)
    if (match(line, /TLS[^0-9\n]{0,30}([0-9]+)[ \t]*\/[ \t]*[0-9]+/, m))
        count_claim(path, lineno, line, "tls", m[1] + 0)
    if (match(line, /TLS[^0-9\n]{0,30}([0-9]+)[ \t]+checks/, m))
        count_claim(path, lineno, line, "tls", m[1] + 0)
    if (match(line, /TLS[^0-9\n]{0,50}checks[ \t]+([0-9]+)/, m))
        count_claim(path, lineno, line, "tls", m[1] + 0)
    if (match(line, /network[ \t]+([0-9]+)[ \t]+checks/, m))
        count_claim(path, lineno, line, "network", m[1] + 0)
    if (match(line, /([0-9]+)[ \t]+network[ \t]+checks/, m))
        count_claim(path, lineno, line, "network", m[1] + 0)
    if (match(line, /network[ \t]+checks?[ \t]+([0-9]+)/, m))
        count_claim(path, lineno, line, "network", m[1] + 0)
    if (match(line, /([0-9]+)[ \t]+keystore/, m))
        count_claim(path, lineno, line, "keystore", m[1] + 0)
    if (match(line, /([0-9]+)[ \t]+keystore[ \t]+checks/, m))
        count_claim(path, lineno, line, "keystore", m[1] + 0)
    if (match(line, /keystore[ \t]+checks?[ \t]+([0-9]+)/, m))
        count_claim(path, lineno, line, "keystore", m[1] + 0)
    if (match(line, /([0-9]+)[ \t]+(reasoned[ \t]+)?waivers/, m))
        count_claim(path, lineno, line, "waivers", m[1] + 0)
}

function assert_nonclaim(path, text,    t) {
    if (!is_current_state_doc(path)) return
    t = tolower(text)
    gsub(/\n/, " ", t)
    if (t ~ /not independently audited|not an audit|production-targeted|not a production|not audited|no independent audit/) return
    add_finding("medium", "doc-nonclaim", path, 1,
        "security-facing doc has no audit/non-production non-claim")
}

function scan_doc(path, L, n,    i, line, text, base, m) {
    text = ""
    for (i = 1; i <= n; i++) text = text tolower(L[i]) "\n"
    if (path ~ /(^|\/)README\.md$/) README_TEXT = text
    if (index(path, "docs/SCAN_REPORT.md") == 0 && index(path, "docs/VALIDATION.md") == 0)
        assert_nonclaim(path, text)

    for (i = 1; i <= n; i++) {
        line = L[i]
        if (line ~ /^[ \t]*```/) continue
        if (index(path, "docs/SCAN_REPORT.md") == 0 &&
            index(path, "docs/VALIDATION.md") == 0 &&
            index(path, "docs/EXECUTION_PLAN.md") == 0 &&
            index(path, "docs/ARC_CYCLES.md") == 0)
            count_patterns(path, i, line)

        if (tolower(line) ~ /production-ready|fully audited|is audited|has been audited|security audited|secure system|secure implementation/ &&
            tolower(line) !~ /not |never |no |do not|non-|without /)
            add_finding("high", "doc-audit-claim", path, i,
                "unqualified audit/production claim; use 'production-targeted, not audited'")

        if (match(line, /(\/Users\/|\/home\/[A-Za-z]|\/private\/var\/folders)/, m))
            add_finding("medium", "doc-absolute-path", path, i,
                "absolute host/worktree path in committed documentation")

        if (match(line, /[A-Za-z0-9_.\/-]+\.swift:[0-9]+/, m))
            add_finding("info", "doc-line-ref", path, i,
                "source line reference; cite the symbol instead (line numbers rot)")

        if (tolower(line) ~ /in (this|the)( [a-z0-9_-]+)? worktree/ &&
            tolower(line) !~ /separate|each|process/)
            add_finding("low", "doc-worktree-ref", path, i,
                "documentation points at an ephemeral worktree")
    }
}

BEGIN {
    findings = 0
    waived = 0
    delete CANON
    delete TLA
    delete CFG
    RUN_TEXT = ""
    DOC_TEXT = ""

    if (validation != "") {
        while ((getline line < validation) > 0) {
            key = ""
            if (match(line, /^[A-Za-z][A-Za-z0-9 \/_-]*:[ \t]*([0-9]+)/, m)) {
                key = tolower(line)
                sub(/:.*/, "", key)
                gsub(/[ \t]+$/, "", key)
            } else if (match(line, /^\|[ \t]*([A-Za-z][A-Za-z0-9 \/_-]*)[ \t]*\|[ \t]*([0-9]+)/, m)) {
                key = tolower(m[1])
                gsub(/[ \t]+$/, "", key)
                m[1] = m[2]
            }
            if (key == "") continue
            if (key ~ /golden/) CANON["golden"] = m[1] + 0
            else if (key ~ /swift/) CANON["swift"] = m[1] + 0
            else if (key ~ /tls/) CANON["tls"] = m[1] + 0
            else if (key ~ /network/) CANON["network"] = m[1] + 0
            else if (key ~ /keystore/) CANON["keystore"] = m[1] + 0
            else if (key ~ /waiver/) CANON["waivers"] = m[1] + 0
        }
        close(validation)
        if (length(CANON) > 0) {
            split("golden swift tls network keystore waivers", need, " ")
            for (k = 1; k <= 6; k++)
                if (!(need[k] in CANON))
                    add_finding("medium", "validation-key", validation, 1,
                        "missing canonical count: " need[k])
        }
    } else {
        add_finding("medium", "validation-key", "docs/VALIDATION.md", 1,
            "no validation file supplied; count checks disabled")
    }

    for (ai = 1; ai < ARGC; ai++) {
        path = ARGV[ai]
        if (path == "--") continue
        base = path
        sub(/^.*\//, "", base)
        if (base ~ /\.tla$/) {
            key = base
            sub(/\.tla$/, "", key)
            TLA[key] = path
            continue
        }
        if (base ~ /\.cfg$/) {
            key = base
            sub(/\.cfg$/, "", key)
            CFG[key] = path
            continue
        }
        if (path ~ /tests\/lisp\/[^\/]+\.lisp$/) {
            key = base
            sub(/\.lisp$/, "", key)
            LISP[key] = path
            continue
        }
        if (path ~ /tests\/expected\/[^\/]+\.(out|status)$/) {
            key = base
            ext = (base ~ /\.out$/) ? "out" : "status"
            sub(/\.(out|status)$/, "", key)
            EXPECT[key SUBSEP ext] = path
            continue
        }
        if (base == "LICENSE") {
            LICENSE_TEXT = ""
            while ((getline line < path) > 0) LICENSE_TEXT = LICENSE_TEXT line "\n"
            close(path)
            continue
        }
        if (base ~ /^run.*\.sh$/ || base == "Makefile") {
            while ((getline line < path) > 0) {
                RUN_TEXT = RUN_TEXT line "\n"
                DOC_TEXT = DOC_TEXT line "\n"
            }
            close(path)
            continue
        }
        if (!is_doc(path)) continue
        if (is_generated_doc(path)) continue

        n = 0
        while ((getline line < path) > 0) L[++n] = line
        close(path)
        scan_doc(path, L, n)
    }

    for (base in LISP) {
        if (!((base SUBSEP "out") in EXPECT) || !((base SUBSEP "status") in EXPECT))
            add_finding("medium", "test-pair", LISP[base], 1,
                base ".lisp is missing tests/expected/" base ".out or .status")
    }
    for (key in EXPECT) {
        split(key, parts, SUBSEP)
        if (!(parts[1] in LISP))
            add_finding("medium", "test-orphan", EXPECT[key], 1,
                "expected artifact has no tests/lisp/" parts[1] ".lisp")
    }

    if (README_TEXT != "" &&
        (LICENSE_TEXT == "" || tolower(README_TEXT) !~ /mit/))
        add_finding("medium", "license-missing", "README.md", 1,
            "README/License is not MIT; add LICENSE and a License section")

    for (base in TLA) {
        if (!(base in CFG))
            add_finding("medium", "tla-missing-config", TLA[base], 1,
                base ".tla has no matching .cfg")
        if (index(RUN_TEXT, base ".tla") == 0 && index(RUN_TEXT, base) == 0)
            add_finding("medium", "tla-unrun", TLA[base], 1,
                base ".tla is not referenced by any run script or Makefile target")
    }

    print_findings("Project consistency")
}
