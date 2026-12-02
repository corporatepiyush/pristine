# Shared helpers for the gawk static-analysis scanners.
# The scanners are intentionally heuristic: they are a senior-review aid, not
# a compiler. Findings must be reviewed, not blindly "fixed".
#
# Inline waivers
# --------------
# A line may waive one or more rules with a trailing comment:
#
#   foo() // scan:allow trap reviewed: the process must abort on I/O failure
#   foo() // scan:allow trap, process-escape the fixture exec is intentional
#
# `scan:allow` suppresses the named rule(s) on that line only. A comment of the
# form `// scan:allow-file RULE[, RULE] reason` suppresses the named rule(s)
# for the whole file; put it near the top so it is easy to review. The reason
# is mandatory: a directive without one produces an `invalid-waiver` finding
# instead of silently suppressing anything. Waivers never affect `high`
# severity accounting in the driver: waived findings are counted and printed
# separately so a suppression is always visible.
#
# Each scanner prints a `Waived: N` line and a `## Waived` section listing the
# per-rule counts, the first reason, and the first source location.

function load_file(path, Lines,    line, n) {
    n = 0
    while ((getline line < path) > 0) Lines[++n] = line
    close(path)
    waiver_scan_file(path, Lines, n)
    return n
}

# Return the // comment portion of a source line, respecting simple "..." and
# \" escapes. Returns "" when there is no line comment.
function line_comment(s,    i, n, c, inStr) {
    i = 1
    n = length(s)
    inStr = 0
    while (i <= n) {
        c = substr(s, i, 1)
        if (inStr) {
            if (c == "\\") i += 2
            else {
                if (c == "\"") inStr = 0
                i++
            }
            continue
        }
        if (c == "\"") { inStr = 1; i++; continue }
        if (c == "/" && substr(s, i, 2) == "//") return substr(s, i)
        i++
    }
    return ""
}

# Parse `// scan:allow[-file] RULE[, RULE...] reason` directives in Lines.
# Called automatically by load_file().
function waiver_scan_file(path, Lines, n,    i, c, m, scope, rest, m2, rules,
                          reason, parts, np, j, rid, bad, key, mm, s) {
    if (path in WV_FILE_LOADED) return
    WV_FILE_LOADED[path] = 1
    for (i = 1; i <= n; i++) {
        c = line_comment(Lines[i])
        if (c == "") continue
        if (!match(c, /^\/\/\/?[ \t]*scan:allow(-file)?[ \t]+(.*)$/, m)) continue
        scope = (m[1] == "-file") ? "file" : "line"
        rest = m[2]

        # Rule list is a comma-separated set of identifiers followed by at
        # least one space and the required reason text.
        if (!match(rest, /^([A-Za-z][A-Za-z0-9_-]*(,[ \t]*[A-Za-z][A-Za-z0-9_-]*)*)[ \t]+(.*)$/, m2)) {
            add_finding_raw("medium", "invalid-waiver", path, i,
                "scan:allow requires RULE[, RULE...] followed by a non-empty reason")
            continue
        }
        rules = m2[1]
        reason = trim(m2[3])
        np = split(rules, parts, ",")
        bad = 0
        for (j = 1; j <= np; j++) {
            rid = trim(parts[j])
            if (rid == "" || rid !~ /^[A-Za-z][A-Za-z0-9_-]*$/) bad = 1
        }
        if (bad || np == 0) {
            add_finding_raw("medium", "invalid-waiver", path, i,
                "scan:allow has a malformed rule list: `" rules "`")
            continue
        }
        if (reason == "" || reason ~ /^[ \t]*$/) {
            add_finding_raw("medium", "invalid-waiver", path, i,
                "scan:allow is missing a reason; waivers must state why the finding is safe")
            continue
        }
        if (length(reason) < 12 ||
            tolower(reason) ~ /^(todo|fixme|temporary|later|because|n\/a|none)\.?$/)
            add_finding_raw("medium", "weak-waiver", path, i,
                "scan:allow reason is too weak to review: `" reason "`")
        for (j = 1; j <= np; j++) {
            rid = trim(parts[j])
            if (scope == "file") {
                WV_FILE[path SUBSEP rid] = reason
            } else {
                WV_LINE[path SUBSEP i SUBSEP rid] = reason
            }
            if (!((path SUBSEP rid) in WV_SITE))
                WV_SITE[path SUBSEP rid] = path ":" i
        }
    }
}

# Non-suppressible finding used for malformed waivers.
function add_finding_raw(sev, cat, file, line, msg) {
    findings++
    F_SEV[findings] = sev
    F_CAT[findings] = cat
    F_FILE[findings] = file
    F_LINE[findings] = line
    F_MSG[findings] = msg
    SEV_COUNT[sev]++
    return 1
}

# Record a suppressed finding. Returns 1 when the rule is waived.
function waiver_lookup(file, line, rule,    key, reason) {
    key = file SUBSEP rule
    if (key in WV_FILE) {
        reason = WV_FILE[key]
    } else {
        key = file SUBSEP line SUBSEP rule
        if (!(key in WV_LINE)) return 0
        reason = WV_LINE[key]
    }
    waived++
    WAIVED_RULE[rule]++
    if (!(rule in WAIVED_REASON)) WAIVED_REASON[rule] = reason
    if (!(rule in WAIVED_SITE)) WAIVED_SITE[rule] = WV_SITE[file SUBSEP rule]
    return 1
}

# Add a finding unless the rule is waived on that line/file. `rid` defaults to
# the category, which is already the rule id for every scanner except DOD.
# Returns 1 when a finding was recorded, 0 when it was waived.
function add_finding(sev, cat, file, line, msg, rid) {
    if (rid == "") rid = cat
    if (waiver_lookup(file, line, rid)) return 0
    return add_finding_raw(sev, cat, file, line, msg)
}

# Remove comments and string literal contents for structural counting.
# `inBlock` is a caller-owned flag (0/1) carried across lines.
function strip_code(line,    s, inBlock) {
    s = line
    inBlock = (line ~ /\/\*/)
    # Whole-line block comment.
    if (s ~ /^[ \t]*\/\*/) return ""
    sub(/\/\/.*$/, "", s)
    gsub(/"(\\\\.|[^"\\])*"/, "\"\"", s)
    return s
}

function count_char(s, ch,    n, i) {
    n = 0
    for (i = 1; i <= length(s); i++) if (substr(s, i, 1) == ch) n++
    return n
}

function count_matches(s, re,    n, t) {
    n = 0
    t = s
    while (match(t, re)) {
        n++
        t = substr(t, RSTART + RLENGTH)
        if (RLENGTH == 0) break
    }
    return n
}

function short_path(file,    f) {
    f = file
    if (root != "" && substr(f, 1, length(root)) == root)
        f = substr(f, length(root) + 1)
    return f
}

function print_findings(title,    i, w, n, r, k, site) {
    print "# " title
    print ""
    print "Findings: " findings " (high=" SEV_COUNT["high"]+0 \
          ", medium=" SEV_COUNT["medium"]+0 ", low=" SEV_COUNT["low"]+0 \
          ", info=" SEV_COUNT["info"]+0 ")"
    print "Waived: " waived+0
    print ""
    for (i = 1; i <= findings; i++) {
        printf "- [%s] %s:%d — %s: %s\n", F_SEV[i], short_path(F_FILE[i]),
               F_LINE[i], F_CAT[i], F_MSG[i]
    }
    if (findings == 0) print "- No findings."
    print ""

    print "## Waived"
    print ""
    if (waived+0 == 0) {
        print "- None."
        print ""
        return
    }
    w = 0
    for (r in WAIVED_RULE) WAIVED_ORDER[++w] = r
    n = asort(WAIVED_ORDER)
    for (i = 1; i <= n; i++) {
        r = WAIVED_ORDER[i]
        site = WAIVED_SITE[r]
        site = short_path(site)
        printf "- `%s` × %d — %s (first: %s)\n", r, WAIVED_RULE[r],
               WAIVED_REASON[r], site
    }
    print ""
    # Do not leak ordering state into a second print_findings call.
    delete WAIVED_ORDER
}

function trim(s) {
    sub(/^[ \t\r\n]+/, "", s)
    sub(/[ \t\r\n]+$/, "", s)
    return s
}

# Function definition name, or "".
function def_name(line,    m) {
    if (match(line, /(^|[ \t])func[ \t]+([A-Za-z_][A-Za-z0-9_]*)/, m)) return m[2]
    if (line ~ /^[ \t]*init[ \t]*\(/) return "init"
    if (line ~ /^[ \t]*deinit[ \t]*\{/) return "deinit"
    return ""
}
