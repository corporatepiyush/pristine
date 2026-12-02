#!/usr/bin/env -S gawk -E
#
# gawk-only static-analysis driver. No bash orchestration: file discovery,
# scanner invocation, report assembly, timestamping, and the CI exit code all
# happen here. Run with:
#
#   ./tools/scan.gawk --write
#   ./tools/scan.gawk --fail-on-high
#   ./tools/scan.gawk Sources/PristineCore/PristineCore.swift
#
# `-E` (--exec) stops gawk option parsing, so flags after the script name are
# handled by this program instead of being consumed by gawk itself.
#
# The individual scanners remain separate .gawk files so their views are
# reviewable; this driver only composes them.

function q(s,    t) {
    t = s
    gsub(/'/, "'\\''", t)
    return "'" t "'"
}

function die(msg) {
    print "scan: " msg > "/dev/stderr"
    exit 2
}

function usage() {
    print "Usage: ./tools/scan.gawk [--write] [--fail-on-high] [path ...]"
    print "  --write         write docs/SCAN_REPORT.md"
    print "  --fail-on-high  exit 1 if any high-severity finding is present"
    print "  default paths   Sources Tools"
    exit 0
}

function addline(s) {
    REPORT[++reportLines] = s
}

function gather(    cmd, line, n, i) {
    cmd = "find"
    for (i = 1; i <= nt; i++) cmd = cmd " " q(TARGET[i])
    cmd = cmd " -type f -name '*.swift' ! -path '*/fixtures/*' 2>/dev/null"
    n = 0
    while ((cmd | getline line) > 0) FILES[++n] = line
    close(cmd)
    if (n == 0) die("no Swift files found under the requested paths")
    n = asort(FILES)
    nf = n
}

function gather_project(    cmd, line, n) {
    cmd = "find " q(root "/README.md") " " q(root "/LICENSE") " " q(root "/Makefile") " " \
          q(root "/Package.swift") " " q(root "/docs") " " q(root "/specs/tla") " " \
          q(root "/tests/lisp") " " q(root "/tests/expected") \
          " -type f ! -path '*/SCAN_REPORT.md' 2>/dev/null"
    n = 0
    while ((cmd | getline line) > 0) PFILES[++n] = line
    close(cmd)
    if (n == 0) return
    n = asort(PFILES)
    np = n
}

function run_project_scanner(name, locale,    cmd, tmp, line, status, i, files, n, m) {
    tmp = sprintf("%s/pristine-scan-%d-%s.tmp",
                  (ENVIRON["TMPDIR"] == "" ? "/tmp" : ENVIRON["TMPDIR"]),
                  PROCINFO["pid"], name)
    files = ""
    for (i = 1; i <= np; i++) files = files " " q(PFILES[i])
    cmd = (locale == "" ? "" : "LC_ALL=C ") \
        "gawk -v root=" q(root "/") \
        " -v validation=" q(root "/docs/VALIDATION.md") \
        " -f " q(scanDir "/lib.gawk") \
        " -f " q(scanDir "/" name ".gawk") \
        " --" files " > " q(tmp) " 2>&1"
    status = system(cmd)
    addline("## PROJECT")
    addline("")
    if (status != 0) {
        addline("Scanner failed with status " status ".")
        addline("")
    }
    while ((getline line < tmp) > 0) {
        addline(line)
        if (line ~ /^- \[high\]/) highCount++
        if (match(line, /^Waived: ([0-9]+)/, m)) waivedCount += m[1] + 0
    }
    close(tmp)
    system("rm -f " q(tmp))
    addline("")
}

function run_scanner(name, locale,    cmd, tmp, line, status, i, files, n, m) {
    tmp = sprintf("%s/pristine-scan-%d-%s.tmp",
                  (ENVIRON["TMPDIR"] == "" ? "/tmp" : ENVIRON["TMPDIR"]),
                  PROCINFO["pid"], name)
    files = ""
    for (i = 1; i <= nf; i++) files = files " " q(FILES[i])
    cmd = (locale == "" ? "" : "LC_ALL=C ") \
        "gawk -v root=" q(root "/") \
        " -f " q(scanDir "/lib.gawk") \
        " -f " q(scanDir "/" name ".gawk") \
        " --" files " > " q(tmp) " 2>&1"
    status = system(cmd)
    addline("## " toupper(name))
    addline("")
    if (status != 0) {
        addline("Scanner failed with status " status ".")
        addline("")
    }
    while ((getline line < tmp) > 0) {
        addline(line)
        # Count active findings only. Waived findings are printed by each
        # scanner on a `Waived: N` line and excluded from the gate.
        if (line ~ /^- \[high\]/) highCount++
        if (match(line, /^Waived: ([0-9]+)/, m)) waivedCount += m[1] + 0
    }
    close(tmp)
    system("rm -f " q(tmp))
    addline("")
}

BEGIN {
    root = (ENVIRON["PWD"] == "" ? "." : ENVIRON["PWD"])
    out = ""
    writeReport = 0
    failHigh = 0
    nt = 0
    stopOptions = 0
    for (i = 1; i < ARGC; i++) {
        a = ARGV[i]
        if (!stopOptions && a == "--") { stopOptions = 1; continue }
        if (!stopOptions && (a == "-h" || a == "--help")) usage()
        if (!stopOptions && a == "--write") { writeReport = 1; continue }
        if (!stopOptions && a == "--fail-on-high") { failHigh = 1; continue }
        if (!stopOptions && a ~ /^--root=/) { root = substr(a, 8); continue }
        if (!stopOptions && a ~ /^--out=/) { out = substr(a, 7); continue }
        TARGET[++nt] = a
    }
    sub(/\/+$/, "", root)
    if (root == "") root = "/"
    if (nt == 0) { TARGET[1] = "Sources"; TARGET[2] = "Tools"; nt = 2 }
    if (out == "") out = root "/docs/SCAN_REPORT.md"
    scanDir = root "/tools/scan"

    highCount = 0
    waivedCount = 0
    reportLines = 0
    addline("# PRISTINE static analysis")
    addline("")
    addline("Generated " strftime("%Y-%m-%dT%H:%M:%SZ", systime(), 1) \
             " by `tools/scan.gawk`.")
    addline("This is a review queue, not a proof; ownership-transfer findings are prompts.")
    addline("")
    addline("## Inventory")
    addline("")
    addline("```")
    gather()
    for (i = 1; i <= nf; i++) {
        lines = 0
        while ((getline line < FILES[i]) > 0) lines++
        close(FILES[i])
        f = FILES[i]
        if (substr(f, 1, length(root) + 1) == root "/")
            f = substr(f, length(root) + 2)
        addline(sprintf("%6d %s", lines, f))
    }
    addline("```")
    addline("")

    run_scanner("inventory", "")
    run_scanner("callgraph", "")
    run_scanner("resources", "")
    run_scanner("security", "")
    run_scanner("hotpath", "")
    run_scanner("deadcode", "")
    run_scanner("dod_scan", "C")
    gather_project()
    run_project_scanner("project_scan", "")

    addline("## Waiver summary")
    addline("")
    addline("Waived findings excluded from severity counts: " waivedCount)
    addline("Active high-severity findings: " highCount)
    addline("")

    if (writeReport) {
        parent = out
        sub(/\/[^\/]*$/, "", parent)
        if (parent != "" && parent != out) system("mkdir -p " q(parent))
        for (i = 1; i <= reportLines; i++) print REPORT[i] > out
        close(out)
        print "wrote " out
    } else {
        for (i = 1; i <= reportLines; i++) print REPORT[i]
    }

    if (failHigh && highCount > 0) {
        print "scan: " highCount " high-severity finding(s) (" waivedCount " waived, not counted)" > "/dev/stderr"
        exit 1
    }
    if (waivedCount > 0)
        print "scan: " waivedCount " finding(s) waived by inline scan:allow" > "/dev/stderr"
    exit 0
}
