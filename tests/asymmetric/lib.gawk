# Shared gawk helpers for asymmetric tests.
# These suites validate properties a compiler/simple unit test cannot: process
# contracts, filesystem effects, generated-loop invariants, and output parsed
# with regex/text pipelines. Run with `gawk -M`.

function shq(s,    t) {
    t = s
    gsub(/'/, "'\\''", t)
    return "'" t "'"
}

function sh(cmd,    line, out) {
    out = ""
    cmd = cmd " 2>&1"
    while ((cmd | getline line) > 0) out = out line "\n"
    close(cmd)
    return out
}

function sh_out(cmd,    line, out) {
    out = ""
    while ((cmd | getline line) > 0) out = out line "\n"
    close(cmd)
    return out
}

function read_file(path,    line, out) {
    out = ""
    while ((getline line < path) > 0) out = out line "\n"
    close(path)
    return out
}

function write_file(path, text) {
    printf "%s", text > path
    close(path)
}

function file_size(path,    cmd, out) {
    cmd = "wc -c < " shq(path)
    out = sh(cmd)
    gsub(/[^0-9]/, "", out)
    return out + 0
}

function ok(name, cond, detail) {
    if (cond) {
        pass++
        if (verbose) print "ok   " name
    } else {
        fail++
        print "FAIL " name (detail == "" ? "" : ": " detail)
        failed = failed " " name
    }
}

function ok_match(name, text, re, detail) {
    if (text ~ re) { ok(name, 1); return 1 }
    ok(name, 0, (detail == "" ? "output did not match /" re "/" : detail) "\n--- output ---\n" text "--------------")
    return 0
}

function ok_not_match(name, text, re, detail) {
    if (text !~ re) { ok(name, 1); return 1 }
    ok(name, 0, (detail == "" ? "output unexpectedly matched /" re "/" : detail) "\n--- output ---\n" text "--------------")
    return 0
}

# run_lisp: writes prog to a file and returns output. `args` is prepended to
# the binary invocation (for --safe/--trusted/allowlists). Sets RUN_RC.
function run_lisp(bin, dir, tag, prog, args,    file, out, err, cmd, rc) {
    file = dir "/" tag ".lisp"
    out = dir "/" tag ".out"
    err = dir "/" tag ".err"
    write_file(file, prog)
    cmd = shq(bin) " " args " " shq(file) " >" shq(out) " 2>" shq(err)
    rc = system(cmd)
    RUN_RC = rc
    RUN_ERR = read_file(err)
    return read_file(out)
}

function run_expr(bin, dir, tag, expr, args,    out, err, cmd, rc) {
    out = dir "/" tag ".out"
    err = dir "/" tag ".err"
    cmd = shq(bin) " " args " -e " shq(expr) " >" shq(out) " 2>" shq(err)
    rc = system(cmd)
    RUN_RC = rc
    RUN_ERR = read_file(err)
    return read_file(out)
}

function finish(    summary) {
    summary = sprintf("asymmetric: %d passed, %d failed", pass, fail)
    print summary
    if (fail > 0) {
        print "failed:" failed
        exit 1
    }
    exit 0
}

function has_line(text, value,    n, a, i) {
    n = split(text, a, "\n")
    for (i = 1; i <= n; i++) if (a[i] == value) return 1
    return 0
}

function trim(s) {
    sub(/^[ \t\r\n]+/, "", s)
    sub(/[ \t\r\n]+$/, "", s)
    return s
}
