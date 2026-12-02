# Process / CLI / policy contract tests.
# These are deliberately outside the language: exit codes, stderr separation,
# allowlist canonicalization, symlink escapes, and clean failure on hostile
# input. Output is parsed with regex captures rather than expected-file diffs.

BEGIN {
    pass = 0; fail = 0; failed = ""; verbose = (ENVIRON["VERBOSE"] != "")
    if (bin == "" || tmp == "") { print "usage: gawk -v bin=... -v tmp=... -f process.gawk"; exit 2 }
    system("mkdir -p " shq(tmp "/allowed") " " shq(tmp "/outside"))
    write_file(tmp "/allowed/inside.txt", "inside\n")
    write_file(tmp "/outside/secret.txt", "secret\n")
    system("ln -sf " shq(tmp "/outside/secret.txt") " " shq(tmp "/allowed/escape.txt"))

    # --- CLI surface -------------------------------------------------------
    out = sh(shq(bin) " --version")
    ok_match("version", out, "pristine 0\\.5\\.0")
    out = sh(shq(bin) " --help")
    ok_match("help-safe", out, "--safe")
    ok_match("help-trusted", out, "--trusted")
    ok_match("help-allow", out, "--allow-read DIR")
    ok_match("help-exit", out, "Usage:")

    out = run_expr(bin, tmp, "arith", "(+ 1 2)", "--trusted")
    ok("arith-value", trim(out) == "3", "got [" trim(out) "]")

    out = run_expr(bin, tmp, "divzero", "(/ 1 0)", "--trusted")
    ok_match("divzero-error", out, "^\\(err :div-by-zero ")
    ok("divzero-status", RUN_RC == 1, "rc=" RUN_RC)

    out = run_expr(bin, tmp, "strict", "(println (/ 1 0))", "--strict-errors")
    ok("strict-status", RUN_RC == 1, "rc=" RUN_RC)
    ok_match("strict-stderr", RUN_ERR, "error value\\(s\\) observed")
    ok_match("strict-stdout", out, "\\(err :div-by-zero ")

    # --- safe filesystem ---------------------------------------------------
    prog = "(println (is-err? (sys.io/open \"file:///etc/passwd\" 1u32)))\n"
    out = run_lisp(bin, tmp, "safe-etc", prog, "--safe")
    ok("safe-default-file", has_line(out, "true"), "got " trim(out))

    out = run_lisp(bin, tmp, "trusted-etc", prog, "--trusted")
    ok("trusted-file", has_line(out, "false"), "got " trim(out))

    prog = "(println (is-err? (sys.io/open \"file://" tmp "/allowed/inside.txt\" 1u32)))\n"
    out = run_lisp(bin, tmp, "allow-read", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("allow-read-root", has_line(out, "false"), "got " trim(out))

    prog = "(println (is-err? (sys.io/open \"file://" tmp "/outside/secret.txt\" 1u32)))\n"
    out = run_lisp(bin, tmp, "deny-outside", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("deny-outside-root", has_line(out, "true"), "got " trim(out))

    prog = "(println (is-err? (sys.io/open \"file://" tmp "/allowed/../outside/secret.txt\" 1u32)))\n"
    out = run_lisp(bin, tmp, "deny-dotdot", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("deny-dotdot", has_line(out, "true"), "got " trim(out))

    prog = "(println (is-err? (sys.io/open \"file://" tmp "/allowed/escape.txt\" 1u32)))\n"
    out = run_lisp(bin, tmp, "deny-symlink", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("deny-symlink-escape", has_line(out, "true"), "got " trim(out))

    prog = "(println (is-err? (sys.io/open \"file://" tmp "/outside/new.txt\" 14u32)))\n"
    out = run_lisp(bin, tmp, "deny-write", prog, "--safe --allow-read " shq(tmp "/outside"))
    ok("write-needs-write-root", has_line(out, "true"), "got " trim(out))

    prog = "(do (def s (sys.io/open \"file://" tmp "/outside/new.txt\" 14u32)) (def b (str->u8 \"hello\")) (sys.io/write s b 0u64 (len b)) (sys.io/close s) (println true))\n"
    out = run_lisp(bin, tmp, "allow-write", prog, "--safe --allow-write " shq(tmp "/outside"))
    ok("allow-write-root", has_line(out, "true"), "got " trim(out))
    ok("write-content", trim(read_file(tmp "/outside/new.txt")) == "hello", "content mismatch")
    mode = trim(sh_out("stat -c '%a' " shq(tmp "/outside/new.txt") " 2>/dev/null"))
    if (mode !~ /^[0-7]+$/) mode = trim(sh_out("stat -f '%Lp' " shq(tmp "/outside/new.txt") " 2>/dev/null"))
    ok("created-file-not-world-writable", length(mode) == 3 && substr(mode, 3, 1) !~ /[2367]/, "mode=" mode)

    # --- declarative I/O uses the same policy without handle plumbing ------
    inside = "file://" tmp "/allowed/inside.txt"
    prog = "(println (is-err? (read \"" inside "\")))\n"
    out = run_lisp(bin, tmp, "declarative-read-allow", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("declarative-read-allow", has_line(out, "false"), "got " trim(out))

    prog = "(println (is-err? (read \"file:///etc/passwd\")))\n"
    out = run_lisp(bin, tmp, "declarative-read-deny", prog, "--safe")
    ok("declarative-read-deny", has_line(out, "true"), "got " trim(out))

    prog = "(println (is-err? (lines \"file://" tmp "/allowed/escape.txt\")))\n"
    out = run_lisp(bin, tmp, "declarative-lines-symlink", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("declarative-lines-symlink", has_line(out, "true"), "got " trim(out))

    prog = "(println (is-err? (read \"" inside "\" {:limit 1})))\n"
    out = run_lisp(bin, tmp, "declarative-limit", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("declarative-limit", has_line(out, "true"), "got " trim(out))

    prog = "(println (len (iter/into-array (lines \"" inside "\"))))\n"
    out = run_lisp(bin, tmp, "declarative-lines", prog, "--safe --allow-read " shq(tmp "/allowed"))
    ok("declarative-lines", has_line(out, "1u64"), "got " trim(out))

    # --- regular-file contract in trusted mode ----------------------------
    # read/read-bytes/lines are whole-file/regular-file forms. A FIFO must be
    # rejected without blocking open(2); the wrapper enforces a short timeout
    # so a regression fails instead of stalling the suite.
    system("rm -f " shq(tmp "/fifo"))
    ok("trusted-fifo-created", system("mkfifo " shq(tmp "/fifo")) == 0)
    prog = "(println (is-err? (read \"file://" tmp "/fifo\"))" \
           " (is-err? (read-bytes \"file://" tmp "/fifo\"))" \
           " (is-err? (lines \"file://" tmp "/fifo\")))\n"
    out = run_lisp_timeout(bin, tmp, "trusted-fifo", prog, "--trusted", 5)
    ok("trusted-fifo-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("trusted-fifo-errors", has_line(out, "true true true"), "got " trim(out))

    # --- safe network ------------------------------------------------------
    out = run_expr(bin, tmp, "safe-bind", "(println (is-err? (net/listen \"tcp://127.0.0.1:0\")))", "--safe")
    ok("safe-deny-bind", has_line(out, "true"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-bind-ok", "(println (is-err? (net/listen \"tcp://127.0.0.1:0\")))", "--safe --allow-bind 127.0.0.1:*")
    ok("safe-allow-bind", has_line(out, "false"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-connect", "(println (is-err? (connect \"tcp://127.0.0.1:9\")))", "--safe")
    ok("safe-deny-connect", has_line(out, "true"), "got " trim(out))
    prog = "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def port (get info :port))\n" \
           "(def c (connect (str \"tcp://127.0.0.1:\" (to-str port))))\n" \
           "(def s (net/accept (get info :stream)))\n" \
           "(sys.io/write c (str->u8 \"ok\") 0u64 2u64)\n" \
           "(def b (u8-array 8u64))\n" \
           "(def n (sys.io/read s b 0u64 8u64))\n" \
           "(println \"CONNECT\" (is-err? c) n (u8->str b n))\n" \
           "(sys.io/close c)\n" \
           "(sys.io/close s)\n"
    out = run_lisp(bin, tmp, "safe-connect-echo", prog,
                   "--safe --allow-bind 127.0.0.1:* --allow-host 127.0.0.1:*")
    ok("safe-connect-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("safe-connect-echo", has_line(out, "CONNECT false 2u64 ok"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-tls", "(println (is-err? (tls/connect \"tls://127.0.0.1:1\")))", "--safe")
    ok("safe-deny-tls", has_line(out, "true"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-insecure", "(println (is-err? (tls/connect \"tls://127.0.0.1:1\" {:insecure true})))", "--safe --allow-host 127.0.0.1:1")
    ok("safe-deny-insecure", has_line(out, "true"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-rng", "(println (is-err? (crypto/random 2000000u64)))", "--safe")
    ok("safe-rng-cap", has_line(out, "true"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-kdf", "(println (is-err? (crypto/argon2id (str->u8 \"p\") (str->u8 \"12345678\") 1u64 2000000u64 1u64 32u64)))", "--safe")
    ok("safe-argon2-cap", has_line(out, "true"), "got " trim(out))
    out = run_expr(bin, tmp, "safe-rsa", "(println (is-err? (crypto/rsa-keygen 16384u64)))", "--safe")
    ok("safe-rsa-cap", has_line(out, "true"), "got " trim(out))

    # --- FFI and raw pointers ---------------------------------------------
    prog = "(def-c-lib cstd nil (:strlen :u64 [:cstr] \"strlen\"))\n(println true)\n"
    out = run_lisp(bin, tmp, "ffi-deny", prog, "")
    ok("safe-default-ffi-status", RUN_RC == 1, "rc=" RUN_RC)
    ok_match("safe-default-ffi-error", out, "policy-denied|disabled in safe mode")

    out = run_lisp(bin, tmp, "ffi-allow", prog, "--safe --allow-ffi")
    ok("ffi-allow-status", RUN_RC == 0, "rc=" RUN_RC " out=" trim(out))
    ok("ffi-allow-value", has_line(out, "true"), "got " trim(out))

    prog = "(do (def-struct P [x :u64]) (def p (P 1)) (println (is-err? (struct/ptr p))))\n"
    out = run_lisp(bin, tmp, "ptr-deny", prog, "--safe")
    ok("safe-deny-struct-ptr", has_line(out, "true"), "got " trim(out))
    out = run_lisp(bin, tmp, "ptr-allow", prog, "--trusted")
    ok("trusted-struct-ptr", has_line(out, "false"), "got " trim(out))

    # --- argument validation ----------------------------------------------
    out = sh(shq(bin) " --allow-read")
    ok("missing-arg-status", system(shq(bin) " --allow-read >/dev/null 2>&1") == 2)
    ok_match("missing-arg-message", out, "requires a value")
    out = sh(shq(bin) " --allow-host ::bad")
    ok("bad-endpoint-status", system(shq(bin) " --allow-host ::bad >/dev/null 2>&1") == 2)
    ok_match("bad-endpoint-message", out, "expected host")

    # --- hostile source ----------------------------------------------------
    out = run_lisp(bin, tmp, "malformed", "(+ 1\n", "--trusted")
    ok("malformed-status", RUN_RC == 1, "rc=" RUN_RC)
    ok_match("malformed-error", out, "\\(err :syntax-error ")

    deep = ""
    for (i = 0; i < 3000; i++) deep = deep "("
    deep = deep "1"
    for (i = 0; i < 3000; i++) deep = deep ")"
    out = run_lisp(bin, tmp, "deep", deep "\n", "--safe")
    ok("deep-reader-no-crash", RUN_RC == 1, "rc=" RUN_RC)
    ok_match("deep-reader-error", out, "\\(err :(syntax|compile)-error ")
    ok("deep-reader-not-signal", RUN_RC < 128, "rc=" RUN_RC)

    huge = "(println (+ 1"
    for (i = 0; i < 300; i++) huge = huge " 1"
    huge = huge "))\n"
    out = run_lisp(bin, tmp, "huge-call", huge, "--trusted")
    ok("huge-call-clean-status", RUN_RC == 1, "rc=" RUN_RC)
    ok_match("huge-call-clean-error", out, "compile-error")
    ok("huge-call-not-signal", RUN_RC < 128, "rc=" RUN_RC)

    system("printf '\\377' > " shq(tmp "/bad-utf8.lisp"))
    out = sh(shq(bin) " --trusted " shq(tmp "/bad-utf8.lisp") " 2>&1")
    ok_match("invalid-utf8", out, "not valid UTF-8")

    out = sh(shq(bin) " --trusted " shq(tmp) " 2>&1")
    ok_match("directory-input", out, "is a directory")
    out = sh(shq(bin) " --trusted " shq(tmp "/missing.lisp") " 2>&1")
    ok_match("missing-input", out, "No such file")

    # --- REPL and stderr separation ---------------------------------------
    out = sh("printf '(+ 1 2)\\n' | " shq(bin) " --repl 2>&1")
    ok_match("repl-eval", out, "3\\n")
    out = run_expr(bin, tmp, "strict-sep", "(println (/ 1 0))", "--strict-errors")
    ok_not_match("strict-error-not-on-stdout", out, "error value\\(s\\) observed")

    # --- environment-driven reader bound ----------------------------------
    deep32 = ""
    for (i = 0; i < 40; i++) deep32 = deep32 "("
    deep32 = deep32 "1"
    for (i = 0; i < 40; i++) deep32 = deep32 ")"
    write_file(tmp "/deep32.lisp", deep32 "\n")
    out = sh("PRISTINE_READER_MAX_DEPTH=32 " shq(bin) " --trusted " shq(tmp "/deep32.lisp") " 2>&1")
    ok_match("env-depth-parse", out, "\\(err :syntax-error ")

    finish()
}

# Runs a Lisp program with a hard wall-clock timeout. If the child outlives
# `seconds`, the watchdog kills it and the call returns 124 so a blocking
# regression fails the suite instead of stalling it.
function run_lisp_timeout(bin, dir, tag, prog, args, seconds,    file, out, err, wrapper, timeout, rc) {
    file = dir "/" tag ".lisp"
    out = dir "/" tag ".out"
    err = dir "/" tag ".err"
    timeout = dir "/" tag ".timeout"
    write_file(file, prog)
    system("rm -f " shq(timeout))
    wrapper = dir "/" tag ".sh"
    write_file(wrapper,
        "#!/bin/sh\n" \
        shq(bin) " " args " " shq(file) " >" shq(out) " 2>" shq(err) " &\n" \
        "pid=$!\n" \
        "( sleep " seconds "; touch " shq(timeout) "; kill -9 $pid 2>/dev/null ) >/dev/null 2>&1 &\n" \
        "watcher=$!\n" \
        "wait $pid\n" \
        "rc=$?\n" \
        "kill $watcher 2>/dev/null\n" \
        "wait $watcher 2>/dev/null\n" \
        "if [ -f " shq(timeout) " ]; then exit 124; fi\n" \
        "exit $rc\n")
    rc = system("sh " shq(wrapper) " >/dev/null 2>&1")
    RUN_RC = rc
    RUN_ERR = read_file(err)
    return read_file(out)
}
