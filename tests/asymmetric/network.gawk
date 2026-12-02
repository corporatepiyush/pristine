# Network deadline and cancellation contract tests (work package N1).
#
# Every peer is Lisp itself: a loopback listener whose accepted stream never
# sends. Deadlines and elapsed bounds are measured inside the VM with
# sys.time/now-ms, so the assertions do not depend on gawk or shell clocks.
# A hang is a failure: each program runs under a hard watchdog that exits 124.

BEGIN {
    pass = 0; fail = 0; failed = ""; verbose = (ENVIRON["VERBOSE"] != "")
    if (bin == "" || tmp == "") {
        print "usage: gawk -v bin=... -v tmp=... -f network.gawk"
        exit 2
    }

    # --- read deadline against a silent peer ------------------------------
    prog = ";; one connection; the peer accepts and never sends.\n" \
           "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def ls (get info :stream))\n" \
           "(def port (get info :port))\n" \
           "(spawn (fn []\n" \
           "  (let [p (net/accept ls)]\n" \
           "    (sys.time/sleep 2000u64)\n" \
           "    (sys.io/close p))))\n" \
           "(def c (sys.io/open (str \"tcp://127.0.0.1:\" (to-str port)) 3u32 {:read-timeout-ms 150}))\n" \
           "(let [t0 (sys.time/now-ms)\n" \
           "      r (sys.io/read c (u8-array 8u64) 0u64 8u64)\n" \
           "      t1 (sys.time/now-ms)]\n" \
           "  (println \"TIMEOUT\" (is-err? r) r (- t1 t0)))\n" \
           ";; the timeout must have closed the stream, not left it parked.\n" \
           "(println \"AGAIN\" (sys.io/read c (u8-array 8u64) 0u64 8u64))\n" \
           "(sys.io/close c)\n" \
           "(sys.io/close ls)\n" \
           "(sys.time/sleep 300u64)\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "read-timeout", prog, "--trusted", 15)
    ok("read-timeout-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    line = prefixed_line(out, "TIMEOUT ")
    ok("read-timeout-is-error", line ~ /^TIMEOUT true /, "line=[" line "]")
    ok("read-timeout-code", line ~ /^TIMEOUT true \(err :timeout /, "line=[" line "]")
    ms = trailing_u64(line)
    ok("read-timeout-elapsed", ms >= 0 && ms < 900, "elapsed=" ms " line=[" line "]")
    ok_match("read-timeout-closes-stream", out, "AGAIN \\(err :closed ")
    ok("read-timeout-done", has_line(out, "DONE"), "got " trim(out))

    # --- explicit close cancels a parked reader ---------------------------
    prog = "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def ls (get info :stream))\n" \
           "(def port (get info :port))\n" \
           "(spawn (fn []\n" \
           "  (let [p (net/accept ls)]\n" \
           "    (sys.time/sleep 2000u64)\n" \
           "    (sys.io/close p))))\n" \
           "(def c (sys.io/open (str \"tcp://127.0.0.1:\" (to-str port)) 3u32 {:read-timeout-ms 5000}))\n" \
           "(spawn (fn []\n" \
           "  (let [r (sys.io/read c (u8-array 8u64) 0u64 8u64)]\n" \
           "    (println \"CLOSE\" (is-err? r) r))))\n" \
           "(sys.time/sleep 100u64)\n" \
           "(sys.io/close c)\n" \
           "(sys.time/sleep 300u64)\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "close-cancel", prog, "--trusted", 15)
    ok("close-cancel-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("close-cancel-error", out, "CLOSE true \\(err :closed ")
    ok("close-cancel-message", index(out, "stream closed while I/O pending") > 0,
       "got " trim(out))
    ok("close-cancel-once", count_prefix(out, "CLOSE ") == 1,
       "lines=" count_prefix(out, "CLOSE ") " got " trim(out))
    ok("close-cancel-done", has_line(out, "DONE"), "got " trim(out))

    # --- timeout descriptor soak ------------------------------------------
    # 200 read timeouts under a 64-descriptor limit. Every timed-out client
    # must close exactly once: a leaked fd fails the next socket allocation.
    prog = "(defn soak-once []\n" \
           "  (let [info (net/listen \"tcp://127.0.0.1:0\")]\n" \
           "    (let [ls (get info :stream)\n" \
           "          port (get info :port)]\n" \
           "      (let [c (sys.io/open (str \"tcp://127.0.0.1:\" (to-str port)) 3u32 {:read-timeout-ms 15})]\n" \
           "        (let [p (net/accept ls)\n" \
           "              r (sys.io/read c (u8-array 8u64) 0u64 8u64)]\n" \
           "          (sys.io/close p)\n" \
           "          (sys.io/close c)\n" \
           "          (sys.io/close ls)\n" \
           "          (is-err? r))))))\n" \
           "(def t0 (sys.time/now-ms))\n" \
           "(loop [i 0 bad 0]\n" \
           "  (if (= i 200)\n" \
           "    (println \"SOAK\" \"bad=\" bad \"ms=\" (- (sys.time/now-ms) t0))\n" \
           "    (recur (+ i 1) (if (soak-once) bad (+ bad 1)))))\n"
    out = run_lisp_ulimit(bin, tmp, "soak", prog, 120, 64)
    ok("soak-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("soak-all-timeouts", out, "SOAK bad= 0 ")

    # --- connect deadline / no hang ---------------------------------------
    # 192.0.2.1/24 is TEST-NET-1. Whether the environment blackholes or
    # rejects, the operation must finish well inside two seconds.
    prog = "(let [t0 (sys.time/now-ms)\n" \
           "      c (sys.io/open \"tcp://192.0.2.1:9\" 3u32 {:connect-timeout-ms 250})\n" \
           "      t1 (sys.time/now-ms)]\n" \
           "  (println \"CONNECT\" (is-err? c) c (- t1 t0)))\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "connect-nohang", prog, "--trusted", 10)
    ok("connect-nohang-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    line = prefixed_line(out, "CONNECT ")
    ok("connect-nohang-error", line ~ /^CONNECT true \(err :(timeout|connect-err) /,
       "line=[" line "]")
    ms = trailing_u64(line)
    ok("connect-nohang-elapsed", ms >= 0 && ms < 2000, "elapsed=" ms " line=[" line "]")
    ok("connect-nohang-done", has_line(out, "DONE"), "got " trim(out))

    # --- mixed sleep/read deadlines ---------------------------------------
    # A sleep timer (60 ms) and a read deadline (150 ms) share the heap. The
    # timer must fire first, the read on time, and a post-read sleep after it;
    # all three completions are single and in deadline order.
    prog = "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def ls (get info :stream))\n" \
           "(def port (get info :port))\n" \
           "(spawn (fn []\n" \
           "  (let [p (net/accept ls)]\n" \
           "    (sys.time/sleep 2000u64)\n" \
           "    (sys.io/close p))))\n" \
           "(spawn (fn [] (sys.time/sleep 60u64) (println \"MIXPRE\")))\n" \
           "(def c (sys.io/open (str \"tcp://127.0.0.1:\" (to-str port)) 3u32 {:read-timeout-ms 150}))\n" \
           "(let [t0 (sys.time/now-ms)\n" \
           "      r (sys.io/read c (u8-array 8u64) 0u64 8u64)\n" \
           "      t1 (sys.time/now-ms)]\n" \
           "  (println \"MIXREAD\" (is-err? r) r (- t1 t0)))\n" \
           "(spawn (fn [] (sys.time/sleep 40u64) (println \"MIXPOST\")))\n" \
           "(sys.time/sleep 120u64)\n" \
           "(sys.io/close c)\n" \
           "(sys.io/close ls)\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "mixed-deadlines", prog, "--trusted", 20)
    ok("mixed-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    line = prefixed_line(out, "MIXREAD ")
    ok("mixed-read-timeout", line ~ /^MIXREAD true \(err :timeout /, "line=[" line "]")
    ms = trailing_u64(line)
    ok("mixed-read-elapsed", ms >= 100 && ms < 900, "elapsed=" ms " line=[" line "]")
    ok("mixed-both-complete", count_prefix(out, "MIXPRE") == 1 && count_prefix(out, "MIXPOST") == 1,
       "got " trim(out))
    ok("mixed-order",
       index(out, "MIXPRE") > 0 && index(out, "MIXPRE") < index(out, "MIXREAD") \
       && index(out, "MIXREAD") < index(out, "MIXPOST"),
       "got " trim(out))
    ok("mixed-done", has_line(out, "DONE"), "got " trim(out))

    # --- many timers -------------------------------------------------------
    # 500 concurrent sleepers with 2 ms-staggered deadlines. Every timer must
    # fire exactly once, in deadline order, and the process must exit 0.
    prog = "(defn spawn-sleeper [i]\n" \
           "  (spawn (fn []\n" \
           "    (sys.time/sleep (+ 20 (* 2 i)))\n" \
           "    (println \"TICK\" i))))\n" \
           "(loop [i 0]\n" \
           "  (if (= i 500)\n" \
           "    (do (sys.time/sleep 1500u64) (println \"DONE\"))\n" \
           "    (do (spawn-sleeper i) (recur (+ i 1)))))\n"
    out = run_lisp_timeout(bin, tmp, "many-timers", prog, "--trusted", 30)
    ok("many-timer-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    tn = split(out, tick_lines, "\n")
    tick_count = 0
    tick_expect = 0
    tick_order = 1
    for (ti = 1; ti <= tn; ti++) {
        if (match(tick_lines[ti], /^TICK ([0-9]+)$/, tm)) {
            tick_count++
            if (tm[1] + 0 != tick_expect) tick_order = 0
            tick_expect++
        }
    }
    ok("many-timer-count", tick_count == 500, "ticks=" tick_count)
    ok("many-timer-order", tick_order, "first mismatch at " tick_expect)
    ok("many-timer-done", has_line(out, "DONE"), "got " trim(out))

    # --- declarative passthrough ------------------------------------------
    prog = "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def ls (get info :stream))\n" \
           "(def port (get info :port))\n" \
           "(spawn (fn []\n" \
           "  (let [p (net/accept ls)]\n" \
           "    (sys.time/sleep 2000u64)\n" \
           "    (sys.io/close p))))\n" \
           "(let [c (connect (str \"tcp://127.0.0.1:\" (to-str port)) {:timeout-ms 150})]\n" \
           "  (let [r (sys.io/read c (u8-array 8u64) 0u64 8u64)]\n" \
           "    (println \"DECL\" (is-err? r) r))\n" \
           "  (sys.io/close c))\n" \
           "(sys.io/close ls)\n" \
           "(sys.time/sleep 300u64)\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "declarative", prog, "--trusted", 15)
    ok("declarative-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok_match("declarative-timeout", out, "DECL true \\(err :timeout ")
    ok("declarative-done", has_line(out, "DONE"), "got " trim(out))

    # `{}` and nil are allowed; connect must still succeed.
    prog = "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def ls (get info :stream))\n" \
           "(def port (get info :port))\n" \
           "(let [uri (str \"tcp://127.0.0.1:\" (to-str port))]\n" \
           "  (let [a (connect uri {})]\n" \
           "    (println \"EMPTY\" (is-err? a))\n" \
           "    (sys.io/close a))\n" \
           "  (let [b (connect uri nil)]\n" \
           "    (println \"NIL\" (is-err? b))\n" \
           "    (sys.io/close b)))\n" \
           "(sys.time/sleep 200u64)\n" \
           "(sys.io/close ls)\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "empty-options", prog, "--trusted", 15)
    ok("empty-options-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("empty-options-map", has_line(out, "EMPTY false"), "got " trim(out))
    ok("empty-options-nil", has_line(out, "NIL false"), "got " trim(out))

    # --- operation-specific timeout wins over the fallback ----------------
    prog = "(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
           "(def ls (get info :stream))\n" \
           "(def port (get info :port))\n" \
           "(spawn (fn []\n" \
           "  (let [p (net/accept ls)]\n" \
           "    (sys.time/sleep 2000u64)\n" \
           "    (sys.io/close p))))\n" \
           "(def c (sys.io/open (str \"tcp://127.0.0.1:\" (to-str port)) 3u32\n" \
           "                     {:timeout-ms 2000u64 :read-timeout-ms 100u64}))\n" \
           "(let [t0 (sys.time/now-ms)\n" \
           "      r (sys.io/read c (u8-array 8u64) 0u64 8u64)\n" \
           "      t1 (sys.time/now-ms)]\n" \
           "  (println \"OVERRIDE\" (is-err? r) r (- t1 t0)))\n" \
           "(sys.io/close c)\n" \
           "(sys.io/close ls)\n" \
           "(sys.time/sleep 300u64)\n" \
           "(println \"DONE\")\n"
    out = run_lisp_timeout(bin, tmp, "override", prog, "--trusted", 15)
    ok("override-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    line = prefixed_line(out, "OVERRIDE ")
    ok("override-error", line ~ /^OVERRIDE true \(err :timeout /, "line=[" line "]")
    ms = trailing_u64(line)
    ok("override-elapsed", ms >= 0 && ms < 700, "elapsed=" ms " line=[" line "]")

    # --- invalid option maps ----------------------------------------------
    bad[1] = "mem-options"
    invprog[1] = "(println (sys.io/open \"mem://n1\" 3u32 {:timeout-ms 1}))\n"
    bad[2] = "file-options"
    invprog[2] = "(println (sys.io/open \"file://" tmp "/n1.txt\" 14u32 {:timeout-ms 1}))\n"
    bad[3] = "unknown-key"
    invprog[3] = "(println (sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:no-such-option 1}))\n"
    bad[4] = "negative-value"
    invprog[4] = "(println (sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:timeout-ms -1}))\n"
    bad[5] = "string-value"
    invprog[5] = "(println (sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:timeout-ms \"150\"}))\n"
    bad[6] = "float-value"
    invprog[6] = "(println (sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:read-timeout-ms 1.5}))\n"
    bad[7] = "non-map-options"
    invprog[7] = "(println (sys.io/open \"tcp://127.0.0.1:9\" 3u32 7u64))\n"
    bad[8] = "declarative-unknown-key"
    invprog[8] = "(println (connect \"tcp://127.0.0.1:9\" {:no-such-option 1}))\n"
    for (i = 1; i <= 8; i++) {
        out = run_expr(bin, tmp, "invalid-" bad[i], invprog[i], "--trusted")
        ok("invalid-option-status-" bad[i], RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
        ok_match("invalid-option-" bad[i], out, "^\\(err :invalid-option ")
    }

    finish()
}

# First output line starting with `prefix`, or "".
function prefixed_line(text, prefix,    n, a, i) {
    n = split(text, a, "\n")
    for (i = 1; i <= n; i++) if (index(a[i], prefix) == 1) return a[i]
    return ""
}

# Trailing `<digits>u64` from a printed line, or -1.
function trailing_u64(line,    m) {
    if (match(line, /([0-9]+)u64$/, m)) return m[1] + 0
    return -1
}

function count_prefix(text, prefix,    n, a, i, c) {
    c = 0
    n = split(text, a, "\n")
    for (i = 1; i <= n; i++) if (index(a[i], prefix) == 1) c++
    return c
}

# Runs a Lisp program with a hard wall-clock timeout. A child that outlives
# `seconds` is killed and the call returns 124, so a blocking regression fails
# the suite instead of stalling it. Kept local to this suite (process.gawk has
# its own copy) so lib.gawk stays shared-only.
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

# Same watchdog contract as process.gawk's run_lisp_timeout, plus a hard
# descriptor limit for the child. A leak makes it fail at allocation rather
# than merely reporting a number, which is the point of the soak.
function run_lisp_ulimit(bin, dir, tag, prog, seconds, limit,    file, out, err, wrapper, timeout, rc) {
    file = dir "/" tag ".lisp"
    out = dir "/" tag ".out"
    err = dir "/" tag ".err"
    timeout = dir "/" tag ".timeout"
    write_file(file, prog)
    system("rm -f " shq(timeout))
    wrapper = dir "/" tag ".sh"
    write_file(wrapper,
        "#!/bin/sh\n" \
        "ulimit -n " limit " 2>/dev/null || exit 97\n" \
        shq(bin) " --trusted " shq(file) " >" shq(out) " 2>" shq(err) " &\n" \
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
