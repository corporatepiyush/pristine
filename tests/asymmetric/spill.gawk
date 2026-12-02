# tests/asymmetric/spill.gawk
#
# Asymmetric validation for compiler spilling.  Unlike the golden tests, this
# script does not trust expected output committed next to the program: it
# *generates* a large Lisp program, computes the required values independently
# in gawk, runs the interpreter, and compares labelled output.
#
# Usage (from the repository root):
#   gawk -M -f tests/asymmetric/spill.gawk .build/release/pristine
#
# Covered invariants:
#   * 1600 computed locals across 40 nested scopes compile and read back
#     (the outer function exceeds the 250-register window and spills).
#   * every scope's value chain is checked against a closed form.
#   * a loop/recur counter and accumulator stored in spilled loop slots run
#     for 60000 iterations (>= 50k) and land on the exact sum/end state.
#   * a closure capturing a *spilled* local fails cleanly (non-zero status and
#     compile-error text, no leaked value), while the same shape under 250
#     locals still captures normally (control, proves no over-rejection).
#
# All values stay below 2^53, and the recommended invocation uses `gawk -M`
# so integer arithmetic is exact even if that ever changes.

BEGIN {
    srand()
    bin = (ARGC > 1 && ARGV[1] != "") ? ARGV[1] : ".build/release/pristine"

    tmpdir = ENVIRON["TMPDIR"]
    if (tmpdir == "") tmpdir = "/tmp"
    tag = PROCINFO["pid"] "-" int(systime()) "-" int(rand() * 1000000)
    src     = tmpdir "/lisp-spill-asym-" tag ".lisp"
    out     = tmpdir "/lisp-spill-asym-" tag ".out"
    err     = tmpdir "/lisp-spill-asym-" tag ".err"
    cap_src = tmpdir "/lisp-spill-cap-" tag ".lisp"
    cap_out = tmpdir "/lisp-spill-cap-" tag ".out"
    cap_err = tmpdir "/lisp-spill-cap-" tag ".err"
    ok_src  = tmpdir "/lisp-spill-ok-" tag ".lisp"
    ok_out  = tmpdir "/lisp-spill-ok-" tag ".out"
    ok_err  = tmpdir "/lisp-spill-ok-" tag ".err"
    top_src = tmpdir "/lisp-spill-top-" tag ".lisp"
    top_out = tmpdir "/lisp-spill-top-" tag ".out"
    top_err = tmpdir "/lisp-spill-top-" tag ".err"

    nscopes = 40
    per = 40
    nlocals = nscopes * per
    iters = 60000
    failures = 0
    checks = 0

    # ---- generate the big program -------------------------------------
    print "(defn asym-spill []" > src
    print "  (let [" > src
    for (k = 1; k <= per; k++) {
        printf "    s0_%d %d\n", k, k > src
    }
    print "    ]" > src

    for (i = 1; i < nscopes; i++) {
        print "    (let [" > src
        for (k = 1; k <= per; k++) {
            printf "      s%d_%d (+ s%d_%d %d)\n", i, k, i - 1, k, i > src
        }
        print "      ]" > src
    }

    print "        (println \"ASYM_LOCALS\" " nlocals ")" > src
    print "        (println \"ASYM_MID\" s20_40)" > src
    printf "        (println \"ASYM_SUM\" (iter/reduce (fn [a b] (+ a b)) 0 (array" > src
    for (k = 1; k <= per; k++) {
        printf " s%d_%d", nscopes - 1, k > src
    }
    print ")))" > src
    printf "        (println \"ASYM_LOOP\" (loop [i 0 acc 0] (if (< i %d) (recur (+ i 1) (+ acc i)) acc)))\n", iters > src
    printf "        (println \"ASYM_LOOP_I\" (loop [i 0 n 0] (if (< i %d) (recur (+ i 1) n) i)))\n", iters > src
    print "        :asym-ok" > src
    # close nscopes lets, then the defn
    closers = ""
    for (i = 0; i < nscopes; i++) closers = closers ")"
    print "  " closers ")" > src
    print "(println \"ASYM_DONE\" (asym-spill))" > src
    close(src)

    # independent expected values (gawk arithmetic, not the interpreter's)
    exp_mid = per
    for (i = 1; i <= 20; i++) exp_mid += i
    exp_sum = 0
    for (k = 1; k <= per; k++) {
        v = k
        for (i = 1; i < nscopes; i++) v += i
        exp_sum += v
    }
    # closed form: sum(k) + per * sum(1..nscopes-1)
    closed_sum = per * (per + 1) / 2 + per * ((nscopes - 1) * nscopes / 2)
    exp_loop = iters * (iters - 1) / 2
    exp_loop_i = iters

    printf "generated %d locals in %d nested scopes (expected sum %d, closed form %d)\n", \
        nlocals, nscopes, exp_sum, closed_sum
    if (exp_sum != closed_sum) {
        printf "FAIL internal: expected-sum %d != closed form %d\n", exp_sum, closed_sum
        failures++
    }

    # ---- run the big program ------------------------------------------
    rc = run(bin, src, out, err)
    if (rc != 0) {
        printf "FAIL big program exited %d\n", rc
        print_file(err)
        failures++
    }

    n = parse_labels(out, seen)
    check(seen["LOCALS"] == nlocals, "ASYM_LOCALS", seen["LOCALS"], nlocals)
    check(seen["MID"] == exp_mid, "ASYM_MID", seen["MID"], exp_mid)
    check(seen["SUM"] == exp_sum, "ASYM_SUM", seen["SUM"], exp_sum)
    check(seen["LOOP"] == exp_loop, "ASYM_LOOP", seen["LOOP"], exp_loop)
    check(seen["LOOP_I"] == exp_loop_i, "ASYM_LOOP_I", seen["LOOP_I"], exp_loop_i)
    check(seen["DONE"] == ":asym-ok", "ASYM_DONE", seen["DONE"], ":asym-ok")
    check(n == 6, "labelled lines", n, 6)

    # ---- captured spilled local: must be a clean compile error --------
    print "(defn captured-spilled []" > cap_src
    print "  (let [" > cap_src
    for (k = 1; k <= 300; k++) printf "    v%d %d\n", k, k > cap_src
    print "    ]" > cap_src
    print "    (fn [] v1)))" > cap_src
    print "(println \"ASYM_CAPTURE_LEAK\" ((captured-spilled)))" > cap_src
    close(cap_src)

    rc = run(bin, cap_src, cap_out, cap_err)
    cap_text = slurp(cap_out) slurp(cap_err)
    check(rc != 0, "captured-spilled exit status", rc, "!= 0")
    check(cap_text ~ /compile-error/, "captured-spilled error text", \
          (cap_text ~ /compile-error/ ? "compile-error present" : "missing"), \
          "compile-error present")
    check(cap_text ~ /cannot capture spilled local/, "captured-spilled message", \
          (cap_text ~ /cannot capture spilled local/ ? "message present" : "missing"), \
          "message present")
    check(!(cap_text ~ /ASYM_CAPTURE_LEAK/), "captured-spilled leaked value", \
          (cap_text ~ /ASYM_CAPTURE_LEAK/ ? "leaked" : "none"), "none")

    # ---- control: capture works when the function fits in registers ---
    print "(defn captured-small []" > ok_src
    print "  (let [" > ok_src
    for (k = 1; k <= 200; k++) printf "    v%d %d\n", k, k > ok_src
    print "    ]" > ok_src
    print "    (fn [] v1)))" > ok_src
    print "(println \"ASYM_CAPTURE_SMALL\" ((captured-small)))" > ok_src
    close(ok_src)

    rc = run(bin, ok_src, ok_out, ok_err)
    small = ""
    while ((getline line < ok_out) > 0) {
        if (match(line, /^ASYM_CAPTURE_SMALL (-?[0-9]+)$/, m)) small = m[1] + 0
    }
    close(ok_out)
    check(rc == 0, "captured-small exit status", rc, 0)
    check(small == 1, "captured-small value", small, 1)

    # ---- control: a single top-level form may spill too -----------------
    print "(let [" > top_src
    for (k = 1; k <= 300; k++) printf "  t%d %d\n", k, k > top_src
    print "  ]" > top_src
    print "  (println \"ASYM_TOP\" t1 t150 t300))" > top_src
    close(top_src)

    rc = run(bin, top_src, top_out, top_err)
    top = ""
    while ((getline line < top_out) > 0) {
        if (match(line, /^ASYM_TOP (-?[0-9]+) (-?[0-9]+) (-?[0-9]+)$/, m)) {
            top = m[1] + 0 ", " m[2] + 0 ", " m[3] + 0
        }
    }
    close(top_out)
    check(rc == 0, "top-level spill exit status", rc, 0)
    check(top == "1, 150, 300", "top-level spill locals", top, "1, 150, 300")

    # ---- summary ------------------------------------------------------
    system("rm -f '" src "' '" out "' '" err "' '" cap_src "' '" cap_out "' '" cap_err \
           "' '" ok_src "' '" ok_out "' '" ok_err "' '" top_src "' '" top_out "' '" top_err "'")
    if (failures == 0) {
        printf "asymmetric spill validation: PASS (%d checks)\n", checks
        exit 0
    }
    printf "asymmetric spill validation: FAIL (%d failures / %d checks)\n", failures, checks
    exit 1
}

function run(bin, src, out, err,    rc) {
    rc = system("'" bin "' '" src "' > '" out "' 2> '" err "'")
    return rc
}

function parse_labels(file, seen,    line, m, n) {
    n = 0
    while ((getline line < file) > 0) {
        if (match(line, /^ASYM_(LOCALS|MID|SUM|LOOP_I|LOOP|DONE) (.*)$/, m)) {
            key = m[1]
            val = m[2]
            seen[key] = (key == "DONE") ? val : val + 0
            n++
        }
    }
    close(file)
    return n
}

function slurp(file,    line, s) {
    s = ""
    while ((getline line < file) > 0) s = s line "\n"
    close(file)
    return s
}

function print_file(file,    line) {
    while ((getline line < file) > 0) print "  " line
    close(file)
}

function check(cond, what, got, want) {
    checks++
    if (cond) {
        printf "  ok   %-32s %s\n", what, got
    } else {
        printf "  FAIL %-32s got %s, want %s\n", what, got, want
        failures++
    }
}
