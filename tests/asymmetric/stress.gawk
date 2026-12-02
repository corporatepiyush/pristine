# Stress / generated-loop suite. These validate execution properties rather
# than individual outputs: long loops, nested loops, tail recursion, reactor
# echo, allocation churn, and startup with many top-level forms. Expected
# values are formulas computed in gawk.

BEGIN {
    pass = 0; fail = 0; failed = ""; verbose = (ENVIRON["VERBOSE"] != "")
    if (bin == "" || tmp == "") { print "usage: gawk -M -v bin=... -v tmp=... -f stress.gawk"; exit 2 }
    system("mkdir -p " shq(tmp "/stress"))

    # --- 1M loop ----------------------------------------------------------
    prog = \
"(defn sum-to [n]\n" \
"  (loop [i 0u64 acc 0u64]\n" \
"    (if (= i n) acc (recur (+ i 1u64) (+ acc i)))))\n" \
"(println \"SUM1\" (sum-to 1000000u64))\n" \
"(println \"NEST\" (loop [i 0u64 acc 0u64]\n" \
"  (if (= i 1000u64) acc\n" \
"    (recur (+ i 1u64) (+ acc (loop [j 0u64 s 0u64]\n" \
"      (if (= j 100u64) s (recur (+ j 1u64) (+ s (* i j))))))))))\n" \
"(defn tail [n acc] (if (= n 0u64) acc (tail (- n 1u64) (+ acc 3u64))))\n" \
"(println \"TAIL\" (tail 100000u64 0u64))\n" \
"(println \"ITER\" (iter/reduce (fn [a x] (+ a x)) 0u64 (iter/range 0 100000)))\n"
    out = run_lisp(bin, tmp, "loops", prog, "--trusted")
    ok("loops-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (match(line, /^SUM1 ([0-9]+)u64$/, m)) ok("loop-1m-sum", m[1] + 0 == 1000000 * 999999 / 2, line)
        if (match(line, /^NEST ([0-9]+)u64$/, m)) ok("nested-loop", m[1] + 0 == 2472525000, line)
        if (match(line, /^TAIL ([0-9]+)u64$/, m)) ok("tail-100k", m[1] + 0 == 300000, line)
        if (match(line, /^ITER ([0-9]+)u64$/, m)) ok("iter-100k", m[1] + 0 == 100000 * 99999 / 2, line)
    }

    # --- arity dispatch loop ---------------------------------------------
    prog = \
"(defn dispatch ([x] (+ x 1)) ([x y] (+ (+ x y) 2)) ([x y z] (+ (+ (+ x y) z) 3)))\n" \
"(println \"DISP\"\n" \
"  (loop [i 0u64 acc 0u64]\n" \
"    (if (= i 50000u64) acc\n" \
"      (recur (+ i 1u64)\n" \
"        (+ acc (if (= 0 (% i 3u64)) (dispatch i)\n" \
"                (if (= 1 (% i 3u64)) (dispatch i i) (dispatch i i i))))))))\n"
    out = run_lisp(bin, tmp, "dispatch", prog, "--trusted")
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) if (match(lines[k], /^DISP ([0-9]+)u64$/, m)) {
        # compute independently
        want = 0
        for (i = 0; i < 50000; i++) {
            r = i % 3
            if (r == 0) want += i + 1
            else if (r == 1) want += i + i + 2
            else want += i + i + i + 3
        }
        ok("dispatch-50k", m[1] + 0 == want, "got " m[1] " want " want)
    }

    # --- map growth and lookup -------------------------------------------
    prog = \
"(def m (hash-map))\n" \
"(loop [i 0u64] (if (= i 10000u64) nil (do (assoc m i (* i 3u64)) (recur (+ i 1u64)))))\n" \
"(println \"MAPLEN\" (len m) \"MAPGET\" (get m 5000u64) \"MAPLAST\" (get m 9999u64))\n"
    out = run_lisp(bin, tmp, "mapgrow", prog, "--trusted")
    ok("map-10k", has_line(out, "MAPLEN 10000u64 MAPGET 15000u64 MAPLAST 29997u64"), out)

    # --- allocation churn -------------------------------------------------
    prog = \
"(defn churn [n]\n" \
"  (loop [i 0u64 acc 0u64]\n" \
"    (if (= i n) acc\n" \
"      (let [a (array 1 2 3) m (hash-map :a i :b (str \"x\" (to-str i))) s (hash-set i (+ i 1u64))]\n" \
"        (recur (+ i 1u64) (+ (+ (+ acc (len a)) (len m)) (len s)))))))\n" \
"(println \"CHURN\" (churn 20000u64))\n"
    out = run_lisp(bin, tmp, "churn", prog, "--trusted")
    if (match(out, /CHURN ([0-9]+)u64/, m)) ok("allocation-churn", m[1] + 0 == 140000, "got " m[1])
    else ok("allocation-churn", 0, out)

    # --- TCP echo 200 messages -------------------------------------------
    prog = \
"(defn read-exact [s buf total]\n" \
"  (loop [off 0u64]\n" \
"    (if (= off total) off\n" \
"      (let [k (sys.io/read s buf off (- total off))]\n" \
"        (if (is-err? k) k (recur (+ off k)))))))\n" \
"(defn write-all [s buf total]\n" \
"  (loop [off 0u64]\n" \
"    (if (= off total) off\n" \
"      (let [k (sys.io/write s buf off (- total off))]\n" \
"        (if (is-err? k) k (recur (+ off k)))))))\n" \
"(def info (net/listen \"tcp://127.0.0.1:0\"))\n" \
"(def port (get info :port))\n" \
"(spawn (fn []\n" \
"  (def c (net/accept (get info :stream)))\n" \
"  (loop [i 0u64]\n" \
"    (if (= i 200u64) nil\n" \
"      (let [b (u8-array 64u64) n (sys.io/read c b 0u64 64u64)]\n" \
"        (write-all c b n) (recur (+ i 1u64)))))\n" \
"  (sys.io/close c)))\n" \
"(def cl (sys.io/open (str \"tcp://127.0.0.1:\" (to-str port)) 3u32))\n" \
"(println \"ECHO\"\n" \
"  (loop [i 0u64 ok 0u64]\n" \
"    (if (= i 200u64) ok\n" \
"      (let [text (str \"message-\" (to-str i))\n" \
"            b (str->u8 text)\n" \
"            n (write-all cl b (len b))\n" \
"            r (u8-array 64u64)\n" \
"            got (read-exact cl r (len b))]\n" \
"        (recur (+ i 1u64) (if (= (u8->str r (len b)) text) (if (= got (len b)) (+ ok 1u64) ok) ok))))))\n" \
"(sys.io/close cl)\n"
    out = run_lisp(bin, tmp, "tcpecho", prog, "--trusted")
    ok("tcp-echo-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("tcp-echo-200", has_line(out, "ECHO 200u64"), out)

    # --- generated 20k-form startup --------------------------------------
    prog = ""
    for (i = 0; i < 20000; i++) prog = prog "(def v" i " " i ")\n"
    prog = prog "(println \"STARTUP\" v19999)\n"
    t0 = sh("date +%s") + 0
    out = run_lisp(bin, tmp, "startup20k", prog, "--trusted")
    t1 = sh("date +%s") + 0
    ms = int((t1 - t0) * 1000)
    ok("startup-20k-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("startup-20k-value", has_line(out, "STARTUP 19999"), out)
    ok("startup-20k-time", ms < 10000, ms " ms")

    # --- 50 codec/crypto round-trips -------------------------------------
    prog = \
"(def key (crypto/random 32u64)) (def nonce (crypto/random 12u64))\n" \
"(println \"MIX\" (loop [i 0u64 ok 0u64]\n" \
"  (if (= i 50u64) ok\n" \
"    (let [raw (str->u8 (str \"payload-\" (to-str i)))\n" \
"          z (codec/deflate raw)\n" \
"          ct (crypto/aead-seal :aes256gcm key nonce raw (u8-array 0))]\n" \
"      (recur (+ i 1u64)\n" \
"        (if (if (= (u8->str (codec/inflate z)) (u8->str raw))\n" \
"                (= (u8->str (crypto/aead-open :aes256gcm key nonce ct (u8-array 0))) (u8->str raw))\n" \
"                false)\n" \
"            (+ ok 1u64) ok))))))\n"
    out = run_lisp(bin, tmp, "mix", prog, "--trusted")
    ok("codec-crypto-50", has_line(out, "MIX 50u64"), out)

    finish()
}
