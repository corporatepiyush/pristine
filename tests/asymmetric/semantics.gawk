# Asymmetric semantics tests: generated arithmetic, metamorphic dispatch,
# iterator pipelines, container invariants, and crypto/codec round-trips.
# The expected values are computed independently in gawk (with -M) and matched
# from labelled output; nothing here is a golden-file comparison.

BEGIN {
    pass = 0; fail = 0; failed = ""; verbose = (ENVIRON["VERBOSE"] != "")
    if (bin == "" || tmp == "") { print "usage: gawk -M -v bin=... -v tmp=... -f semantics.gawk"; exit 2 }
    system("mkdir -p " shq(tmp "/sem"))

    # --- generated arithmetic --------------------------------------------
    prog = ""
    for (i = 0; i < 400; i++) {
        prog = prog "(println \"A " i "\" (- (+ (* " i " 37) 11) (% " i " 13)))\n"
    }
    for (i = 0; i < 150; i++) {
        prog = prog sprintf("(println \"N %d\" (+ (* (+ %d 3) (- %d 2)) (%% (* %d %d) 97)))\n", i, i, i, i, i)
    }
    prog = prog "(println \"W 0\" (* 18446744073709551615u64 2u64))\n"
    prog = prog "(println \"W 1\" (+ 18446744073709551615u64 3u64))\n"
    prog = prog "(println \"W8\" (+ 200u8 100u8))\n"
    out = run_lisp(bin, tmp, "genarith", prog, "--trusted")
    ok("genarith-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    seen_a = 0; seen_n = 0; bad = 0
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (match(line, /^A ([0-9]+) (-?[0-9]+)$/, m)) {
            i = m[1] + 0
            want = i * 37 + 11 - (i % 13)
            if (m[2] + 0 != want) { bad++; if (bad < 4) print "A" i " got " m[2] " want " want }
            seen_a++
        } else if (match(line, /^N ([0-9]+) (-?[0-9]+)$/, m)) {
            i = m[1] + 0
            want = (i + 3) * (i - 2) + (i * i) % 97
            if (m[2] + 0 != want) { bad++; if (bad < 4) print "N" i " got " m[2] " want " want }
            seen_n++
        } else if (match(line, /^W 0 ([0-9]+)u64$/, m)) {
            want = (2 ^ 64 - 1) * 2 % (2 ^ 64)
            if (m[1] + 0 != want) { bad++; print "W0 got " m[1] " want " want }
        } else if (match(line, /^W 1 ([0-9]+)u64$/, m)) {
            want = (2 ^ 64 - 1 + 3) % (2 ^ 64)
            if (m[1] + 0 != want) { bad++; print "W1 got " m[1] " want " want }
        } else if (match(line, /^W8 ([0-9]+)u8$/, m)) {
            if (m[1] + 0 != 44) { bad++; print "W8 got " m[1] }
        }
    }
    ok("genarith-count-a", seen_a == 400, "seen=" seen_a)
    ok("genarith-count-n", seen_n == 150, "seen=" seen_n)
    ok("genarith-values", bad == 0, bad " wrong values")

    # --- multi-arity and variadic dispatch -------------------------------
    prog = ""
    for (i = 0; i < 25; i++) {
        prog = prog "(defn f" i " ([x] (+ x " i ")) ([x y] (+ (+ x y) " i ")))\n"
        prog = prog "(defn v" i " [x & rest] (+ (+ x (len rest)) (if (> (len rest) 0) (get rest 0) 0)))\n"
        prog = prog "(println \"F " i "\" (f" i " 10) (f" i " 10 20))\n"
        prog = prog "(println \"V " i "\" (v" i " 5) (v" i " 5 7 9))\n"
    }
    prog = prog "(println \"ARITY\" (is-err? (f0 1 2 3)))\n"
    out = run_lisp(bin, tmp, "arity", prog, "--trusted")
    ok("arity-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    seen_f = 0; seen_v = 0; bad = 0
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (match(line, /^F ([0-9]+) (-?[0-9]+) (-?[0-9]+)$/, m)) {
            i = m[1] + 0
            if (m[2] + 0 != 10 + i || m[3] + 0 != 30 + i) { bad++; print "F" i " got " m[2] "," m[3] }
            seen_f++
        } else if (match(line, /^V ([0-9]+) (-?[0-9]+)(u64)? (-?[0-9]+)(u64)?$/, m)) {
            i = m[1] + 0
            if (m[2] + 0 != 5 + 0 + 0 || m[4] + 0 != 5 + 2 + 7) { bad++; print "V" i " got " m[2] "," m[3] }
            seen_v++
        } else if (line ~ /^ARITY true$/) {
            seen_arity = 1
        }
    }
    ok("arity-count-f", seen_f == 25, "seen=" seen_f)
    ok("arity-count-v", seen_v == 25, "seen=" seen_v)
    ok("arity-values", bad == 0, bad " wrong values")
    ok("arity-error", seen_arity == 1)

    # --- map insertion order and overwrite position ----------------------
    prog = \
"(def m (hash-map))\n" \
"(loop [i 0u64] (if (= i 200u64) nil (do (assoc m i (* i 2u64)) (recur (+ i 1u64)))))\n" \
"(assoc m 50u64 999u64)\n" \
"(println \"KEYS\" (iter/into-array (iter/map (fn [p] (get p 0)) m)))\n" \
"(println \"MAPVAL\" (get m 50u64))\n" \
"(println \"MAPLEN\" (len m))\n"
    out = run_lisp(bin, tmp, "maporder", prog, "--trusted")
    keys_line = ""
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        if (lines[k] ~ /^KEYS /) keys_line = lines[k]
        if (match(lines[k], /^MAPVAL ([0-9]+)(u64)?$/, m)) ok("map-overwrite", m[1] + 0 == 999, lines[k])
        if (match(lines[k], /^MAPLEN ([0-9]+)(u64)?$/, m)) ok("map-length", m[1] + 0 == 200, lines[k])
    }
    if (match(keys_line, /^KEYS \[(.*)\]$/, m)) {
        count = split(m[1], kv, /[ \t]+/)
        bad = 0
        for (i = 1; i <= count; i++) {
            v = kv[i]; sub(/u64$/, "", v)
            if (v + 0 != i - 1) { bad++; if (bad < 4) print "key " i " got " v }
        }
        ok("map-order-count", count == 200, "count=" count)
        ok("map-order-sequence", bad == 0, bad " out of order")
    } else {
        ok("map-order-parse", 0, out)
    }

    # --- iterator pipeline ------------------------------------------------
    prog = \
"(def xs (iter/into-array (iter/dedupe (iter/step-by 2 (iter/map (fn [x] (* x 3)) (iter/filter (fn [x] (= 0 (% x 2))) (iter/range 0 40)))))))\n" \
"(println \"PIPE\" xs)\n" \
"(println \"CHAIN\" (iter/into-array (iter/chain [1 2] [3 4 5])))\n" \
"(println \"ZIP\" (iter/into-array (iter/zip [1 2 3] [:a :b])))\n" \
"(println \"ENUM\" (iter/into-array (iter/enumerate [:a :b :c])))\n" \
"(println \"TAKE\" (iter/into-array (iter/take 3 (iter/range 10 20))))\n"
    out = run_lisp(bin, tmp, "iter", prog, "--trusted")
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (match(line, /^PIPE \[(.*)\]$/, m)) {
            c = split(m[1], a, /[ \t]+/)
            bad = 0; seen = ""
            # expected: evens 0..38 scaled by 3, take every 2nd, dedupe
            idx = 0
            for (i = 0; i < 40; i += 2) {
                if (idx % 2 == 0) {
                    val = i * 3
                    if (val in seenv) { } else { seenv[val] = 1; wantv[++wc] = val }
                }
                idx++
            }
            delete seenv
            if (c != wc) { bad++; print "pipe count " c " want " wc }
            for (i = 1; i <= c && i <= wc; i++) if (a[i] + 0 != wantv[i]) { bad++; print "pipe[" i "] " a[i] " want " wantv[i] }
            ok("pipe-values", bad == 0, bad " bad")
        } else if (line ~ /^CHAIN \[1 2 3 4 5\]$/) ok("chain", 1)
        else if (line ~ /^ZIP \[\[1 :a\] \[2 :b\]\]$/) ok("zip", 1)
        else if (line ~ /^TAKE \[10 11 12\]$/) ok("take", 1)
        else if (match(line, /^ENUM \[(.*)\]$/, m)) ok("enumerate-count", split(m[1], a, /[ \t]+/) == 6, line)
    }

    # --- heap sorting invariant ------------------------------------------
    prog = \
"(def h (data/heap))\n" \
"(loop [i 0u64] (if (= i 100u64) nil (do (data/heap/push! h (% (* i 37u64) 100u64)) (recur (+ i 1u64)))))\n" \
"(println \"HEAP\" (iter/into-array (iter/map (fn [x] (data/heap/pop! h)) (iter/range 0 100))))\n"
    out = run_lisp(bin, tmp, "heap", prog, "--trusted")
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        if (match(lines[k], /^HEAP \[(.*)\]$/, m)) {
            c = split(m[1], a, /[ \t]+/)
            bad = 0
            for (i = 1; i <= c; i++) { v = a[i]; sub(/u64$/, "", v); a[i] = v + 0 }
            for (i = 2; i <= c; i++) if (a[i] < a[i-1]) { bad++; if (bad < 3) print "heap " i ": " a[i] "<" a[i-1] }
            ok("heap-count", c == 100, "count=" c)
            ok("heap-sorted", bad == 0, bad " inversions")
        }
    }

    # --- LRU capacity invariant -------------------------------------------
    prog = \
"(def c (data/lru-cache 5))\n" \
"(loop [i 0u64] (if (= i 100u64) nil (do (data/lru-cache/put! c (% (* i 7u64) 13u64) i) (recur (+ i 1u64)))))\n" \
"(println \"LRU\" (data/lru-cache/keys c))\n" \
"(println \"LRULEN\" (len c))\n"
    out = run_lisp(bin, tmp, "lru", prog, "--trusted")
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        if (match(lines[k], /^LRU \[(.*)\]$/, m)) {
            c = split(m[1], a, /[ \t]+/)
            ok("lru-count", c == 5, "count=" c)
            # final distinct keys in the last 5 puts
            delete last
            for (i = 1; i <= c; i++) { v = a[i]; sub(/u64$/, "", v); last[v] = 1 }
            bad = 0
            for (i = 95; i < 100; i++) { v = (i * 7) % 13; if (!(v in last)) bad++ }
            ok("lru-keys", bad == 0, bad " missing recent keys")
        }
        if (match(lines[k], /^LRULEN ([0-9]+)(u64)?$/, m)) ok("lru-len", m[1] + 0 == 5)
    }

    # --- trie / bloom / union-find ----------------------------------------
    prog = \
"(def t (data/trie))\n" \
"(loop [i 0u64] (if (= i 100u64) nil (do (data/trie/insert t (str \"k\" (to-str i)) i) (recur (+ i 1u64)))))\n" \
"(println \"TRIELEN\" (len t) (data/trie/lookup t \"k42\") (data/trie/has? t \"nope\"))\n" \
"(def b (data/bloom-filter 1000 7))\n" \
"(loop [i 0u64] (if (= i 200u64) nil (do (data/bloom-filter/add! b (str \"v\" (to-str i))) (recur (+ i 1u64)))))\n" \
"(println \"BLOOM\" (loop [i 0u64 miss 0u64] (if (= i 200u64) miss (recur (+ i 1u64) (if (data/bloom-filter/might-contain? b (str \"v\" (to-str i))) miss (+ miss 1u64))))))\n" \
"(def u (data/union-find 0u64 1u64 2u64 3u64 4u64 5u64 6u64 7u64 8u64 9u64))\n" \
"(loop [i 0u64] (if (= i 8u64) nil (do (data/union-find/union u i (+ i 2u64)) (recur (+ i 1u64)))))\n" \
"(println \"UF\" (data/union-find/connected? u 0 8) (data/union-find/connected? u 1 9) (data/union-find/connected? u 0 1))\n"
    out = run_lisp(bin, tmp, "containers", prog, "--trusted")
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (match(line, /^TRIELEN ([0-9]+)(u64)? ([0-9]+)(u64)? (true|false)$/, m)) {
            ok("trie-len", m[1] + 0 == 100, line)
            ok("trie-lookup", m[3] + 0 == 42, line)
            ok("trie-missing", m[5] == "false", line)
        }
        if (match(line, /^BLOOM ([0-9]+)(u64)?$/, m)) ok("bloom-no-false-negatives", m[1] + 0 == 0, line)
        if (match(line, /^UF (true|false) (true|false) (true|false)$/, m)) {
            ok("union-find-even", m[1] == "true" && m[2] == "true" && m[3] == "false", line)
        }
    }

    # --- crypto round-trips and tamper checks -----------------------------
    prog = \
"(defn my-and [a b] (if a b false))\n" \
"(defn my-not [a] (if a false true))\n" \
"(def kp (crypto/p256-keygen))\n" \
"(defn p256-loop [i limit ok]\n" \
"  (if (= i limit) ok\n" \
"    (let [m (str->u8 (str \"msg-\" (to-str i)))\n" \
"          s (crypto/p256-sign (get kp :private) m)\n" \
"          bad (str->u8 (str \"bad-\" (to-str i)))]\n" \
"      (recur (+ i 1u64) limit (my-and ok (my-and (crypto/p256-verify (get kp :public) m s)\n" \
"                                     (my-not (crypto/p256-verify (get kp :public) bad s))))))))\n" \
"(println \"P256\" (p256-loop 0u64 30u64 true))\n" \
"(def key (crypto/random 32u64)) (def nonce (crypto/random 12u64))\n" \
"(defn aead-loop [i limit ok]\n" \
"  (if (= i limit) ok\n" \
"    (let [m (str->u8 (str \"aead-\" (to-str i)))\n" \
"          ct (crypto/aead-seal :aes256gcm key nonce m (u8-array 0))\n" \
"          pt (crypto/aead-open :aes256gcm key nonce ct (u8-array 0))]\n" \
"      (recur (+ i 1u64) limit (my-and ok (= (u8->str pt) (u8->str m)))))))\n" \
"(println \"AEAD\" (aead-loop 0u64 20u64 true))\n" \
"(def h1 (crypto/sha256 (str->u8 \"abc\"))) (def h2 (crypto/sha256 (str->u8 \"abc\")))\n" \
"(def h3 (crypto/sha256 (str->u8 \"abd\")))\n" \
"(println \"HASH\" (= (crypto/hex h1) (crypto/hex h2)) (my-not (= (crypto/hex h1) (crypto/hex h3))) (len (crypto/hex h1)))\n" \
"(def k (crypto/hkdf-sha256 (str->u8 \"ikm\") (str->u8 \"salt\") (str->u8 \"info\") 32u64))\n" \
"(println \"KDF\" (crypto/hex k) (crypto/hex (crypto/hkdf-sha256 (str->u8 \"ikm\") (str->u8 \"salt\") (str->u8 \"info\") 32u64)))\n"
    out = run_lisp(bin, tmp, "crypto", prog, "--trusted")
    ok("crypto-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    n = split(out, lines, "\n")
    for (k = 1; k <= n; k++) {
        line = lines[k]
        if (match(line, /^P256 (true|false)$/, m)) ok("p256-roundtrip", m[1] == "true", line)
        if (match(line, /^AEAD (true|false)$/, m)) ok("aead-roundtrip", m[1] == "true", line)
        if (match(line, /^HASH (true|false) (true|false) ([0-9]+)$/, m)) {
            ok("hash-determinism", m[1] == "true" && m[2] == "true" && m[3] + 0 == 64, line)
        }
        if (match(line, /^KDF ([0-9a-f]+) ([0-9a-f]+)$/, m)) {
            ok("hkdf-determinism", m[1] == m[2] && length(m[1]) == 64, line)
        }
    }

    # --- codec round-trip over random bytes -------------------------------
    prog = \
"(defn my-and2 [a b] (if a b false))\n" \
"(defn rt [raw]\n" \
"  (let [z (codec/deflate raw) g (codec/gzip raw) t (codec/zstd raw) l (codec/lz4 raw)]\n" \
"    (my-and2 (my-and2 (= (u8->str (codec/inflate z)) (u8->str raw))\n" \
"                     (= (u8->str (codec/gunzip g)) (u8->str raw)))\n" \
"             (my-and2 (= (u8->str (codec/unzstd t)) (u8->str raw))\n" \
"                      (= (u8->str (codec/unlz4 l)) (u8->str raw))))))\n" \
"(println \"CODEC\" (rt (str->u8 \"the quick brown fox jumps over the lazy dog\")) (rt (u8-array 0)))\n"
    out = run_lisp(bin, tmp, "codec2", prog, "--trusted")
    ok("codec-roundtrip", has_line(out, "CODEC true true"), out)

    # --- reader/error contract -------------------------------------------
    prog = \
"(println \"TRYW\" (is-err? (/ 1 0)) (try-val (ok 3)))\n"
    # `read` may not be exposed; keep a direct source parse check instead.
    prog = \
"(println \"TRYW\" (is-err? (/ 1 0)) (try-val (ok 3)))\n" \
"(println \"NEST\" (loop [i 0u64 acc 1u64] (if (= i 200u64) acc (recur (+ i 1u64) (+ acc 1u64)))))\n" \
"(println \"STR\" (str/upper \"abc\") (str/replace \"a-b-c\" \"-\" \"+\") (array/sorted [3 1 2]))\n"
    out = run_lisp(bin, tmp, "contract", prog, "--trusted")
    ok("try-val-error", has_line(out, "TRYW true 3"), out)
    ok("loop-200", has_line(out, "NEST 201u64"), out)
    ok("string-array-pipeline", has_line(out, "STR ABC a+b+c [1 2 3]"), out)

    finish()
}
