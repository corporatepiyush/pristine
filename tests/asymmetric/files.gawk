# Filesystem and stream tests. gawk independently verifies byte sums from `od`,
# file sizes/modes, append/truncate semantics, codec round-trips over generated
# binary data, and concurrent writers.

BEGIN {
    pass = 0; fail = 0; failed = ""; verbose = (ENVIRON["VERBOSE"] != "")
    if (bin == "" || tmp == "") { print "usage: gawk -v bin=... -v tmp=... -f files.gawk"; exit 2 }
    system("mkdir -p " shq(tmp "/files"))

    n = 1048576
    chunk = 65536
    expected_sum = 16 * pattern_sum(chunk, 251)

    # --- generated 1 MiB write / read -------------------------------------
    prog = \
"(defn write-all [s buf total]\n" \
"  (loop [off 0u64]\n" \
"    (if (= off total) off\n" \
"      (let [k (sys.io/write s buf off (- total off))]\n" \
"        (if (is-err? k) k (recur (+ off k)))))))\n" \
"(defn read-all [s buf cap]\n" \
"  (loop [off 0u64]\n" \
"    (if (>= off cap) off\n" \
"      (let [k (sys.io/read s buf off (- cap off))]\n" \
"        (if (is-err? k) k (if (= k 0u64) off (recur (+ off k))))))))\n" \
"(defn sum-buf [buf count]\n" \
"  (loop [i 0u64 acc 0u64]\n" \
"    (if (= i count) acc (recur (+ i 1u64) (+ acc (u64 (get buf i)))))))\n" \
"(def path \"file://" tmp "/files/blob.bin\")\n" \
"(def buf (u8-array " chunk "u64))\n" \
"(loop [i 0u64] (if (= i " chunk "u64) nil (do (buf-set! buf i (% i 251)) (recur (+ i 1u64)))))\n" \
"(def s (sys.io/open path 30u32))\n" \
"(def wrote (loop [k 0u64] (if (= k 16u64) 0u64 (do (write-all s buf " chunk "u64) (recur (+ k 1u64))))))\n" \
"(sys.io/close s)\n" \
"(println \"WROTE\" wrote)\n" \
"(def r (sys.io/open path 1u32))\n" \
"(def big (u8-array " n "u64))\n" \
"(def got (read-all r big " n "u64))\n" \
"(sys.io/close r)\n" \
"(println \"SIZE\" got)\n" \
"(println \"SUM\" (sum-buf big got))\n"
    out = run_lisp(bin, tmp, "blob", prog, "--trusted --allow-write " shq(tmp "/files") " --allow-read " shq(tmp "/files"))
    ok("blob-write-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    ok("blob-size-file", file_size(tmp "/files/blob.bin") == n, "size=" file_size(tmp "/files/blob.bin"))
    ok("blob-size-lisp", extract_u64(out, "SIZE") == n, "lisp size=" extract_u64(out, "SIZE") "\n" out)
    ok("blob-sum-file", file_sum(tmp "/files/blob.bin") == expected_sum, "file sum mismatch")
    ok("blob-sum-lisp", extract_u64(out, "SUM") == expected_sum, "lisp sum=" extract_u64(out, "SUM") " expected=" expected_sum)

    # --- append, truncate, partial reads ----------------------------------
    prog = \
"(def path \"file://" tmp "/files/text.txt\")\n" \
"(def s (sys.io/open path 14u32)) (def a (str->u8 \"AAA\")) (sys.io/write s a 0u64 3u64) (sys.io/close s)\n" \
"(def s2 (sys.io/open path 22u32)) (def b (str->u8 \"BBB\")) (sys.io/write s2 b 0u64 3u64) (sys.io/close s2)\n" \
"(def s3 (sys.io/open path 1u32)) (def buf (u8-array 2u64)) (def n1 (sys.io/read s3 buf 0u64 2u64))\n" \
"(def n2 (sys.io/read s3 buf 0u64 2u64)) (def n3 (sys.io/read s3 buf 0u64 2u64))\n" \
"(def n4 (sys.io/read s3 buf 0u64 2u64)) (sys.io/close s3)\n" \
"(println \"PARTS\" n1 n2 n3 n4)\n" \
"(def s4 (sys.io/open path 14u32)) (def c (str->u8 \"C\")) (sys.io/write s4 c 0u64 1u64) (sys.io/close s4)\n" \
"(println \"TRUNC\")\n"
    out = run_lisp(bin, tmp, "text", prog, "--trusted")
    ok("append-content", trim(read_file(tmp "/files/text.txt")) == "C", "content=" trim(read_file(tmp "/files/text.txt")))
    ok_match("partial-reads", out, "PARTS 2u64 2u64 2u64 0u64")
    ok_match("truncate-ran", out, "TRUNC")

    # --- memory stream and UTF-8 ------------------------------------------
    prog = \
"(def s (sys.io/open \"mem://x\" 3u32))\n" \
"(def b (str->u8 \"héllo\")) (sys.io/write s b 0u64 (len b))\n" \
"(def out (u8-array 64u64)) (def n (sys.io/read s out 0u64 64u64))\n" \
"(println \"MEM\" n (u8->str out n))\n" \
"(println \"LEN\" (len \"héllo\") (len b))\n" \
"(println \"BACK\" (u8->str (str->u8 \"héllo\")))\n"
    out = run_lisp(bin, tmp, "memutf", prog, "--trusted")
    ok_match("memory-roundtrip", out, "MEM 6u64 héllo")
    ok_match("utf8-lens", out, "LEN 6u64 6u64")
    ok_match("utf8-back", out, "BACK héllo")

    # --- codec round-trip over generated binary ---------------------------
    prog = \
"(def buf (u8-array " chunk "u64))\n" \
"(loop [i 0u64] (if (= i " chunk "u64) nil (do (buf-set! buf i (% (* i 7u64) 251)) (recur (+ i 1u64)))))\n" \
"(defn sum-buf [b n] (loop [i 0u64 a 0u64] (if (= i n) a (recur (+ i 1u64) (+ a (u64 (get b i)))))))\n" \
"(def before (sum-buf buf " chunk "u64))\n" \
"(def z (codec/deflate buf 6u64))\n" \
"(def zd (codec/inflate z " chunk "u64))\n" \
"(def g (codec/gzip buf 6u64))\n" \
"(def gd (codec/gunzip g " chunk "u64))\n" \
"(def t (codec/zstd buf 3u64))\n" \
"(def td (codec/unzstd t " chunk "u64))\n" \
"(def l (codec/lz4 buf))\n" \
"(def ld (codec/unlz4 l " chunk "u64))\n" \
"(println \"CODEC\" before (sum-buf zd (len zd)) (sum-buf gd (len gd)) (sum-buf td (len td)) (sum-buf ld (len ld)))\n" \
"(println \"SIZES\" (len z) (len g) (len t) (len l))\n"
    out = run_lisp(bin, tmp, "codec", prog, "--trusted")
    ok("codec-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    if (match(out, /CODEC ([0-9]+)u64 ([0-9]+)u64 ([0-9]+)u64 ([0-9]+)u64 ([0-9]+)u64/, m)) {
        ok("codec-zlib-sum", m[1] == m[2], "zlib sum " m[1] "!=" m[2])
        ok("codec-gzip-sum", m[1] == m[3], "gzip sum " m[1] "!=" m[3])
        ok("codec-zstd-sum", m[1] == m[4], "zstd sum " m[1] "!=" m[4])
        ok("codec-lz4-sum", m[1] == m[5], "lz4 sum " m[1] "!=" m[5])
    } else {
        ok("codec-output-parse", 0, out)
    }

    # --- unicode and spaces in filenames ----------------------------------
    prog = \
"(def path \"file://" tmp "/files/sp ace-ü.txt\")\n" \
"(def s (sys.io/open path 14u32)) (def b (str->u8 \"data\")) (sys.io/write s b 0u64 4u64) (sys.io/close s)\n" \
"(def r (sys.io/open path 1u32)) (def o (u8-array 16u64)) (def n (sys.io/read r o 0u64 16u64)) (sys.io/close r)\n" \
"(println \"UNI\" n (u8->str o n))\n"
    out = run_lisp(bin, tmp, "unicode", prog, "--trusted")
    ok_match("unicode-path", out, "UNI 4u64 data")

    # --- errors -----------------------------------------------------------
    prog = \
"(println \"MISS\" (is-err? (sys.io/open \"file://" tmp "/files/nope\" 1u32)))\n" \
"(def d (sys.io/open \"file://" tmp "/files\" 1u32))\n" \
"(println \"DIR\" (is-err? (sys.io/read d (u8-array 8u64) 0u64 1u64)))\n" \
"(def s (sys.io/open \"file://" tmp "/files/text.txt\" 1u32))\n" \
"(println \"BOUND\" (is-err? (sys.io/read s (u8-array 2u64) 1000u64 1u64)))\n" \
"(println \"WRITE\" (is-err? (sys.io/write s (str->u8 \"x\") 0u64 1u64)))\n"
    out = run_lisp(bin, tmp, "fileerr", prog, "--trusted")
    ok_match("missing-file", out, "MISS true")
    ok_match("directory-open", out, "DIR true")
    ok_match("bounds-read", out, "BOUND true")
    ok_match("unwritable-stream", out, "WRITE true")

    # --- concurrent writers ----------------------------------------------
    prog = "(defn emit [i]\n" \
"  (let [p (str \"file://" tmp "/files/worker-\" (to-str i) \".txt\")]\n" \
"    (let [s (sys.io/open p 14u32) b (str->u8 (str \"worker-\" (to-str i)))]\n" \
"      (sys.io/write s b 0u64 (len b)) (sys.io/close s))))\n" \
"(loop [i 0u64] (if (= i 8u64) nil (do (spawn (fn [] (emit i))) (recur (+ i 1u64)))))\n" \
"(sys.time/sleep 150u64)\n" \
"(println \"SPAWNED\")\n"
    out = run_lisp(bin, tmp, "spawnfiles", prog, "--trusted")
    ok("spawn-status", RUN_RC == 0, "rc=" RUN_RC " err=" RUN_ERR)
    bad = 0
    for (i = 0; i < 8; i++) {
        want = "worker-" i
        got = trim(read_file(tmp "/files/worker-" i ".txt"))
        if (got != want) { bad++; print "worker-" i " got [" got "] want [" want "]" }
    }
    ok("spawn-all-files", bad == 0, bad " mismatched files")

    finish()
}

function pattern_sum(n, m,    i, s) {
    s = 0
    for (i = 0; i < n; i++) s += i % m
    return s
}

function file_sum(path,    cmd, line, a, k, total) {
    total = 0
    cmd = "od -An -v -tu1 " shq(path)
    while ((cmd | getline line) > 0) {
        k = split(line, a, /[ \t]+/)
        for (i = 1; i <= k; i++) if (a[i] != "") total += a[i] + 0
    }
    close(cmd)
    return total
}

function extract_u64(text, label,    m) {
    if (match(text, label " ([0-9]+)(u64)?", m)) return m[1] + 0
    return -1
}
