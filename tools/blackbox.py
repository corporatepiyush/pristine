#!/usr/bin/env python3
"""Black-box adversarial checks for the PRISTINE CLI.

Usage: python3 tools/blackbox.py [--bin ./pristine]
Writes reports/blackbox/blackbox_results.json and prints a concise table.
"""
import argparse
import json
import os
import resource
import shutil
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUTDIR = os.path.join(HERE, "reports", "blackbox")


def run(binary, args, stdin_data=None, timeout=20, nofile=None, cwd=None):
    preexec = None
    if nofile:
        def preexec():
            resource.setrlimit(resource.RLIMIT_NOFILE, (nofile, nofile))
    t0 = time.time()
    try:
        p = subprocess.run(
            [binary] + args,
            input=stdin_data,
            capture_output=True,
            timeout=timeout,
            text=True,
            errors="replace",
            preexec_fn=preexec,
            cwd=cwd,
        )
        return {
            "rc": p.returncode,
            "timed_out": False,
            "seconds": round(time.time() - t0, 3),
            "stdout": p.stdout[-4000:],
            "stderr": p.stderr[-4000:],
        }
    except subprocess.TimeoutExpired as e:
        return {
            "rc": None,
            "timed_out": True,
            "seconds": round(time.time() - t0, 3),
            "stdout": (e.stdout or "")[-4000:] if isinstance(e.stdout, str) else "",
            "stderr": (e.stderr or "")[-4000:] if isinstance(e.stderr, str) else "",
        }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--bin", default=os.path.join(HERE, "pristine"))
    args = ap.parse_args()
    binary = os.path.abspath(args.bin)
    os.makedirs(OUTDIR, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="pristine-blackbox-")
    results = []

    def case(name, argv, **kw):
        r = run(binary, argv, **kw)
        r["case"] = name
        r["argv"] = argv
        results.append(r)
        first = (r["stdout"].strip().splitlines() or [""])[0]
        print("%-32s rc=%-5s %6.2fs  %s" % (name, r["rc"], r["seconds"], first[:80]))
        return r

    # CLI / reader / evaluator basics
    case("expr_ok", ["-e", "(+ 1 2)"])
    case("expr_empty", ["-e", ""])
    case("expr_unterminated", ["-e", "(+ 1"])
    case("expr_unbalanced_close", ["-e", ")"])
    case("expr_bad_string", ["-e", '(println "abc)'])
    case("expr_div_zero", ["-e", "(println (/ 1 0))"])
    case("expr_mod_zero", ["-e", "(println (% 1 0))"])
    case("expr_unbound", ["-e", "(println nope)"])
    case("expr_call_nonfn", ["-e", "(def x 1) (x 2)"])
    case("expr_huge_int_literal", ["-e", "(println 99999999999999999999999999999999)"])
    case("expr_negative_hex", ["-e", "(println -0x10)"])
    case("expr_dot5", ["-e", "(println .5)"])
    case("expr_nan_map", ["-e", "(def m (hash-map)) (assoc m (/ 0.0 0.0) 1) (println (len m))"])
    case("expr_float_key", ["-e", "(def m (hash-map)) (assoc m 1.0 :x) (println (get m 1))"])
    case("expr_unicode", ["-e", '(println "héllo" (len "héllo"))'])
    case("expr_utf8_equiv_set",
         ["-e", '(def a (str "e" (u8->str (u8-array 204 129)))) (def b "é") (println (len (hash-set a b)) (= a b))'])
    case("expr_struct_mismatch",
         ["-e", "(def-struct P [x :u32]) (def p (P 1u32)) (struct/set! p :x -1) (println p)"])
    case("expr_ffi_missing", ["--trusted", "-e", '(def-c-lib nope "/no/such/lib.so" [f :i32 [] "f"]) (println :after)'])
    case("expr_unknown_scheme", ["-e", '(println (sys.io/open "bogus://x" 1u32))'])

    # Missing files / file mode / invalid bytes
    case("missing_file", [os.path.join(tmp, "does-not-exist.lisp")])
    case("directory_arg", [tmp])
    bad = os.path.join(tmp, "invalid-utf8.lisp")
    open(bad, "wb").write(b"(println \"\xff\xfe\")\n")
    case("invalid_utf8", [bad])
    nul = os.path.join(tmp, "nul.lisp")
    open(nul, "wb").write(b"(println :a)\x00\n(println :b)\n")
    case("nul_byte", [nul])
    empty = os.path.join(tmp, "empty.lisp")
    open(empty, "w").write("")
    case("empty_file", [empty])

    # Deep nesting / deep recursion / huge token
    nested = os.path.join(tmp, "nested.lisp")
    open(nested, "w").write("(" * 20000 + "0" + ")" * 20000)
    case("nested_20k", [nested], timeout=20)
    nested2 = os.path.join(tmp, "nested2.lisp")
    open(nested2, "w").write("(" * 2000 + "0" + ")" * 2000)
    case("nested_2k", [nested2], timeout=20)
    deep = os.path.join(tmp, "deep.lisp")
    open(deep, "w").write(
        "(defn f [n] (if (= n 0) 0 (+ 1 (f (- n 1)))))\n(println (f 200000))\n"
    )
    case("nontail_200k", [deep], timeout=30)
    tail = os.path.join(tmp, "tail.lisp")
    open(tail, "w").write(
        "(defn f [n acc] (if (= n 0) acc (f (- n 1) (+ acc 1))))\n(println (f 10000000 0))\n"
    )
    case("tail_10m", [tail], timeout=30)
    huge = os.path.join(tmp, "huge-token.lisp")
    open(huge, "w").write("(def " + "x" * 1_000_000 + " 1)\n(println :ok)\n")
    case("huge_token", [huge], timeout=20)

    # REPL
    case("repl_basic", ["--repl"], stdin_data="(+ 1 2)\n(println :hi)\n", timeout=10)
    case("repl_incomplete", ["--repl"], stdin_data="(+ 1\n", timeout=10)
    case("repl_exit", ["--repl"], stdin_data="", timeout=10)

    # FD lifecycle under a low limit: 2000 open/close cycles should not leak.
    fdfile = os.path.join(tmp, "fd.txt")
    fdprog = os.path.join(tmp, "fd.lisp")
    open(fdprog, "w").write(
        '(loop [i 0] (if (= i 2000) :done\n'
        '  (do (with [f (io/open? "file://%s" #{:write :create :truncate})] :ok)\n'
        '      (recur (+ i 1)))))\n(println :done)\n' % fdfile
    )
    case("fd_2000_lowlimit", ["--trusted", fdprog], timeout=60, nofile=64)

    # Determinism: maps print in hash order; a fresh process may differ.
    det_out = []
    for _ in range(5):
        r = run(binary, ["-e", '(println (hash-map :a 1 :b 2 :c 3 :d 4 :e 5))'], timeout=10)
        det_out.append(r["stdout"])
    results.append({
        "case": "map_print_determinism",
        "rc": 0,
        "distinct_outputs": len(set(det_out)),
        "sample": det_out[0],
    })
    print("%-32s distinct_outputs=%d" % ("map_print_determinism", len(set(det_out))))

    # Full demo repeated: checks exit and whether concurrent WAL byte count varies.
    demo_outs = []
    for i in range(3):
        r = run(binary, [], timeout=60)
        demo_outs.append((r["rc"], r["stdout"]))
        print("%-32s rc=%s  %s" % ("demo_%d" % i, r["rc"], r["stdout"].strip().splitlines()[-1][:70]))
    results.append({
        "case": "demo_repeat",
        "rcs": [x[0] for x in demo_outs],
        "distinct_outputs": len(set(x[1] for x in demo_outs)),
    })

    # Unknown flag is treated as a filename.
    case("unknown_flag", ["--definitely-not-a-flag"])

    path = os.path.join(OUTDIR, "blackbox_results.json")
    with open(path, "w") as f:
        json.dump(results, f, indent=2)
    print("\nwrote", path)
    shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
