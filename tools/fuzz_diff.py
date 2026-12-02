#!/usr/bin/env python3
"""Deterministic differential fuzz driver (L12 / section 8).

Generates random but *deterministic* PRISTINE programs from a small grammar,
runs them against two interpreter binaries and compares stdout + exit status.
It is used to compare the frozen baseline with the optimized build.

The generator deliberately avoids constructs that are known to be
nondeterministic or broken in the reference binary:

* maps/sets are never printed or iterated (Swift Dictionary order is random);
* ``defn`` bodies never contain ``loop`` (reference-binary hang; the
  optimized binary fixes it, so it would produce a false diff);
* the ``?`` sugar is only used inside ``defn``/``fn`` (its ``retIfErr``
  semantics differ at top level);
* ``->?`` and the ``a.b`` stdlib io helpers are not generated;
* all loop/recursion bounds are compile-time constants, so programs halt.

Usage:
    tools/fuzz_diff.py                            # 100 programs, baseline vs opt
    tools/fuzz_diff.py -n 2000 --seed 7
    tools/fuzz_diff.py -n 50 -b ./pristine_baseline_ref -b ./pristine_opt
    tools/fuzz_diff.py -n 20 --repeat 2           # also detect nondeterminism
    tools/fuzz_diff.py --keep-dir /tmp/fuzz --verbose

Exit status: 0 if all programs match, 1 on any mismatch/failure, 2 on setup
error.  Mismatching programs are written under
``reports/macos/baseline/fuzz_failures/`` (or ``--keep-dir``).
"""

from __future__ import annotations

import argparse
import datetime as dt
import os
import random
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

SUFFIXES = ["", "u8", "u16", "u32", "i8", "i16", "i32", "u64"]


class Gen:
    """Small program generator with a reproducible RNG."""

    def __init__(self, rng: random.Random):
        self.rng = rng
        self.uid = 0
        self.lines: list[str] = []
        self.checks: list[str] = []

    # ---- helpers -------------------------------------------------------
    def name(self, prefix: str) -> str:
        self.uid += 1
        return f"{prefix}{self.uid}"

    def num(self, lo: int = 0, hi: int = 1000) -> str:
        return str(self.rng.randrange(lo, hi))

    def atom(self, vars_: list[str]) -> str:
        r = self.rng.random()
        if vars_ and r < 0.40:
            return self.rng.choice(vars_)
        if r < 0.50:
            return str(self.rng.randrange(-500, 500))
        return str(self.rng.randrange(0, 1000))

    def expr(self, vars_: list[str], depth: int) -> str:
        if depth <= 0:
            return self.atom(vars_)
        r = self.rng.random()
        if r < 0.55:
            op = self.rng.choice(["+", "-", "*"])
            return f"({op} {self.expr(vars_, depth-1)} {self.expr(vars_, depth-1)})"
        if r < 0.65:
            # literal non-zero divisor
            return f"(/ {self.expr(vars_, depth-1)} {self.rng.randrange(1, 97)})"
        if r < 0.75:
            return f"(% {self.expr(vars_, depth-1)} {self.rng.randrange(1, 97)})"
        if r < 0.85:
            return (f"(if (< {self.expr(vars_, depth-1)} {self.expr(vars_, depth-1)}) "
                    f"{self.expr(vars_, depth-1)} {self.expr(vars_, depth-1)})")
        if r < 0.93:
            v = self.name("x")
            return f"(let [{v} {self.expr(vars_, depth-1)}] {self.expr(vars_ + [v], depth-1)})"
        return f"(bit-xor {self.expr(vars_, depth-1)} {self.expr(vars_, depth-1)})"

    # ---- section generators -------------------------------------------
    def sec_arith(self) -> None:
        n = self.name("a")
        e = self.expr([], self.rng.randrange(2, 5))
        self.lines.append(f"(def {n} {e})")
        self.checks.append(n)

    def sec_typed(self) -> None:
        suf = self.rng.choice(SUFFIXES)
        a = str(self.rng.randrange(0, 200)) + suf
        b = str(self.rng.randrange(0, 200)) + suf
        n = self.name("t")
        self.lines.append(f"(def {n} ({self.rng.choice(['+','-','*'])} {a} {b}))")
        self.checks.append(n)

    def sec_loop(self) -> None:
        fn = self.name("loop")
        step = self.rng.choice(["+", "-", "*"])
        bound = self.rng.randrange(5, 500)
        self.lines.append(
            f"(def {fn} (fn [n] (loop [i 0 acc {self.rng.randrange(0, 5)}] "
            f"(if (= i n) acc (recur (+ i 1) ({step} acc i))))))"
        )
        n = self.name("lr")
        self.lines.append(f"(def {n} ({fn} {bound}))")
        self.checks.append(n)

    def sec_recursion(self) -> None:
        fn = self.name("rec")
        bound = self.rng.randrange(10, 400)
        self.lines.append(
            f"(def {fn} (fn self [n acc] (if (= n 0) acc (self (- n 1) (+ acc n)))))"
        )
        n = self.name("rr")
        self.lines.append(f"(def {n} ({fn} {bound} 0))")
        self.checks.append(n)

    def sec_closure(self) -> None:
        fn = self.name("mkadd")
        k = self.rng.randrange(1, 100)
        self.lines.append(f"(def {fn} (fn [] (fn [x] (+ x {k}))))")
        n = self.name("cl")
        v = self.rng.randrange(0, 1000)
        self.lines.append(f"(def {n} (({fn}) {v}))")
        self.checks.append(n)

    def sec_array(self) -> None:
        fn = self.name("arr")
        bound = self.rng.randrange(10, 500)
        self.lines.append(
            f"(def {fn} (fn [n] (let [a (array)] "
            f"(do (loop [i 0] (if (= i n) :done (do (array/push! a (* i {self.rng.randrange(1, 5)})) (recur (+ i 1))))) "
            f"(loop [i 0 acc 0] (if (= i n) acc (recur (+ i 1) (+ acc (get a i)))))))))"
        )
        n = self.name("ar")
        self.lines.append(f"(def {n} ({fn} {bound}))")
        self.checks.append(n + f" (len (slice [{self.num()} {self.num()}] 0 1))")

    def sec_string(self) -> None:
        n = self.name("st")
        a = self.rng.randrange(0, 1000)
        self.lines.append(f"(def {n} (str \"v\" {a} \"-\" (+ {a} 1)))")
        self.checks.append(f"(len {n})")

    def sec_iter(self) -> None:
        items = " ".join(str(self.rng.randrange(0, 100)) for _ in range(self.rng.randrange(4, 12)))
        n = self.name("it")
        mode = self.rng.randrange(3)
        if mode == 0:
            body = f"(iter/map (fn [x] (* x 3)) [{items}])"
        elif mode == 1:
            body = f"(iter/filter (fn [x] (= 0 (% x 2))) [{items}])"
        else:
            body = f"(iter/take {self.rng.randrange(1, 5)} [{items}])"
        self.lines.append(
            f"(def {n} (iter/reduce (fn [a x] (+ a x)) 0 {body}))"
        )
        self.checks.append(n)

    def sec_match(self) -> None:
        n = self.name("m")
        v = self.rng.randrange(0, 3)
        self.lines.append(
            f"(def {n} (match (ok {self.num()}) (ok x) (+ x {v}) (err e) :err))"
        )
        self.checks.append(n)

    def sec_bit(self) -> None:
        n = self.name("b")
        self.lines.append(f"(def {n} (bit-or {self.rng.randrange(0, 1<<20)} {self.rng.randrange(0, 1<<20)}))")
        self.checks.append(n)

    # ---- program -------------------------------------------------------
    def program(self) -> str:
        sections = [self.sec_arith, self.sec_typed, self.sec_loop, self.sec_recursion,
                    self.sec_closure, self.sec_array, self.sec_string, self.sec_iter,
                    self.sec_match, self.sec_bit]
        self.lines.append(";; generated by tools/fuzz_diff.py")
        picks = self.rng.randrange(2, 6)
        for _ in range(picks):
            self.rng.choice(sections)()
        self.lines.append(f'(println "N" {len(self.checks)})')
        for i, c in enumerate(self.checks):
            self.lines.append(f'(println "V{i}" {c})')
        # Final wide checksum: fold every check into one value.
        acc = "0"
        for c in self.checks:
            acc = f"(+ {acc} {c})"
        self.lines.append(f'(println "RESULT" {acc})')
        return "\n".join(self.lines) + "\n"


def run(binary: str, program_path: str, timeout: float) -> tuple[int, str, str]:
    try:
        p = subprocess.run([binary, program_path], capture_output=True, text=True,
                           timeout=timeout)
        return p.returncode, p.stdout, p.stderr
    except subprocess.TimeoutExpired as e:
        out = e.stdout.decode() if isinstance(e.stdout, bytes) else (e.stdout or "")
        return 124, out, "TIMEOUT"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-n", "--count", type=int, default=100)
    ap.add_argument("-s", "--seed", type=int, default=1)
    ap.add_argument("-t", "--timeout", type=float, default=30.0)
    ap.add_argument("-a", "--bin-a", default=os.path.join(ROOT, "pristine_baseline_ref"))
    ap.add_argument("-b", "--bin-b", default=os.path.join(ROOT, "pristine_opt"))
    ap.add_argument("--repeat", type=int, default=1,
                    help="run bin-a this many times and require identical output (nondeterminism guard)")
    ap.add_argument("--keep-dir", default=None,
                    help="directory for failing programs (default reports/macos/baseline/fuzz_failures)")
    ap.add_argument("--max-keep", type=int, default=25)
    ap.add_argument("-v", "--verbose", action="store_true")
    args = ap.parse_args(argv)

    for b in (args.bin_a, args.bin_b):
        if not os.access(os.path.abspath(b), os.X_OK):
            print(f"error: not executable: {b}", file=sys.stderr)
            return 2

    keep_dir = args.keep_dir or os.path.join(ROOT, "reports", "macos", "baseline", "fuzz_failures")
    os.makedirs(keep_dir, exist_ok=True)
    stamp = dt.datetime.now().strftime("%Y%m%dT%H%M%S")
    tmpdir = tempfile.mkdtemp(prefix="pristine_fuzz_")

    mismatches = 0
    nondet = 0
    kept = 0

    for i in range(args.count):
        program_seed = args.seed * 1_000_003 + i
        rng = random.Random(program_seed)
        src = Gen(rng).program()
        path = os.path.join(tmpdir, f"prog_{i:06d}.lisp")
        with open(path, "w", encoding="utf-8") as f:
            f.write(src)

        base_rc, base_out, base_err = run(args.bin_a, path, args.timeout)
        if base_rc == 124:
            print(f"[{i}] TIMEOUT on bin-a ({args.bin_a})")
            mismatches += 1
            continue
        if base_rc != 0:
            print(f"[{i}] bin-a exit {base_rc}: {base_err.strip()[:200]}")
            mismatches += 1
            continue

        det_ok = True
        if args.repeat > 1:
            for _ in range(args.repeat - 1):
                rc2, out2, _ = run(args.bin_a, path, args.timeout)
                if rc2 != base_rc or out2 != base_out:
                    det_ok = False
                    break
        if not det_ok:
            nondet += 1
            print(f"[{i}] NONDETERMINISTIC on bin-a")
            mismatches += 1
            if kept < args.max_keep:
                keep = os.path.join(keep_dir, f"nondet_{stamp}_{i}.lisp")
                open(keep, "w", encoding="utf-8").write(src)
                kept += 1
            continue

        rc2, out2, err2 = run(args.bin_b, path, args.timeout)
        if rc2 != base_rc or out2 != base_out:
            mismatches += 1
            print(f"[{i}] MISMATCH seed={program_seed} (bin-a rc={base_rc}, bin-b rc={rc2})")
            if kept < args.max_keep:
                keep = os.path.join(keep_dir, f"mismatch_{stamp}_{i}.lisp")
                open(keep, "w", encoding="utf-8").write(src)
                kept += 1
            if args.verbose:
                import difflib
                diff = difflib.unified_diff(base_out.splitlines(), out2.splitlines(),
                                            fromfile="bin-a", tofile="bin-b", lineterm="")
                print("\n".join(diff))
                if err2:
                    print(f"bin-b stderr: {err2.strip()[:500]}")
        elif args.verbose:
            print(f"[{i}] ok ({len(base_out)} bytes)")

    print()
    print(f"programs: {args.count}  mismatches: {mismatches}  "
          f"(nondeterministic: {nondet}, kept: {kept})")
    if mismatches == 0:
        print(f"OK: {args.count} generated programs agree between "
              f"{os.path.basename(args.bin_a)} and {os.path.basename(args.bin_b)}")
        return 0
    print(f"FAILURES kept under {keep_dir}")
    return 1


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
