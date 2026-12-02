#!/usr/bin/env python3
"""Generate a large, deterministic PRISTINE startup program (B14).

The generated file contains N top-level forms mixing arithmetic, let, if,
vectors, strings, and small function definitions.  It stresses the reader,
the macro expander and the per-form compiler, which are all re-entered for
every top-level form.

Usage:
    tools/gen_startup.py                       # writes bench/B14.lisp, 20000 forms
    tools/gen_startup.py --forms 20000 --seed 7 -o bench/B14.lisp
    tools/gen_startup.py --check bench/B14.lisp  # exit 1 if file is stale
"""

from __future__ import annotations

import argparse
import hashlib
import os
import random
import sys


def gen_expr(rng: random.Random, prev: str | None) -> str:
    """One self-contained integer expression of moderate depth."""
    kind = rng.randrange(9)

    def atom() -> str:
        if prev is not None and rng.random() < 0.30:
            return prev
        return str(rng.randrange(0, 1000))

    def binop(depth: int) -> str:
        if depth == 0:
            return atom()
        op = rng.choice(["+", "-", "*", "%"])
        a, b = binop(depth - 1), binop(depth - 1)
        if op == "%":
            # literal non-zero divisor: the reference VM traps on modulo by zero
            return f"(% {a} 97)"
        return f"({op} {a} {b})"

    if kind == 0:
        return f"(if (< {atom()} {atom()}) {binop(3)} {binop(3)})"
    if kind == 1:
        return f"(let [x {binop(2)} y {binop(2)}] (+ (* x y) (- x y)))"
    if kind == 2:
        return f"(len [{binop(1)} {binop(1)} {binop(1)}])"
    if kind == 3:
        return f"(len (str \"k\" {binop(2)}))"
    if kind == 4:
        return f"(- {binop(3)} {binop(2)})"
    if kind == 5:
        return f"(do {binop(2)} {binop(3)})"
    return binop(4)


def generate(forms: int, seed: int) -> str:
    if forms < 4:
        raise SystemExit("forms must be >= 4")
    rng = random.Random(seed)
    out: list[str] = []
    out.append(";; GENERATED FILE - do not edit.  Regenerate with tools/gen_startup.py")
    out.append(f";; forms={forms} seed={seed}")
    out.append("(def acc 0)")
    emitted = 1
    i = 0
    prev: str | None = None
    while emitted < forms - 1:
        name = f"v{i}"
        expr = gen_expr(rng, prev)
        if i % 7 == 3:
            # small function definition + call, exercises compileFunction
            fn = f"f{i}"
            body = f"(+ (* x 3) (- y 1))"
            if emitted + 2 >= forms - 1:
                out.append(f"(def {name} {expr})")
                out.append(f"(def acc (+ acc {name}))")
                emitted += 2
            else:
                out.append(f"(defn {fn} [x y] {body})")
                out.append(f"(def {name} ({fn} {rng.randrange(0, 100)} {rng.randrange(0, 100)}))")
                out.append(f"(def acc (+ acc {name}))")
                emitted += 3
        else:
            out.append(f"(def {name} {expr})")
            out.append(f"(def acc (+ acc {name}))")
            emitted += 2
        prev = name
        i += 1
    out.append('(println "RESULT" acc)')
    return "\n".join(out) + "\n"


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--forms", type=int, default=20000)
    ap.add_argument("--seed", type=int, default=12345)
    ap.add_argument("-o", "--out", default=None)
    ap.add_argument("--check", default=None, metavar="PATH",
                    help="verify PATH matches the generated output instead of writing")
    args = ap.parse_args(argv)

    text = generate(args.forms, args.seed)

    if args.check:
        try:
            current = open(args.check, "r", encoding="utf-8").read()
        except FileNotFoundError:
            print(f"stale: {args.check} does not exist", file=sys.stderr)
            return 1
        if current != text:
            print(f"stale: {args.check} differs from generated output", file=sys.stderr)
            return 1
        print(f"ok: {args.check} matches ({len(text)} bytes, sha256 {hashlib.sha256(text.encode()).hexdigest()[:16]})")
        return 0

    out = args.out
    if out is None:
        root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        out = os.path.join(root, "bench", "B14.lisp")
    os.makedirs(os.path.dirname(os.path.abspath(out)), exist_ok=True)
    with open(out, "w", encoding="utf-8") as f:
        f.write(text)
    print(f"wrote {out}: {args.forms} forms, {len(text)} bytes")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
