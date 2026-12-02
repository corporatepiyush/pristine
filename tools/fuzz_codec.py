#!/usr/bin/env python3
"""Fuzz the codec decoders with bounded random inputs.

Each iteration runs a fresh interpreter process so a crash/corruption cannot
poison later cases. A signal (negative return code) or timeout is a failure;
normal success and ordinary error values are both acceptable.
"""

import argparse
import os
import random
import subprocess
import sys

DECODERS = [
    ("inflate", "(codec/inflate (u8-array {bytes}) 4096)"),
    ("gunzip", "(codec/gunzip (u8-array {bytes}) 4096)"),
    ("unzstd", "(codec/unzstd (u8-array {bytes}) 4096)"),
    ("unlz4", "(codec/unlz4 (u8-array {bytes}) 4096)"),
]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("-b", "--binary", default="./.build/release/pristine")
    parser.add_argument("-n", "--iterations", type=int, default=300)
    parser.add_argument("-s", "--seed", type=int, default=0xC0DEC)
    parser.add_argument("-t", "--timeout", type=float, default=5.0)
    args = parser.parse_args()

    if not os.access(args.binary, os.X_OK):
        print(f"error: not executable: {args.binary}", file=sys.stderr)
        return 2

    rng = random.Random(args.seed)
    failures = 0
    for i in range(args.iterations):
        name, template = rng.choice(DECODERS)
        length = rng.randrange(0, 257)
        data = " ".join(str(rng.randrange(256)) for _ in range(length))
        expr = template.format(bytes=data)
        try:
            proc = subprocess.run(
                [args.binary, "-e", expr],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                timeout=args.timeout,
            )
        except subprocess.TimeoutExpired:
            print(f"FAIL {i} {name}: timeout")
            failures += 1
            continue
        if proc.returncode < 0:
            print(f"FAIL {i} {name}: signal {-proc.returncode} expr={expr}")
            failures += 1
            continue
        if proc.returncode not in (0, 1):
            print(f"FAIL {i} {name}: exit {proc.returncode} expr={expr}")
            failures += 1
    if failures:
        print(f"codec fuzz: {failures} failure(s)")
        return 1
    print(f"codec fuzz: {args.iterations} cases clean")
    return 0


if __name__ == "__main__":
    sys.exit(main())
