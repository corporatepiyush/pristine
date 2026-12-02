#!/usr/bin/env python3
"""Benchmark driver for the PRISTINE interpreter (section 9 of the plan).

Protocol
--------
* Every benchmark prints exactly one ``RESULT <value>`` line.
* The value is checked against ``bench/expected.tsv`` on every run, so a
  benchmark that silently fails or is optimised away is reported as failure.
* 1 warmup run (discarded) followed by N measured runs (default 5).
* Wall time is measured externally around fork/exec; user/sys/peak-RSS come
  from ``os.wait4`` rusage.  A hard per-run timeout kills the child.
* Reported per bench: median, mean, stdev, CV%, min, max, median user/sys,
  peak RSS, checksum, exit code.
* Raw per-run rows and the summary are written as CSV under
  ``reports/macos/baseline/`` (override with ``--outdir``).

Usage
-----
    bench/measure.py                                  # all, ref binary, 5 runs
    bench/measure.py -b ./pristine_opt -o /tmp/out --label opt
    bench/measure.py -B B02 -r 9
    bench/measure.py --verify-only                    # checksums only, no timing

CSV schema
----------
raw:      bench,run,kind,wall_ms,user_ms,sys_ms,maxrss_kb,exit,result,ok
summary:  bench,runs,median_ms,mean_ms,stdev_ms,cv_pct,min_ms,max_ms,
          user_ms,sys_ms,maxrss_kb,result,exit,ok
"""

from __future__ import annotations

import argparse
import csv
import datetime as dt
import glob
import hashlib
import json
import os
import platform
import re
import statistics
import subprocess
import sys
import tempfile
import time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
RESULT_RE = re.compile(r"^RESULT (.+)$")


def load_expected(path: str) -> dict[str, str]:
    exp: dict[str, str] = {}
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            parts = line.split("\t")
            if len(parts) >= 2:
                exp[parts[0]] = parts[1]
    return exp


EXTRA_ARGS: list[str] = []


def run_once(binary: str, program: str, timeout_s: float) -> dict:
    """Run one benchmark.  Returns a dict with timing, rusage and output."""
    fd, out_path = tempfile.mkstemp(prefix="pristine_bench_", suffix=".out")
    os.close(fd)
    deadline = time.perf_counter() + timeout_s
    t0 = time.perf_counter()
    with open(out_path, "wb") as out_f, open(os.devnull, "wb") as err_f:
        proc = subprocess.Popen([binary] + EXTRA_ARGS + [program], stdout=out_f, stderr=err_f)
        pid, status, ru = 0, 0, None
        timed_out = False
        while True:
            wpid, wstatus, wru = os.wait4(proc.pid, os.WNOHANG)
            if wpid != 0:
                pid, status, ru = wpid, wstatus, wru
                break
            if time.perf_counter() > deadline:
                timed_out = True
                try:
                    proc.kill()
                except ProcessLookupError:
                    pass
                pid, status, ru = os.wait4(proc.pid, 0)
                break
            time.sleep(0.001)
        wall_ms = (time.perf_counter() - t0) * 1000.0
    proc.returncode = os.waitstatus_to_exitcode(status) if not timed_out else 124

    try:
        text = open(out_path, "r", encoding="utf-8", errors="replace").read()
    finally:
        try:
            os.unlink(out_path)
        except OSError:
            pass

    results = [m.group(1) for m in (RESULT_RE.match(l) for l in text.splitlines()) if m]
    return {
        "wall_ms": wall_ms,
        "user_ms": (ru.ru_utime * 1000.0) if ru else float("nan"),
        "sys_ms": (ru.ru_stime * 1000.0) if ru else float("nan"),
        "maxrss_kb": (ru.ru_maxrss / 1024.0) if ru else float("nan"),
        "exit": proc.returncode,
        "timed_out": timed_out,
        "results": results,
        "stdout_tail": "\n".join(text.splitlines()[-3:]),
    }


def read_summary(path: str) -> dict[str, float]:
    out: dict[str, float] = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            out[row["bench"]] = float(row["median_ms"])
    return out


def main(argv: list[str]) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("-b", "--binary", default=os.path.join(ROOT, "pristine_baseline_ref"))
    ap.add_argument("-r", "--runs", type=int, default=5, help="measured runs (default 5)")
    ap.add_argument("-w", "--warmup", type=int, default=1)
    ap.add_argument("-t", "--timeout", type=float, default=60.0)
    ap.add_argument("-B", "--bench", default="", help="only bench ids containing this")
    ap.add_argument("-o", "--outdir", default=os.path.join(ROOT, "reports", "macos", "baseline"))
    ap.add_argument("--label", default=None, help="label used in the file names")
    ap.add_argument("--expected", default=os.path.join(ROOT, "bench", "expected.tsv"))
    ap.add_argument("--verify-only", action="store_true")
    ap.add_argument("--compare", default=None, metavar="SUMMARY_CSV",
                    help="also print ratios against this summary CSV")
    args = ap.parse_args(argv)

    binary = os.path.abspath(args.binary)
    if not os.access(binary, os.X_OK):
        print(f"error: not executable: {binary}", file=sys.stderr)
        return 2

    # Safe mode is the default for scripts in new builds; the frozen baseline
    # predates --trusted, so detect support instead of passing it blindly.
    global EXTRA_ARGS
    try:
        probe = subprocess.run([binary, "--help"], capture_output=True, text=True, timeout=5)
        if "--trusted" in (probe.stdout + probe.stderr):
            EXTRA_ARGS = ["--trusted"]
    except Exception:
        EXTRA_ARGS = []

    expected = load_expected(args.expected)
    programs = sorted(glob.glob(os.path.join(ROOT, "bench", "B*.lisp")))
    programs = [p for p in programs if args.bench in os.path.basename(p)]
    if not programs:
        print("error: no benchmarks matched", file=sys.stderr)
        return 2

    label = args.label or os.path.splitext(os.path.basename(binary))[0]
    stamp = dt.datetime.now().strftime("%Y%m%dT%H%M%S")
    os.makedirs(args.outdir, exist_ok=True)
    raw_path = os.path.join(args.outdir, f"bench_raw_{label}_{stamp}.csv")
    sum_path = os.path.join(args.outdir, f"bench_summary_{label}_{stamp}.csv")
    meta_path = os.path.join(args.outdir, f"bench_meta_{label}_{stamp}.json")

    raw_rows: list[dict] = []
    sum_rows: list[dict] = []
    failures: list[str] = []

    print(f"binary : {binary}")
    print(f"label  : {label}")
    print(f"runs   : {args.warmup} warmup + {args.runs} measured, timeout {args.timeout:.0f}s")
    print()

    for program in programs:
        bench = os.path.splitext(os.path.basename(program))[0]
        exp = expected.get(bench)
        if exp is None:
            print(f"!! {bench}: missing entry in {args.expected}")
            failures.append(bench)
            continue

        ok = True
        for w in range(args.warmup):
            r = run_once(binary, program, args.timeout)
            if r["timed_out"] or r["exit"] != 0 or r["results"] != [exp]:
                ok = False
                print(f"!! {bench}: warmup failed: exit={r['exit']} timeout={r['timed_out']} "
                      f"result={r['results']} expected={[exp]}\n   {r['stdout_tail']}")
                break
        if not ok:
            failures.append(bench)
            continue

        walls: list[float] = []
        users: list[float] = []
        syss: list[float] = []
        rsss: list[float] = []
        exits: set[int] = set()

        if args.verify_only:
            continue

        for i in range(args.runs):
            r = run_once(binary, program, args.timeout)
            row_ok = (not r["timed_out"]) and r["exit"] == 0 and r["results"] == [exp]
            if not row_ok:
                ok = False
                print(f"!! {bench}: run {i} failed: exit={r['exit']} timeout={r['timed_out']} "
                      f"result={r['results']} expected={[exp]}")
                failures.append(bench)
                break
            walls.append(r["wall_ms"])
            users.append(r["user_ms"])
            syss.append(r["sys_ms"])
            rsss.append(r["maxrss_kb"])
            exits.add(r["exit"])
            raw_rows.append({
                "bench": bench, "run": i, "kind": "measured",
                "wall_ms": f"{r['wall_ms']:.3f}", "user_ms": f"{r['user_ms']:.3f}",
                "sys_ms": f"{r['sys_ms']:.3f}", "maxrss_kb": f"{r['maxrss_kb']:.0f}",
                "exit": r["exit"], "result": r["results"][0], "ok": "1",
            })
        if not ok:
            continue

        median = statistics.median(walls)
        mean = statistics.fmean(walls)
        stdev = statistics.stdev(walls) if len(walls) > 1 else 0.0
        cv = (stdev / mean * 100.0) if mean else 0.0
        sum_rows.append({
            "bench": bench, "runs": len(walls),
            "median_ms": f"{median:.3f}", "mean_ms": f"{mean:.3f}",
            "stdev_ms": f"{stdev:.3f}", "cv_pct": f"{cv:.2f}",
            "min_ms": f"{min(walls):.3f}", "max_ms": f"{max(walls):.3f}",
            "user_ms": f"{statistics.median(users):.3f}",
            "sys_ms": f"{statistics.median(syss):.3f}",
            "maxrss_kb": f"{max(rsss):.0f}",
            "result": exp, "exit": ",".join(str(e) for e in sorted(exits)), "ok": "1",
        })
        print(f"{bench:<5} median {median:8.1f} ms  cv {cv:5.2f}%  "
              f"min {min(walls):8.1f}  max {max(walls):8.1f}  rss {max(rsss):7.0f} kB  {exp}")

    if args.verify_only:
        print()
        print("verify-only: all checksums OK" if not failures else f"FAILED: {failures}")
        return 0 if not failures else 1

    if raw_rows:
        with open(raw_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(raw_rows[0].keys()))
            w.writeheader()
            w.writerows(raw_rows)
    if sum_rows:
        with open(sum_path, "w", newline="", encoding="utf-8") as f:
            w = csv.DictWriter(f, fieldnames=list(sum_rows[0].keys()))
            w.writeheader()
            w.writerows(sum_rows)

    def cmd(args: list[str]) -> str:
        try:
            return subprocess.run(args, capture_output=True, text=True).stdout.strip()
        except OSError:
            return ""

    sha = None
    if os.path.exists(binary):
        h = hashlib.sha256()
        with open(binary, "rb") as bf:
            for chunk in iter(lambda: bf.read(1 << 20), b""):
                h.update(chunk)
        sha = h.hexdigest()

    meta = {
        "label": label,
        "binary": binary,
        "binary_sha256": sha,
        "timestamp": stamp,
        "host": platform.node(),
        "platform": platform.platform(),
        "machine": platform.machine(),
        "processor": cmd(["sysctl", "-n", "machdep.cpu.brand_string"]) or platform.processor(),
        "mem_bytes": cmd(["sysctl", "-n", "hw.memsize"]),
        "swift": cmd(["swift", "--version"]),
        "cpu_count": os.cpu_count(),
        "loadavg": list(os.getloadavg()),
        "warmup": args.warmup, "runs": args.runs, "timeout_s": args.timeout,
        "raw_csv": os.path.basename(raw_path), "summary_csv": os.path.basename(sum_path),
        "failures": failures,
    }
    with open(meta_path, "w", encoding="utf-8") as f:
        json.dump(meta, f, indent=2)

    print()
    print(f"raw     : {raw_path}")
    print(f"summary : {sum_path}")
    print(f"meta    : {meta_path}")

    if args.compare:
        base = read_summary(args.compare)
        print()
        print(f"ratios vs {args.compare} (current/baseline; <1 is faster):")
        ratios = []
        for row in sum_rows:
            b = base.get(row["bench"])
            if b:
                ratio = float(row["median_ms"]) / b
                ratios.append(ratio)
                print(f"  {row['bench']:<5} {float(row['median_ms']):8.1f} ms / {b:8.1f} ms = {ratio:6.3f}x")
        if ratios:
            geo = 1.0
            for r in ratios:
                geo *= r
            geo **= 1.0 / len(ratios)
            print(f"  geomean: {geo:.4f}x")

    if failures:
        print(f"\nFAILED benches: {', '.join(failures)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
