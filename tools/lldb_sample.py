#!/usr/bin/env python3
"""Sample a running process by repeatedly attaching LLDB, then report frames.

This uses the `lldb --batch -p PID` CLI path rather than the SB API because the
SB async launch path is unreliable on some Swift toolchains. It works on macOS
and in Linux Swift containers (needs ptrace permission).

Usage:
  python3 tools/lldb_sample.py --exe ./pristine_prof --args /tmp/fib32.lisp \
      --samples 20 --interval-ms 30 --out reports/profile.txt

The target should be built with -g for source lines; -O is fine.
"""
import argparse
import collections
import os
import re
import subprocess
import sys
import time


FRAME_RE = re.compile(r"frame #(\d+): .*?`(.+)$")


def parse_bt(text):
    """Return list of frames for the main thread (thread #1)."""
    frames = []
    in_main = False
    for line in text.splitlines():
        if line.startswith("* thread #1") or line.startswith("  thread #1"):
            in_main = True
            continue
        if in_main and re.match(r"\s*thread #\d+", line):
            break
        if not in_main:
            continue
        m = FRAME_RE.search(line)
        if m:
            rest = m.group(2).strip()
            name = rest
            loc = ""
            if " at " in rest:
                name, loc = rest.rsplit(" at ", 1)
                name = name.strip()
                loc = " " + loc.strip()
            frames.append(name + loc)
    return frames


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--exe", required=True)
    ap.add_argument("--args", nargs=argparse.REMAINDER, default=[])
    ap.add_argument("--samples", type=int, default=20)
    ap.add_argument("--interval-ms", type=int, default=30)
    ap.add_argument("--warmup-ms", type=int, default=500)
    ap.add_argument("--out", default="")
    ap.add_argument("--max-frames", type=int, default=8)
    ap.add_argument("--lldb", default="lldb")
    args = ap.parse_args()

    exe = os.path.abspath(args.exe)
    argv = list(args.args)
    if argv and argv[0] == "--":
        argv = argv[1:]

    out_path = os.path.abspath(args.out) if args.out else ""
    if out_path:
        os.makedirs(os.path.dirname(out_path), exist_ok=True)

    log = open("/tmp/lldb_sample_target.out", "wb")
    proc = subprocess.Popen([exe] + argv, stdout=log, stderr=subprocess.STDOUT)
    time.sleep(args.warmup_ms / 1000.0)

    self_counts = collections.Counter()
    incl_counts = collections.Counter()
    stacks = []
    attach_failures = 0

    for _ in range(args.samples):
        if proc.poll() is not None:
            break
        cmd = [args.lldb, "--batch", "-p", str(proc.pid),
               "-o", "thread backtrace all -c 12", "-o", "detach"]
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        except Exception:
            attach_failures += 1
            continue
        frames = parse_bt(r.stdout)
        if not frames:
            attach_failures += 1
        else:
            self_counts[frames[0]] += 1
            for f in set(frames):
                incl_counts[f] += 1
            if len(stacks) < 12:
                stacks.append(frames[: args.max_frames])
        time.sleep(args.interval_ms / 1000.0)

    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
    log.close()

    total = sum(self_counts.values()) or 1
    out = []
    out.append("samples=%d attach_failures=%d target_exit=%s" %
               (sum(self_counts.values()), attach_failures, proc.returncode))
    out.append("\n== SELF (top 40) ==")
    for name, n in self_counts.most_common(40):
        out.append("%6d %5.1f%%  %s" % (n, 100.0 * n / total, name))
    out.append("\n== INCLUSIVE (top 40) ==")
    for name, n in incl_counts.most_common(40):
        out.append("%6d %5.1f%%  %s" % (n, 100.0 * n / total, name))
    out.append("\n== SAMPLE STACKS ==")
    for st in stacks:
        out.append("  " + "\n  ".join(st))
    out.append("\n== TARGET STDOUT ==")
    try:
        out.append(open("/tmp/lldb_sample_target.out", "r", errors="replace").read()[-2000:])
    except OSError:
        pass
    text = "\n".join(out) + "\n"
    print(text)
    if out_path:
        open(out_path, "w").write(text)
    return 0


if __name__ == "__main__":
    sys.exit(main())
