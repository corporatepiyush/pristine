# Aggregate raw `lldb -p PID -o 'thread backtrace all'` outputs.
# Usage: gawk -f tools/lldb_agg.awk -v top=40 raw.txt
#
# Each sample is separated by a line containing ===SAMPLE=== (optional for a
# single-sample file). Only the main thread (thread #1) is counted. Frames are
# normalized to "symbol at file:line" without the module/address prefix.

BEGIN {
    top = (top > 0) ? top : 40
    nframes = 0
    nsamples = 0
}

/^===SAMPLE===$/ {
    flush_sample()
    next
}

# Main thread start.
/^[ *]*thread #1([, ]|$)/ {
    in_main = 1
    next
}

# Any other thread terminates the main-thread frame list.
/^[ *]*thread #[0-9]+([, ]|$)/ {
    if (in_main) {
        flush_sample()
        in_main = 0
    }
    next
}

in_main && match($0, /frame #[0-9]+: .*`/) {
    rest = substr($0, RSTART + RLENGTH)
    sub(/[ \t]+$/, "", rest)
    # Strip LLDB annotations like "[opt]" / "[inlined]" after the location.
    sym = rest
    loc = ""
    at = index(rest, " at ")
    if (at > 0) {
        sym = substr(rest, 1, at - 1)
        loc = substr(rest, at + 4)
        sub(/[ \t]+\[[^]]*\][ \t]*$/, "", loc)
        sub(/[ \t]+$/, "", loc)
    }
    gsub(/[ \t]+/, " ", sym)
    nframes++
    frames[nframes] = sym (loc != "" ? "  " loc : "")
    next
}

function flush_sample(    i, seen, name) {
    if (!in_main && nframes == 0) return
    if (nframes == 0) { in_main = 0; return }
    nsamples++
    self[frames[1]]++
    delete seen
    for (i = 1; i <= nframes; i++) {
        name = frames[i]
        if (!(name in seen)) {
            seen[name] = 1
            incl[name]++
        }
    }
    nframes = 0
    in_main = 0
}

END {
    flush_sample()
    if (nsamples == 0) {
        print "no main-thread samples parsed" > "/dev/stderr"
        exit 1
    }
    printf "samples=%d\n", nsamples
    print "\n== SELF (top " top ") =="
    PROCINFO["sorted_in"] = "@val_num_desc"
    n = 0
    for (name in self) {
        printf "%6d %5.1f%%  %s\n", self[name], 100.0 * self[name] / nsamples, name
        if (++n >= top) break
    }
    print "\n== INCLUSIVE (top " top ") =="
    n = 0
    for (name in incl) {
        printf "%6d %5.1f%%  %s\n", incl[name], 100.0 * incl[name] / nsamples, name
        if (++n >= top) break
    }
}
