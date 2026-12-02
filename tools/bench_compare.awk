# Compare two bench_summary_*.csv files by benchmark ID.
# Usage: gawk -f tools/bench_compare.awk baseline.csv optimized.csv
BEGIN { FS = "," }
ARGIND == 1 {
    if (FNR == 1) next
    base[$1] = $3
    next
}
ARGIND == 2 {
    if (FNR == 1) next
    opt[$1] = $3
}
END {
    printf "%-4s %12s %12s %8s\n", "ID", "baseline ms", "optimized ms", "speedup"
    n = 0; logsum = 0
    # stable order
    for (i = 1; i <= 200; i++) {
        id = sprintf("B%02d", i)
        if (!(id in base) || !(id in opt)) continue
        r = base[id] / opt[id]
        printf "%-4s %12.1f %12.1f %7.2fx\n", id, base[id], opt[id], r
        logsum += log(r)
        n++
    }
    printf "\ngeomean over %d benchmarks: %.3fx\n", n, exp(logsum / n)
}
