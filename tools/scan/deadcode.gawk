# Dead/duplicate code scanner: definitions whose name has no call site in the
# scanned Swift sources, and duplicated helper names across files. Public API and
# overrides are excluded because their callers may live outside the module.
# Usage: gawk -f lib.gawk -f deadcode.gawk [--] file.swift ...
BEGIN {
    findings = 0
    files = ARGC - 1
    total_defs = 0
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        n = load_file(file, TMP)
        LINES[file] = n
        depth = 0; protoDepth = 0
        for (i = 1; i <= n; i++) {
            LINES2[file, i] = TMP[i]
            line = TMP[i]
            code = strip_code(line)
            if (protoDepth == 0 && code ~ /(^|[ \t])protocol[ \t]+[A-Za-z_]/)
                protoDepth = depth + 1
            depth += count_char(code, "{") - count_char(code, "}")
            if (depth < 0) depth = 0
            inProtocol = protoDepth > 0
            if (protoDepth > 0 && depth < protoDepth) protoDepth = 0
            if (inProtocol) continue
            name = def_name(code)
            if (name == "" || name == "init" || name == "deinit") continue
            if (code ~ /(^|[ \t])(public|open|override|@objc|@IBAction|@objcMembers)[ \t]/) continue
            total_defs++
            DEF_FILE[total_defs] = file
            DEF_LINE[total_defs] = i
            DEF_NAME[total_defs] = name
            DEF_TEXT[total_defs] = trim(line)
            DEF_RAW[total_defs] = line
        }
    }

    # Count call sites in all sources, including member and free calls.
    for (d = 1; d <= total_defs; d++) {
        name = DEF_NAME[d]
        refs = 0
        for (ai = 1; ai < ARGC; ai++) {
            file = ARGV[ai]
            for (i = 1; i <= LINES[file]; i++) {
                if (i == DEF_LINE[d] && file == DEF_FILE[d]) continue
                code = strip_code(LINES2[file, i])
                if (code ~ ("(^|[^A-Za-z0-9_])" name "([^A-Za-z0-9_]|$)")) refs++
            }
        }
        if (refs == 0 && DEF_NAME[d] != "makeIterator")
            add_finding("info", "dead-candidate", DEF_FILE[d], DEF_LINE[d],
                DEF_NAME[d] " has no call site in Sources; confirm reflection/dynamic use")
    }

    for (a = 1; a <= total_defs; a++) {
        for (b = a + 1; b <= total_defs; b++) {
            if (DEF_NAME[a] == DEF_NAME[b] && DEF_FILE[a] != DEF_FILE[b]) {
                if (DEF_FILE[a] ~ /CapabilityAPI\.swift$/ || DEF_FILE[b] ~ /CapabilityAPI\.swift$/) continue
                if (DEF_NAME[a] == "main" || DEF_NAME[a] == "lispFormat" ||
                    DEF_NAME[a] == "makeIterator" || DEF_NAME[a] == "next") continue
                if (DEF_RAW[a] !~ /^func[ \t]/ || DEF_RAW[b] !~ /^func[ \t]/) continue
                add_finding("low", "duplicate-name", DEF_FILE[b], DEF_LINE[b],
                    DEF_NAME[b] " also defined at " DEF_FILE[a] ":" DEF_LINE[a] "; check for divergent helpers")
            }
        }
    }
    print_findings("Dead/duplicate code")
    print "Definitions scanned: " total_defs " in " files " files"
}
