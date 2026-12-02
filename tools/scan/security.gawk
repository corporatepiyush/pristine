# Security-posture scanner: verification bypasses, unsafe casts, process/env
# escapes, C memory-safety calls, secret logging candidates, and concurrency
# escape hatches. Findings are review prompts with file/line context.
#
# Env reads are classified: XDG_*/HOME/TMPDIR/LANG and the documented PRISTINE_*
# debug/diagnostic knobs are not policy overrides. A helper that forwards a
# getenv argument is treated as harmless only when every literal argument at
# its call sites is one of those names; dynamic policy reads stay flagged.
# `SSL_VERIFY_NONE` is not flagged when the same line/guard is the explicit
# insecure path. `String(cString:)` is not confused with `swiftString(cString:)`.
#
# Usage: gawk -f lib.gawk -f security.gawk [--] file.swift ...
function env_is_safe(name) {
    return name ~ /^XDG_/ || name == "HOME" || name == "TMPDIR" ||
           name == "LANG" || name ~ /^PRISTINE_[A-Z0-9_]*_DEBUG$/ ||
           name == "PRISTINE_DUMP_PROTO" || name == "PRISTINE_READER_MAX_DEPTH"
}

# Function-scope prepass: find functions that call getenv and whether every
# literal first argument at their call sites is a harmless env name.
function security_context(n,    i, code, name, depth, fnDepth, fn, opened, m, t, callee,
                          lit, key) {
    delete ENV_FN
    delete CALL_SAFE
    delete CALL_COUNT
    delete CALL_BAD

    depth = 0; fn = ""; fnDepth = 0; opened = 0
    for (i = 1; i <= n; i++) {
        code = strip_code(L[i])
        name = def_name(code)
        if (name != "" && (fn == "" || !opened)) {
            fn = name; fnDepth = depth; opened = (code ~ /\{/) ? 1 : 0
        }
        if (fn != "" && code ~ /(^|[^A-Za-z0-9_])getenv[ \t]*\(/)
            ENV_FN[fn] = 1
        opens = count_char(code, "{"); closes = count_char(code, "}")
        depth += opens - closes
        if (depth < 0) depth = 0
        if (fn != "" && !opened && depth > fnDepth) opened = 1
        if (fn != "" && opened && depth <= fnDepth) fn = ""
    }

    for (i = 1; i <= n; i++) {
        code = L[i]
        sub(/\/\/.*$/, "", code)
        t = code
        while (match(t, /([A-Za-z_][A-Za-z0-9_]*)[ \t]*\([ \t]*"([^"]*)"/, m)) {
            callee = m[1]; lit = m[2]
            if (callee in ENV_FN) {
                CALL_COUNT[callee]++
                if (!env_is_safe(lit)) CALL_BAD[callee] = 1
            }
            t = substr(t, RSTART + RLENGTH)
            if (RLENGTH == 0) break
        }
    }
    for (key in ENV_FN)
        if (CALL_COUNT[key] > 0 && !CALL_BAD[key]) ENV_SAFE_FN[key] = 1
}

BEGIN {
    findings = 0
    waived = 0
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        n = load_file(file, L)
        delete ENV_SAFE_FN
        security_context(n)
        depth = 0; fn = ""; fnDepth = 0; fnOpened = 0
        for (i = 1; i <= n; i++) {
            raw = L[i]
            code = strip_code(raw)
            if (raw ~ /^[ \t]*\/\//) continue

            dname = def_name(code)
            if (dname != "" && (fn == "" || !fnOpened)) {
                fn = dname; fnDepth = depth; fnOpened = (code ~ /\{/) ? 1 : 0
            }

            if (raw ~ /SSL_VERIFY_NONE/) {
                gated = (raw ~ /opts\.insecure|:insecure|insecure[ \t]*\?/)
                if (!gated) {
                    for (j = (i > 8 ? i - 8 : 1); j < i; j++)
                        if (L[j] ~ /insecure/ &&
                            (L[j] ~ /(^|[ \t])if[ \t]/ || L[j] ~ /guard[ \t]/))
                            gated = 1
                }
                if (!gated)
                    add_finding("medium", "tls-verify-off", file, i,
                        "SSL_VERIFY_NONE present; must be reachable only via explicit :insecure")
            }
            if (raw ~ /try!|as!|fatalError[ \t]*\(|preconditionFailure[ \t]*\(/)
                add_finding("high", "trap", file, i,
                    "runtime trap/cast escape; return an error value instead")
            if (raw ~ /unsafeBitCast|unsafeDowncast|Unmanaged\./) {
                sev = raw ~ /unsafeDowncast/ ? "low" : "medium"
                add_finding(sev, "unsafe-cast", file, i,
                    raw ~ /unsafeDowncast/ ?
                        "VM tag-checked downcast; keep the tag/flag invariant and failure-path test" :
                        "unchecked cast/pointer escape; document the invariant and test the failure path")
            }
            if (raw ~ /@unchecked Sendable/)
                add_finding("medium", "concurrency-escape", file, i,
                    "@unchecked Sendable; prove single-owner access or add a lock")
            if (raw ~ /(^|[^A-Za-z0-9_])(system|popen|fork|execv|execl|posix_spawn)[ \t]*\(/)
                add_finding("high", "process-escape", file, i,
                    "process execution surface; safe mode must deny it")
            if (raw ~ /(^|[^A-Za-z0-9_])dlopen[ \t]*\(/) {
                gated = 0
                for (j = (i > 8 ? i - 8 : 1); j < i; j++)
                    if (L[j] ~ /policy\.safe/ && L[j] ~ /allowFFI/) gated = 1
                add_finding(gated ? "info" : "high", "ffi-surface", file, i,
                    gated ? "dynamic library loading is guarded by the safe policy" :
                            "dynamic library loading; gate behind --allow-ffi/trusted")
            }
            if (raw ~ /getenv[ \t]*\(/) {
                envName = ""
                if (match(raw, /getenv[ \t]*\([ \t]*"([^"]*)"/, em)) envName = em[1]
                envArg = ""
                if (match(raw, /getenv[ \t]*\([ \t]*([A-Za-z_][A-Za-z0-9_]*)[ \t]*\)/, am))
                    envArg = am[1]
                harmless = (envName != "" && env_is_safe(envName))
                if (!harmless && envName == "" && envArg != "" && fn in ENV_SAFE_FN)
                    harmless = 1
                if (!harmless)
                    add_finding("low", "env-read", file, i,
                        "environment input; safe mode should not expose secrets or policy overrides")
            }
            if (raw ~ /(^|[^A-Za-z0-9_])(strcpy|strcat|sprintf|gets|atoi|alloca)[ \t]*\(/)
                add_finding("high", "c-memory", file, i,
                    "unbounded C string/stack API; use snprintf/strlcpy or a bounded Swift buffer")
            if (raw ~ /(^|[^A-Za-z0-9_])String[ \t]*\([ \t]*cString:/)
                add_finding("low", "deprecated-cstring", file, i,
                    "String(cString:) is deprecated; decode bytes after truncating at NUL")
            if (raw ~ /path\.hasPrefix[ \t]*\(/) {
                safeCheck = (index(raw, "path.hasPrefix(root") > 0 || index(raw, "path.hasPrefix(\"/\")") > 0)
                add_finding(safeCheck ? "info" : "high", "prefix-policy", file, i,
                    safeCheck ? "component-separator prefix check after canonicalization (review TOCTOU)" :
                                "string-prefix path check is not a sandbox; canonicalize and compare components")
            }
            if (raw ~ /chmod[ \t]*\(|chown[ \t]*\(/ && raw ~ /0?777/)
                add_finding("high", "permissions", file, i,
                    "world-writable permission change")
            if (raw ~ /(print|fputsStderr|tlsDebug)/ &&
                raw ~ /(passphrase|privateKey|private_key|secret|pemString)/)
                add_finding("high", "secret-log", file, i,
                    "secret-looking value flows into output/error/diagnostic code; redact")
            if (raw ~ /(SecItemAdd|SecItemCopyMatching|SecItemDelete)/)
                add_finding("info", "keychain", file, i,
                    "Keychain access; test non-interactively and keep prompts out of CI")
            if (raw ~ /X509_V_FLAG_CRL_CHECK/ && raw !~ /CRL_CHECK_ALL/)
                add_finding("info", "crl-policy", file, i,
                    "CRL checking is partial; document chain-wide policy")

            opens = count_char(code, "{"); closes = count_char(code, "}")
            depth += opens - closes
            if (depth < 0) depth = 0
            if (fn != "" && !fnOpened && depth > fnDepth) fnOpened = 1
            if (fn != "" && fnOpened && depth <= fnDepth) { fn = ""; fnOpened = 0 }
        }
    }
    print_findings("Security posture")
}
