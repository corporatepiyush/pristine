# Resource-ownership scanner: descriptor/socket/SSL/BIO/heap acquisition versus
# release, DNS and realpath pairing, and classes that own an fd/SSL without a
# deinit. Ownership transfer is common, so medium findings are review prompts.
#
# An fd passed to a stream constructor (`StreamObj(... fd: cfd)`) is a transfer,
# not a leak, and `close`/`closeSafely` on an error path is a release. dlopen
# handles appended to a VM-owned array (`dlHandles`) transfer ownership to the
# VM. A `?? dlopen(...)` fallback is the same handle as the primary call and is
# not double-counted.
#
# Usage: gawk -f lib.gawk -f resources.gawk [--] file.swift ...
BEGIN {
    findings = 0
    waived = 0
    for (ai = 1; ai < ARGC; ai++) {
        file = ARGV[ai]
        n = load_file(file, L)
        depth = 0; fn = ""; fnStart = 0; fnDepth = 0; fnOpened = 0
        fdA = fdR = fdT = sslA = sslR = bioA = bioR = memA = memR = 0
        dnsA = dnsR = dlA = dlR = dlT = fileA = fileR = 0
        realA = realR = 0
        hasDeinit = 0; ownsFd = 0; ownsSSL = 0
        for (i = 1; i <= n; i++) {
            raw = L[i]
            code = strip_code(raw)
            if (raw ~ /(^|[ \t])deinit[ \t]*\{/) hasDeinit = 1
            if (raw ~ /var[ \t]+(fd|ssl|sslCtx|sslCtxOwned)[ \t]*:/) {
                if (raw ~ /var[ \t]+fd[ \t]*:/) ownsFd = 1
                if (raw ~ /var[ \t]+ssl/) ownsSSL = 1
            }

            name = def_name(code)
            if (name != "" && (fn == "" || !fnOpened)) {
                fn = name; fnStart = i; fnDepth = depth
                fnOpened = (code ~ /\{/) ? 1 : 0
                fdA = fdR = fdT = sslA = sslR = bioA = bioR = memA = memR = 0
                dnsA = dnsR = dlA = dlR = dlT = fileA = fileR = 0
                realA = realR = 0
            }

            if (code ~ /(^|[^A-Za-z0-9_])socket[ \t]*\(/ ||
                code ~ /(^|[^A-Za-z0-9_])accept[ \t]*\(/) fdA++
            if (code ~ /(^|[^A-Za-z0-9_.])open[ \t]*\(/ &&
                code !~ /fopen|popen|SSL_|BIO_/) fdA++
            if (code ~ /(^|[^A-Za-z0-9_])close(Safely|Fd)?[ \t]*\(/) fdR++
            # Ownership moves into a stream/session object.
            if (code ~ /(StreamObj|SocketObj|FileObj|FdObj|FileHandle)[A-Za-z0-9_]*[ \t]*\(/ &&
                code ~ /fd:[ \t]*[A-Za-z_][A-Za-z0-9_]*/) fdT++
            if (code ~ /fopen[ \t]*\(/) fileA++
            if (code ~ /fclose[ \t]*\(/) fileR++
            if (code ~ /dlopen[ \t]*\(/ && code !~ /\?\?[ \t]*dlopen/) dlA++
            if (code ~ /dlclose[ \t]*\(/) dlR++
            if (code ~ /dlHandles[ \t]*\.append[ \t]*\(/) dlT++
            if (code ~ /getaddrinfo[ \t]*\(/) dnsA++
            if (code ~ /freeaddrinfo[ \t]*\(/) dnsR++
            if (code ~ /SSL_new[ \t]*\(/) sslA++
            if (code ~ /SSL_CTX_new[ \t]*\(/) sslA++
            if (code ~ /SSL_free[ \t]*\(|SSL_CTX_free[ \t]*\(/) sslR++
            if (code ~ /BIO_new[ \t]*\(/) bioA++
            if (code ~ /BIO_free[ \t]*\(/) bioR++
            if (code ~ /EVP_[A-Z_]*_new[ \t]*\(/) bioA++
            if (code ~ /EVP_[A-Z_]*_free[ \t]*\(/) bioR++
            if (code ~ /(^|[^A-Za-z0-9_])(malloc|calloc|strdup|realloc)[ \t]*\(/) memA++
            if (code ~ /(^|[^A-Za-z0-9_])free[ \t]*\(/) memR++
            if (code ~ /realpath[ \t]*\(/) realA++
            if (code ~ /(^|[^A-Za-z0-9_])free[ \t]*\(/) realR++

            opens = count_char(code, "{")
            closes = count_char(code, "}")
            depth += opens - closes
            if (depth < 0) depth = 0
            if (fn != "" && !fnOpened && depth > fnDepth) fnOpened = 1
            if (fn != "" && fnOpened && depth <= fnDepth) {
                if (fdA > fdR + fdT)
                    add_finding("medium", "fd-ownership", file, fnStart,
                        sprintf("%s acquires %d fd/socket(s), releases %d and transfers %d; confirm ownership transfer", fn, fdA, fdR, fdT))
                if (sslA > sslR)
                    add_finding("medium", "ssl-ownership", file, fnStart,
                        sprintf("%s creates %d SSL/CTX object(s), frees %d; confirm SSL owns a ctx ref", fn, sslA, sslR))
                if (bioA > bioR)
                    add_finding("medium", "bio-ownership", file, fnStart,
                        sprintf("%s creates %d BIO/EVP object(s), frees %d", fn, bioA, bioR))
                if (fileA > fileR)
                    add_finding("medium", "file-ownership", file, fnStart,
                        sprintf("%s opens %d FILE(s), closes %d", fn, fileA, fileR))
                if (dlA > dlR + dlT)
                    add_finding("low", "dlopen", file, fnStart,
                        sprintf("%s dlopen=%d dlclose=%d vm-owned transfers=%d; verify every handle is retained or closed", fn, dlA, dlR, dlT))
                if (dnsA > dnsR)
                    add_finding("high", "dns-leak", file, fnStart,
                        sprintf("%s calls getaddrinfo %d time(s) without matching freeaddrinfo", fn, dnsA))
                if (realA > realR)
                    add_finding("high", "realpath-leak", file, fnStart,
                        sprintf("%s calls realpath %d time(s) with only %d free(s)", fn, realA, realR))
                if (memA > memR)
                    add_finding("medium", "heap-ownership", file, fnStart,
                        sprintf("%s allocates %d heap block(s), frees %d; confirm transfer", fn, memA, memR))
                fn = ""; fnOpened = 0
            }
        }
        if ((ownsFd || ownsSSL) && !hasDeinit)
            add_finding("high", "missing-deinit", file, 1,
                "file declares an fd/SSL owner but has no deinit; verify deterministic release")
    }
    print_findings("Resource ownership")
}
