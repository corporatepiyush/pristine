// Security precision fixture. Not part of the build.
func securityFalsePositives(_ ptr: UnsafePointer<CChar>, _ x: Int) {
    let a = swiftString(cString: ptr)
    let b = String(cString: ptr)
    SSL_CTX_set_verify(ctx, opts.insecure ? SSL_VERIFY_NONE : SSL_VERIFY_PEER, nil)
    let home = getenv("HOME")
    let xdg = getenv("XDG_DATA_HOME")
    let tmp = getenv("TMPDIR")
    let lang = getenv("LANG")
    let d1 = getenv("PRISTINE_TLS_DEBUG")
    let d2 = getenv("PRISTINE_DUMP_PROTO")
    let d3 = getenv("PRISTINE_READER_MAX_DEPTH")
    let policy = getenv("PRISTINE_ALLOW_FFI")
    _ = unsafeBitCast(x, to: Int.self)
}

func envHelper(_ unsafeName: String) -> String? { return getenv(unsafeName) }
func envHelperSafe(_ safeName: String) -> String? { return getenv(safeName) }
func envCallers() {
    _ = envHelperSafe("HOME")
    _ = envHelperSafe("XDG_CACHE_HOME")
}
