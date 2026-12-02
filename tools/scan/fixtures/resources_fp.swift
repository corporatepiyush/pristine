// Resource-ownership precision fixture. Not part of the build.
func accepted(_ listener: Int32) -> Int {
    let cfd = accept(listener, nil, nil)
    guard cfd >= 0 else { return -1 }
    setNonBlocking(cfd)
    return StreamObj(kind: .tcp, fd: cfd, caps: [.readable])
}

func acceptedError(_ listener: Int32) -> Int32 {
    let cfd = accept(listener, nil, nil)
    if cfd < 0 { close(cfd); return -1 }
    return cfd
}

func leaks(_ listener: Int32) -> Int32 {
    let s = socket(AF_INET, SOCK_STREAM, 0)
    return s
}

func loadLibrary() {
    let handle = dlopen("libx.so", RTLD_LAZY)
    vm.dlHandles.append(handle)
}

func leakLibrary() {
    let handle = dlopen("liby.so", RTLD_LAZY)
}
