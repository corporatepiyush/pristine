// Waiver-parser fixture. Not part of the build; security.gawk consumes it.
// scan:allow-file deprecated-cstring file-scope waiver keeps one deprecated call in the fixture
func waiverDemo(_ flag: Bool, _ ptr: UnsafePointer<CChar>, _ risky: () -> Void) {
    if flag { fatalError("a") } // scan:allow trap reviewed: caller validates flag
    if flag { try! risky() }
    if flag { fatalError("b") } // scan:allow trap
    fatalError("c"); system("true") // scan:allow trap, process-escape reviewed: the pair is intentional
    fatalError("d"); system("true") // scan:allow trap reviewed: only the trap is waived
    fatalError("e") // scan:allow trap because
    let c = String(cString: ptr)
}
