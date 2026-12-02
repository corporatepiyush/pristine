import PristineCore

// Thin executable: all argument/REPL/file handling lives in PristineCore so the
// package has exactly one VM implementation and one CLI behavior.
@main
struct PristineCLIEntry {
    static func main() {
        pristineMain()
    }
}
