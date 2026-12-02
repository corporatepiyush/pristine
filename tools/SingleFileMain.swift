// Entry point for `make single`/`strict`/`debug`/`prof`, where the core and
// entry point are compiled as one translation unit. The SwiftPM executable has
// its own `@main` in Sources/PristineCLI and is not part of this compile.
@main
struct PristineSingleFileMain {
    static func main() {
        pristineMain()
    }
}
