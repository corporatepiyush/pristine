import Testing
@testable import PristineCore

@Suite("PristineCore smoke and capability contract")
struct CoreSmokeTests {
    @Test("arithmetic runs through the library")
    func arithmeticThroughLibrary() {
        // The VM holds the reactor weakly; the caller owns its lifetime.
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let result = vm.evalSource("(+ 1 2)")
        #expect(result.isErr == false)
        #expect(vm.formatVal(result) == "3")
    }

    @Test("trusted limits have no hidden caps")
    func trustedLimitsHaveNoHiddenCaps() {
        let limits = Limits.trusted
        #expect(limits.maxInputBytes == nil)
        #expect(limits.maxOutputBytes == nil)
        #expect(limits.maxExpansionRatio == nil)
        #expect(limits.maxMemoryBytes == nil)
        #expect(limits.timeout == nil)
    }

    @Test("stream capabilities compose")
    func streamCapabilityComposition() {
        let caps: StreamCapabilities = [.read, .write, .duplex]
        #expect(caps.contains(.read))
        #expect(caps.contains(.write))
        #expect(caps.contains(.duplex))
        #expect(!caps.contains(.seek))
    }

    @Test("reader handles deep nesting without recursion")
    func readerHandlesDeepNesting() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let n = 8_000
        let source = String(repeating: "(", count: n) + "1" + String(repeating: ")", count: n)
        let reader = Reader(vm: vm, source: source)
        let form = reader.readForm()
        #expect(form != nil)
        #expect(reader.error == nil)
        #expect(reader.pos == source.utf8.count)
    }

    @Test("reader handles deep prefix chains")
    func readerHandlesDeepPrefixChains() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let n = 8_000
        let source = String(repeating: "'", count: n) + "x"
        let reader = Reader(vm: vm, source: source)
        let form = reader.readForm()
        #expect(form != nil)
        #expect(reader.error == nil)
        #expect(reader.pos == source.utf8.count)
    }

    @Test("reader rejects depths the downstream compiler cannot walk")
    func readerRejectsUnsafeDepth() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let n = 20_000
        let source = String(repeating: "(", count: n) + "1" + String(repeating: ")", count: n)
        let reader = Reader(vm: vm, source: source)
        #expect(reader.readForm() == nil)
        #expect(reader.error?.contains("nesting exceeds") == true)
    }


    @Test("reader reuses the byte-keyed symbol intern table")
    func readerReusesByteInternTable() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let before = vm.internNames.count
        let reader = Reader(vm: vm, source: "alpha beta alpha :key :key")
        for _ in 0..<5 {
            #expect(reader.readForm() != nil)
        }
        #expect(reader.error == nil)
        #expect(vm.internNames.count == before + 3)
        #expect(vm.internNames.contains("alpha"))
        #expect(vm.internNames.contains("beta"))
        #expect(vm.internNames.contains("key"))
    }

    @Test("default Argon2id parameters are the interactive baseline")
    func defaultArgon2idParameters() {
        let parameters = Argon2idParameters()
        #expect(parameters.memoryKiB == 19 * 1024)
        #expect(parameters.iterations == 2)
        #expect(parameters.parallelism == 1)
        #expect(parameters.outputLength == 32)
    }
}
