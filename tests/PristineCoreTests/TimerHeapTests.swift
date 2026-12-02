import Foundation
import Testing
@testable import PristineCore

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Timer heap and deadline scalability tests (work package N2).
///
/// The heap tests exercise the data structure directly; the reactor tests
/// exercise the N1 deadline contract through `parkIo`/`pollOS` so the refactor
/// is checked for observable behaviour, not only ordering.
@Suite("Timer heap")
struct TimerHeapTests {
    // MARK: - Harness

    /// Deterministic SplitMix64. The property test must be reproducible: a
    /// failure prints no seed if the sequence is random per run.
    private struct SeededRNG {
        private var state: UInt64

        init(seed: UInt64) { state = seed }

        mutating func next() -> UInt64 {
            state &+= 0x9E37_79B9_7F4A_7C15
            var z = state
            z = (z ^ (z >> 30)) &* 0xBF58_476D_1CE4_E5B9
            z = (z ^ (z >> 27)) &* 0x94D0_49BB_1331_11EB
            return z ^ (z >> 31)
        }

        mutating func int(_ upperBound: Int) -> Int {
            Int(next() % UInt64(upperBound))
        }
    }

    private final class Harness {
        let reactor: Reactor
        let vm: VM
        let task: VMTask

        init() {
            reactor = Reactor()
            vm = VM(reactor: reactor)
            guard let entry = vm.evalSource("(fn [] 0)").obj as? ClosureObj else {
                fatalError("could not build a task entry closure")
            }
            task = VMTask(vm: vm, reactor: reactor, entry: entry)
        }

        func timer(_ deadlineMs: UInt64) -> PendingIo {
            PendingIo(fd: -1, op: .timer, task: task, deadlineMs: deadlineMs)
        }

        func read(_ fd: Int32, _ stream: StreamObj, _ task: VMTask,
                  _ deadlineMs: UInt64, buf: ByteBufObj? = nil) -> PendingIo {
            PendingIo(fd: fd, op: .read, task: task, stream: stream, buf: buf,
                      off: 0, len: buf?.len ?? 0, deadlineMs: deadlineMs)
        }
    }

    /// A socketpair whose left end is non-blocking. The right end is returned
    /// for the caller to write or close; callers close both ends.
    private func makeSocketPair() -> [Int32] {
        var pair: [Int32] = [-1, -1]
        #if canImport(Darwin)
        let socketType = SOCK_STREAM
        #else
        let socketType = Int32(SOCK_STREAM.rawValue)
        #endif
        #expect(socketpair(AF_UNIX, socketType, 0, &pair) == 0)
        setNonBlocking(pair[0])
        return pair
    }

    /// Asserts the heap invariant and the index mirror for every entry.
    private func checkHeap(_ heap: TimerHeap) {
        for i in 0..<heap.entries.count {
            #expect(heap.entries[i].pio.timerIndex == i)
            if i > 0 {
                let parent = (i - 1) / 2
                let childEntry = heap.entries[i]
                let parentEntry = heap.entries[parent]
                let ordered = childEntry.deadlineMs > parentEntry.deadlineMs
                    || (childEntry.deadlineMs == parentEntry.deadlineMs
                        && childEntry.sequence > parentEntry.sequence)
                #expect(ordered, "heap order violated at \(i)")
            }
        }
    }

    private struct RefEntry {
        let deadlineMs: UInt64
        let sequence: UInt64
        let pio: PendingIo
    }

    private func referenceMinIndex(_ ref: [RefEntry]) -> Int {
        var best = 0
        for i in 1..<ref.count {
            let a = ref[i]
            let b = ref[best]
            if a.deadlineMs < b.deadlineMs
                || (a.deadlineMs == b.deadlineMs && a.sequence < b.sequence) {
                best = i
            }
        }
        return best
    }

    // MARK: - Ordering

    @Test("heap pops by deadline, then FIFO by sequence")
    func orderingAndTieBreak() {
        let harness = Harness()
        var heap = TimerHeap()
        let deadlines: [UInt64] = [30, 10, 20, 10, 20, 10]
        var inserted: [PendingIo] = []
        for deadline in deadlines {
            let pio = harness.timer(deadline)
            inserted.append(pio)
            heap.insert(pio)
        }
        #expect(heap.count == 6)
        #expect(heap.peek?.pio === inserted[1])
        checkHeap(heap)

        var popped: [PendingIo] = []
        while let pio = heap.popMin() { popped.append(pio) }
        #expect(popped.count == 6)
        // 10s in insertion order (indices 1, 3, 5), then 20s (2, 4), then 30 (0).
        #expect(popped[0] === inserted[1])
        #expect(popped[1] === inserted[3])
        #expect(popped[2] === inserted[5])
        #expect(popped[3] === inserted[2])
        #expect(popped[4] === inserted[4])
        #expect(popped[5] === inserted[0])
        for pio in inserted { #expect(pio.timerIndex == -1) }
        #expect(heap.isEmpty)
        #expect(heap.peek == nil)
    }

    @Test("arbitrary removal keeps the heap valid at duplicate deadlines")
    func arbitraryRemoval() {
        let harness = Harness()
        var heap = TimerHeap()
        var all: [PendingIo] = []
        for i in 0..<10 {
            let pio = harness.timer(UInt64((i * 7) % 5))
            all.append(pio)
            heap.insert(pio)
        }
        checkHeap(heap)

        // Remove by index (a duplicate-deadline interior entry).
        let target = heap.entries[4].pio
        #expect(heap.removeAt(4) === target)
        #expect(target.timerIndex == -1)
        #expect(heap.count == 9)
        checkHeap(heap)

        // Removing the same waiter again is a guarded no-op.
        #expect(heap.remove(target) == false)
        #expect(heap.count == 9)

        // Remove the current minimum, then every remaining waiter by handle.
        let minPio = heap.peek!.pio
        #expect(heap.popMin() === minPio)
        checkHeap(heap)
        for entry in heap.entries.map({ $0.pio }) {
            #expect(heap.remove(entry) == true)
            checkHeap(heap)
        }
        #expect(heap.isEmpty)
        for pio in all { #expect(pio.timerIndex == -1) }
    }

    @Test("remove-min on an empty heap and out-of-range removal are no-ops")
    func emptyAndOutOfRange() {
        var heap = TimerHeap()
        #expect(heap.popMin() == nil)
        #expect(heap.removeAt(0) == nil)
        #expect(heap.removeAt(-1) == nil)
        #expect(heap.count == 0)
        #expect(heap.isEmpty)
    }

    // MARK: - Model-based property test

    @Test("model-based insert/remove/pop matches a sorted reference")
    func modelBasedProperty() {
        let harness = Harness()
        var heap = TimerHeap()
        var ref: [RefEntry] = []
        var rng = SeededRNG(seed: 0x4E32_5449_4D45_5248)
        var sequence: UInt64 = 0

        for step in 0..<3_000 {
            let choice = rng.int(100)
            if choice < 55 || ref.isEmpty {
                let pio = harness.timer(UInt64(rng.int(64)))
                heap.insert(pio)
                ref.append(RefEntry(deadlineMs: pio.deadlineMs,
                                    sequence: sequence, pio: pio))
                sequence += 1
            } else if choice < 80 {
                let index = rng.int(ref.count)
                let expected = ref[index].pio
                #expect(heap.remove(expected) == true)
                #expect(expected.timerIndex == -1)
                ref.remove(at: index)
            } else {
                let index = referenceMinIndex(ref)
                let expected = ref[index]
                guard let got = heap.popMin() else {
                    Issue.record("heap empty at step \(step), reference \(ref.count)")
                    return
                }
                #expect(got === expected.pio)
                ref.remove(at: index)
            }
            #expect(heap.count == ref.count, "count mismatch at step \(step)")
            if step % 97 == 0 { checkHeap(heap) }
        }

        checkHeap(heap)
        while !ref.isEmpty {
            let index = referenceMinIndex(ref)
            let expected = ref.remove(at: index)
            let got = heap.popMin()
            #expect(got === expected.pio)
        }
        #expect(heap.isEmpty)
    }

    @Test("10k insert/pop stress preserves order and count")
    func tenThousandStress() {
        let harness = Harness()
        var heap = TimerHeap()
        var rng = SeededRNG(seed: 0x0010_0000_0000_0001)
        for _ in 0..<10_000 {
            heap.insert(harness.timer(UInt64(rng.int(1_000_000))))
        }
        #expect(heap.count == 10_000)
        checkHeap(heap)

        var previousDeadline: UInt64 = 0
        var previousSequence: UInt64 = 0
        var popped = 0
        while let head = heap.peek {
            if popped > 0 {
                let ordered = head.deadlineMs > previousDeadline
                    || (head.deadlineMs == previousDeadline
                        && head.sequence > previousSequence)
                #expect(ordered, "pop order regressed at \(popped)")
            }
            previousDeadline = head.deadlineMs
            previousSequence = head.sequence
            #expect(heap.popMin() === head.pio)
            popped += 1
        }
        #expect(popped == 10_000)
        #expect(heap.count == 0)
        #expect(heap.isEmpty)
    }

    // MARK: - Reactor level

    @Test("sleep and fd read on the same deadline both complete exactly once")
    func sameDeadlineSleepAndRead() {
        let harness = Harness()
        let reactor = harness.reactor
        let vm = harness.vm
        let pair = makeSocketPair()
        let stream = StreamObj(kind: .tcp, fd: pair[0],
                               caps: [.readable, .writable], reactor: reactor)
        defer {
            stream.closeSafely()
            close(pair[1])
        }
        let reader = VMTask(vm: vm, reactor: reactor, entry: harness.task.frames[0].closure)
        let sleeper = VMTask(vm: vm, reactor: reactor, entry: harness.task.frames[0].closure)
        let deadline = monotonicNowMs()
        reactor.parkIo(harness.read(pair[0], stream, reader, deadline))
        reactor.parkIo(PendingIo(fd: -1, op: .timer, task: sleeper, deadlineMs: deadline))
        #expect(reactor.timerHeap.count == 2)

        reactor.pollOS(timeoutMs: 0)

        // Equal deadlines fire in park order: read first, then timer.
        #expect(reactor.popReady() === reader)
        #expect(reactor.popReady() === sleeper)
        #expect(reactor.popReady() == nil)
        #expect(vm.formatVal(reader.regs[reader.pendingDstReg]).hasPrefix("(err :timeout "))
        #expect(vm.formatVal(sleeper.regs[sleeper.pendingDstReg]) == ":ok")
        #expect(stream.closed)
        #expect(reactor.timerHeap.count == 0)
        #expect(reactor.debugWaiters().contains("timers=0"))
        #expect(reactor.debugWaiters().contains("parked=0"))

        // No second completion from a later poll.
        reactor.pollOS(timeoutMs: 0)
        #expect(reactor.popReady() == nil)
    }

    @Test("readiness before the deadline removes the timer entry")
    func readinessRemovesEntry() {
        let harness = Harness()
        let reactor = harness.reactor
        let vm = harness.vm
        let pair = makeSocketPair()
        var byte: UInt8 = 0x41
        #expect(write(pair[1], &byte, 1) == 1)

        let stream = StreamObj(kind: .tcp, fd: pair[0],
                               caps: [.readable, .writable], reactor: reactor)
        defer {
            stream.closeSafely()
            close(pair[1])
        }
        let reader = VMTask(vm: vm, reactor: reactor, entry: harness.task.frames[0].closure)
        let buf = ByteBufObj(elemType: .u8, count: 8)
        let pio = harness.read(pair[0], stream, reader, monotonicNowMs() + 10_000, buf: buf)
        reactor.parkIo(pio)
        #expect(reactor.timerHeap.count == 1)
        #expect(pio.timerIndex == 0)

        reactor.pollOS(timeoutMs: 0)

        #expect(reactor.popReady() === reader)
        #expect(reactor.popReady() == nil)
        #expect(vm.formatVal(reader.regs[reader.pendingDstReg]) == "1u64")
        #expect(pio.timerIndex == -1)
        #expect(reactor.timerHeap.count == 0)
        #expect(!stream.closed)
        #expect(reactor.debugWaiters().contains("timers=0"))
        stream.closeSafely()
    }

    @Test("close before the deadline cancels the entry and yields :closed")
    func closeCancelsEntry() {
        let harness = Harness()
        let reactor = harness.reactor
        let vm = harness.vm
        let pair = makeSocketPair()
        let stream = StreamObj(kind: .tcp, fd: pair[0],
                               caps: [.readable, .writable], reactor: reactor)
        defer {
            stream.closeSafely()
            close(pair[1])
        }
        let reader = VMTask(vm: vm, reactor: reactor, entry: harness.task.frames[0].closure)
        let pio = harness.read(pair[0], stream, reader, monotonicNowMs() + 10_000)
        reactor.parkIo(pio)
        #expect(reactor.timerHeap.count == 1)

        stream.closeSafely()

        #expect(reactor.popReady() === reader)
        #expect(reactor.popReady() == nil)
        #expect(vm.formatVal(reader.regs[reader.pendingDstReg]).hasPrefix("(err :closed "))
        #expect(pio.timerIndex == -1)
        #expect(reactor.timerHeap.count == 0)
        #expect(reactor.debugWaiters().contains("timers=0"))
        #expect(reactor.debugWaiters().contains("parked=0"))
    }

    @Test("a cancelled fd deadline never fires a later :timeout")
    func cancelledDeadlineNeverFires() {
        let harness = Harness()
        let reactor = harness.reactor
        let vm = harness.vm
        let pair = makeSocketPair()
        let stream = StreamObj(kind: .tcp, fd: pair[0],
                               caps: [.readable, .writable], reactor: reactor)
        defer {
            stream.closeSafely()
            close(pair[1])
        }
        let reader = VMTask(vm: vm, reactor: reactor, entry: harness.task.frames[0].closure)
        // A deadline that is reached shortly after the close.
        reactor.parkIo(harness.read(pair[0], stream, reader, monotonicNowMs() + 30))
        #expect(reactor.timerHeap.count == 1)
        reactor.cancelFd(pair[0])
        #expect(reactor.timerHeap.count == 0)

        Thread.sleep(forTimeInterval: 0.06)
        reactor.pollOS(timeoutMs: 10)

        #expect(reactor.popReady() === reader)
        #expect(reactor.popReady() == nil)
        let result = vm.formatVal(reader.regs[reader.pendingDstReg])
        #expect(result.hasPrefix("(err :closed "))
        #expect(!result.contains("timeout"))
        #expect(reactor.timerHeap.count == 0)
    }

    @Test("sleep-only timers fire through the heap and leave it empty")
    func sleepTimerFires() {
        let harness = Harness()
        let reactor = harness.reactor
        let vm = harness.vm
        let sleeper = VMTask(vm: vm, reactor: reactor, entry: harness.task.frames[0].closure)
        reactor.parkIo(PendingIo(fd: -1, op: .timer, task: sleeper,
                                 deadlineMs: monotonicNowMs() + 40))
        #expect(reactor.timerHeap.count == 1)
        reactor.pollOS(timeoutMs: 0)
        #expect(reactor.popReady() == nil)

        Thread.sleep(forTimeInterval: 0.08)
        reactor.pollOS(timeoutMs: 0)
        #expect(reactor.popReady() === sleeper)
        #expect(vm.formatVal(sleeper.regs[sleeper.pendingDstReg]) == ":ok")
        #expect(reactor.timerHeap.count == 0)
    }
}
