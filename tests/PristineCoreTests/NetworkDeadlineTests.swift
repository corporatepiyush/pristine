import Foundation
import Testing
@testable import PristineCore

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// Network deadline and cancellation tests (work package N1). The peer is a
/// loopback listener in the same VM: the accepted side never sends, so a
/// blocked read can only end through its deadline or an explicit close.
@Suite("Network deadlines")
struct NetworkDeadlineTests {
    private func evaluate(_ vm: VM, _ source: String) -> String {
        vm.formatVal(vm.evalSource(source))
    }

    /// Program shape shared by the socket tests: listen, connect, accept the
    /// silent peer in a spawned task, then run `body` with `c` bound.
    private func loopbackProgram(_ body: String) -> String {
        """
        (do
          (def info (net/listen "tcp://127.0.0.1:0"))
          (def ls (get info :stream))
          (def port (get info :port))
          (spawn (fn []
            (let [p (net/accept ls)]
              (sys.time/sleep 2000u64)
              (sys.io/close p))))
          (def c (sys.io/open (str "tcp://127.0.0.1:" (to-str port)) 3u32
                              {:read-timeout-ms 100}))
          \(body))
        """
    }

    @Test("read deadline returns :timeout, closes the stream, and is prompt")
    func readDeadline() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let start = Date()
        let out = evaluate(vm, loopbackProgram("""
            (let [r (sys.io/read c (u8-array 8u64) 0u64 8u64)
                  again (sys.io/read c (u8-array 8u64) 0u64 8u64)]
              (str (is-err? r) " " r " " (is-err? again) " " again))
            """))
        let elapsed = Date().timeIntervalSince(start)
        #expect(out.contains("(err :timeout "))
        #expect(out.contains("(err :closed "))
        #expect(elapsed < 0.9)
    }

    @Test("explicit close wakes a parked reader with :closed exactly once")
    func closeCancelsReader() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let out = evaluate(vm, """
            (do
              (def info (net/listen "tcp://127.0.0.1:0"))
              (def ls (get info :stream))
              (def port (get info :port))
              (def result {:r nil})
              (spawn (fn []
                (let [p (net/accept ls)]
                  (sys.time/sleep 2000u64)
                  (sys.io/close p))))
              (def c (sys.io/open (str "tcp://127.0.0.1:" (to-str port)) 3u32
                                  {:read-timeout-ms 5000}))
              (spawn (fn []
                (let [r (sys.io/read c (u8-array 8u64) 0u64 8u64)]
                  (assoc result :r r))))
              (sys.time/sleep 100u64)
              (sys.io/close c)
              (sys.time/sleep 200u64)
              (sys.io/close ls)
              (get result :r))
            """)
        #expect(out.hasPrefix("(err :closed "))
        #expect(out.contains("stream closed while I/O pending"))
        #expect(!out.contains("timeout"))
    }

    @Test("invalid option maps are :invalid-option for every scheme")
    func invalidOptions() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let bad = [
            "(sys.io/open \"mem://n1\" 3u32 {:timeout-ms 1})",
            "(sys.io/open \"file:///tmp/n1-missing\" 1u32 {:timeout-ms 1})",
            "(sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:no-such-option 1})",
            "(sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:timeout-ms -1})",
            "(sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:timeout-ms \"150\"})",
            "(sys.io/open \"tcp://127.0.0.1:9\" 3u32 {:read-timeout-ms 1.5})",
            "(sys.io/open \"tcp://127.0.0.1:9\" 3u32 7u64)",
            "(connect \"tcp://127.0.0.1:9\" {:no-such-option 1})",
        ]
        for expr in bad {
            let out = evaluate(vm, expr)
            #expect(out.hasPrefix("(err :invalid-option "), "\(expr) -> \(out)")
        }
    }

    @Test("declarative tcp connect forwards the deadline map")
    func declarativePassthrough() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let out = evaluate(vm, """
            (do
              (def info (net/listen "tcp://127.0.0.1:0"))
              (def ls (get info :stream))
              (def port (get info :port))
              (spawn (fn []
                (let [p (net/accept ls)]
                  (sys.time/sleep 2000u64)
                  (sys.io/close p))))
              (let [c (connect (str "tcp://127.0.0.1:" (to-str port)) {:timeout-ms 100})]
                (let [r (sys.io/read c (u8-array 8u64) 0u64 8u64)]
                  (sys.io/close c)
                  (sys.io/close ls)
                  r)))
            """)
        #expect(out.hasPrefix("(err :timeout "))
    }

    @Test("connect deadline completes instead of hanging")
    func connectDeadline() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let start = Date()
        let out = evaluate(vm,
            "(sys.io/open \"tcp://192.0.2.1:9\" 3u32 {:connect-timeout-ms 250})")
        let elapsed = Date().timeIntervalSince(start)
        #expect(out.hasPrefix("(err :timeout ") || out.hasPrefix("(err :connect-err "),
                "unexpected result: \(out)")
        #expect(elapsed < 2.0)
    }

    /// An expired deadline on one direction closes the fd once; the other
    /// direction's waiter is then woken as `:closed`, not a second `:timeout`
    /// (ReactorDeadlines `Timeout` + `CancelStream`).
    @Test("deadline expiry closes once and closes the sibling waiter")
    func expiryClosesSiblingWaiter() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        guard let entry = vm.evalSource("(fn [] 0)").obj as? ClosureObj else {
            Issue.record("could not build a task entry closure")
            return
        }
        var pair: [Int32] = [-1, -1]
        #if canImport(Darwin)
        let socketType = SOCK_STREAM
        #else
        let socketType = Int32(SOCK_STREAM.rawValue)
        #endif
        #expect(socketpair(AF_UNIX, socketType, 0, &pair) == 0)
        defer {
            if pair[0] >= 0 { close(pair[0]) }
            if pair[1] >= 0 { close(pair[1]) }
        }
        setNonBlocking(pair[0])
        let stream = StreamObj(kind: .tcp, fd: pair[0], caps: [.readable, .writable],
                               reactor: reactor)
        let reader = VMTask(vm: vm, reactor: reactor, entry: entry)
        let writer = VMTask(vm: vm, reactor: reactor, entry: entry)
        // A deadline at or before the next poll is already expired.
        let expired = monotonicNowMs()
        reactor.parkIo(PendingIo(fd: pair[0], op: .read, task: reader, stream: stream,
                                 deadlineMs: expired))
        reactor.parkIo(PendingIo(fd: pair[0], op: .write, task: writer, stream: stream,
                                 deadlineMs: expired))
        reactor.pollOS(timeoutMs: 0)

        #expect(reactor.popReady() === reader)
        #expect(reactor.popReady() === writer)
        #expect(reactor.popReady() == nil)
        #expect(vm.formatVal(reader.regs[reader.pendingDstReg]).hasPrefix("(err :timeout "))
        #expect(vm.formatVal(writer.regs[writer.pendingDstReg]).hasPrefix("(err :closed "))
        #expect(stream.closed)
        let waiters = reactor.debugWaiters()
        #expect(waiters.contains("parked=0"), "\(waiters)")
        #expect(!waiters.contains("R(fd="), "\(waiters)")
        #expect(!waiters.contains("W(fd="), "\(waiters)")
    }

    /// FdSlot has one slot per direction; a second same-direction park is
    /// rejected with `:busy` instead of silently orphaning the first task.
    @Test("second same-direction park is rejected without orphan")
    func secondParkInSameDirectionIsRejected() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        guard let entry = vm.evalSource("(fn [] 0)").obj as? ClosureObj else {
            Issue.record("could not build a task entry closure")
            return
        }
        var pair: [Int32] = [-1, -1]
        #if canImport(Darwin)
        let socketType = SOCK_STREAM
        #else
        let socketType = Int32(SOCK_STREAM.rawValue)
        #endif
        #expect(socketpair(AF_UNIX, socketType, 0, &pair) == 0)
        defer {
            if pair[0] >= 0 { close(pair[0]) }
            if pair[1] >= 0 { close(pair[1]) }
        }
        setNonBlocking(pair[0])
        let stream = StreamObj(kind: .tcp, fd: pair[0], caps: [.readable, .writable],
                               reactor: reactor)
        let first = VMTask(vm: vm, reactor: reactor, entry: entry)
        let second = VMTask(vm: vm, reactor: reactor, entry: entry)
        reactor.parkIo(PendingIo(fd: pair[0], op: .read, task: first, stream: stream,
                                 deadlineMs: 0))
        reactor.parkIo(PendingIo(fd: pair[0], op: .read, task: second, stream: stream,
                                 deadlineMs: 0))
        // The newcomer is completed; the first waiter stays parked.
        #expect(reactor.popReady() === second)
        #expect(vm.formatVal(second.regs[second.pendingDstReg])
            .hasPrefix("(err :busy "))
        #expect(reactor.debugWaiters().contains("parked=1"))

        stream.closeSafely()
        #expect(reactor.popReady() === first)
        #expect(vm.formatVal(first.regs[first.pendingDstReg]).hasPrefix("(err :closed "))
        #expect(reactor.popReady() == nil)
    }

    /// A read and a write waiter can be parked on the same fd by two tasks.
    /// Closing the stream must complete each exactly once with `:closed` and
    /// leave no waiter or counter behind (ReactorDeadlines `CancelStream`).
    @Test("close wakes both directions on one fd exactly once")
    func closeWakesBothWaiterDirections() throws {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        guard let entry = vm.evalSource("(fn [] 0)").obj as? ClosureObj else {
            Issue.record("could not build a task entry closure")
            return
        }
        var pair: [Int32] = [-1, -1]
        #if canImport(Darwin)
        let socketType = SOCK_STREAM
        #else
        let socketType = Int32(SOCK_STREAM.rawValue)
        #endif
        #expect(socketpair(AF_UNIX, socketType, 0, &pair) == 0)
        defer {
            if pair[0] >= 0 { close(pair[0]) }
            if pair[1] >= 0 { close(pair[1]) }
        }
        setNonBlocking(pair[0])
        let stream = StreamObj(kind: .tcp, fd: pair[0], caps: [.readable, .writable],
                               reactor: reactor)
        let reader = VMTask(vm: vm, reactor: reactor, entry: entry)
        let writer = VMTask(vm: vm, reactor: reactor, entry: entry)
        reactor.parkIo(PendingIo(fd: pair[0], op: .read, task: reader, stream: stream))
        reactor.parkIo(PendingIo(fd: pair[0], op: .write, task: writer, stream: stream))
        #expect(reactor.debugWaiters().contains("parked=2"))

        stream.closeSafely()

        #expect(reactor.popReady() === reader)
        #expect(reactor.popReady() === writer)
        #expect(reactor.popReady() == nil)
        #expect(vm.formatVal(reader.regs[reader.pendingDstReg]).hasPrefix("(err :closed "))
        #expect(vm.formatVal(writer.regs[writer.pendingDstReg]).hasPrefix("(err :closed "))
        let waiters = reactor.debugWaiters()
        #expect(waiters.contains("parked=0"), "\(waiters)")
        #expect(!waiters.contains("R(fd="), "\(waiters)")
        #expect(!waiters.contains("W(fd="), "\(waiters)")
        // A second close is a no-op and must not enqueue another completion.
        stream.closeSafely()
        #expect(reactor.popReady() == nil)
    }
}
