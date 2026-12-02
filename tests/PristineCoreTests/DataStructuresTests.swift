import Testing
@testable import PristineCore

@Suite("data/* structures")
struct DataStructuresTests {
    private final class Harness {
        let reactor: Reactor
        let vm: VM

        init() {
            reactor = Reactor()
            vm = VM(reactor: reactor)
        }
    }

    private func makeVM() -> Harness {
        Harness()
    }

    // MARK: Deque

    @Test("deque wraps around its ring buffer")
    func dequeWraparound() {
        let deque = DequeObj()
        for value in 0..<10 {
            deque.pushBack(.i64(Int64(value)))
        }
        for value in 0..<6 {
            #expect(deque.popFront() == .i64(Int64(value)))
        }
        for value in 10..<16 {
            deque.pushBack(.i64(Int64(value)))
        }
        #expect(deque.items() == (6..<16).map { .i64(Int64($0)) })
        #expect(deque.lispCount == 10)

        for value in 0..<4 {
            deque.pushFront(.i64(Int64(-1 - value)))
        }
        #expect(Array(deque.items().prefix(4)) == [.i64(-4), .i64(-3), .i64(-2), .i64(-1)])
        #expect(deque.popBack() == .i64(15))
    }

    @Test("deque formatting and builtins")
    func dequeBuiltins() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        #expect(DequeObj(items: [.i64(1), .i64(2), .i64(3)]).lispFormat(vm) == "#<deque 3 [1 2 3]>")
        #expect(vm.formatVal(vm.evalSource("(data/deque/to-array (data/deque 1 2 3))")) == "[1 2 3]")
        #expect(vm.formatVal(vm.evalSource("(data/deque/to-array (data/deque/push-front! (data/deque 2 3) 1))")) == "[1 2 3]")
        #expect(vm.formatVal(vm.evalSource("(data/deque/get (data/deque 4 5) 1)")) == "5")
        #expect(vm.formatVal(vm.evalSource("(data/deque/get (data/deque 4 5) 9 :missing)")) == ":missing")
        #expect(vm.formatVal(vm.evalSource("(data/deque/pop-front (data/deque))")) == "nil")
    }

    // MARK: Queue / stack

    @Test("queue is FIFO and stack is LIFO")
    func queueAndStackOrder() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        let queue = vm.evalSource("""
        (let [q (data/queue 1 2)]
          (do (data/queue/push! q 3)
              [(data/queue/pop! q) (data/queue/pop! q) (data/queue/peek q) (len q)]))
        """)
        #expect(vm.formatVal(queue) == "[1 2 3 1u64]")

        let stack = vm.evalSource("""
        (let [s (data/stack 1 2)]
          (do (data/stack/push! s 3)
              [(data/stack/pop! s) (data/stack/pop! s) (data/stack/peek s) (len s)]))
        """)
        #expect(vm.formatVal(stack) == "[3 2 1 1u64]")

        #expect(vm.formatVal(vm.evalSource("(data/queue/pop! (data/queue))")) == "nil")
        #expect(vm.formatVal(vm.evalSource("(data/stack/pop! (data/stack))")) == "nil")
    }

    // MARK: Heap

    @Test("min heap pops ascending")
    func minHeapPopOrder() {
        let heap = HeapObj(mode: .minHeap)
        for value in [5, 1, 3, 2, 4] {
            heap.push(.i64(Int64(value)))
        }
        var popped: [Val] = []
        while let value = heap.pop() {
            popped.append(value)
        }
        #expect(popped == [1, 2, 3, 4, 5].map { .i64(Int64($0)) })
        #expect(heap.pop() == nil)
        #expect(heap.peek() == nil)
    }

    @Test("max heap pops descending")
    func maxHeapPopOrder() {
        let heap = HeapObj(mode: .maxHeap)
        for value in [5, 1, 3, 2, 4] {
            heap.push(.i64(Int64(value)))
        }
        var popped: [Val] = []
        while let value = heap.pop() {
            popped.append(value)
        }
        #expect(popped == [5, 4, 3, 2, 1].map { .i64(Int64($0)) })
    }

    @Test("heap builtins and formatting")
    func heapBuiltins() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        #expect(vm.formatVal(vm.evalSource("""
        (let [h (data/heap :max)]
          (do (data/heap/push! h 10)
              (data/heap/push! h 30)
              (data/heap/push! h 20)
              [(data/heap/pop! h) (data/heap/peek h) (len h) (data/heap/pop! h) (data/heap/pop! h)]))
        """)) == "[30 20 2u64 20 10]")
        #expect(vm.formatVal(vm.evalSource("(data/heap/peek (data/heap))")) == "nil")
        let heap = HeapObj(mode: .minHeap)
        heap.push(.i64(7))
        #expect(heap.lispFormat(vm) == "#<heap min 1 [7]>")
    }

    // MARK: Bitset

    @Test("bitset and/or/xor and shifts")
    func bitsetOperations() {
        let a = BitsetObj(capacity: 64)
        a.set(0)
        a.set(3)
        a.set(5)
        let b = BitsetObj(capacity: 64)
        b.set(3)
        b.set(6)

        #expect(BitsetObj.and([a, b]).indices() == [.u64(3)])
        #expect(BitsetObj.or([a, b]).indices() == [.u64(0), .u64(3), .u64(5), .u64(6)])
        #expect(BitsetObj.xor([a, b]).indices() == [.u64(0), .u64(5), .u64(6)])
        #expect(BitsetObj.and([a, b]).count == 1)
        #expect(BitsetObj.or([a, b]).count == 4)
        #expect(BitsetObj.xor([a, b]).count == 3)

        #expect(a.shiftedLeft(2)?.indices() == [.u64(2), .u64(5), .u64(7)])
        #expect(a.shiftedRight(2)?.indices() == [.u64(1), .u64(3)])
        #expect(a.shiftedLeft(64)?.indices() == [.u64(64), .u64(67), .u64(69)])
        #expect(a.shiftedRight(100)?.indices() == [])

        // Inputs are not mutated by the bit operations.
        #expect(a.indices() == [.u64(0), .u64(3), .u64(5)])
    }

    @Test("bitset grows on demand and clears")
    func bitsetGrowth() {
        let bitset = BitsetObj(capacity: 0)
        #expect(bitset.count == 0)
        bitset.set(130)
        #expect(bitset.test(130))
        #expect(bitset.count == 1)
        bitset.clear(130)
        #expect(!bitset.test(130))
        #expect(bitset.count == 0)
        #expect(bitset.clear(1000))
        #expect(bitset.test(1000) == false)
    }

    @Test("bitset builtins")
    func bitsetBuiltins() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        #expect(vm.formatVal(vm.evalSource("""
        (let [a (data/bitset 8) b (data/bitset 8)]
          (do (data/bitset/set! a 1)
              (data/bitset/set! a 3)
              (data/bitset/set! b 3)
              (data/bitset/set! b 4)
              [(data/bitset/count a)
               (data/bitset/test? a 3)
               (data/bitset/test? a 2)
               (data/bitset/to-array (data/bitset/and a b))
               (data/bitset/to-array (data/bitset/or a b))
               (data/bitset/to-array (data/bitset/xor a b))]))
        """)) == "[2u64 true false [3u64] [1u64 3u64 4u64] [1u64 4u64]]")
        #expect(vm.formatVal(vm.evalSource("(data/bitset/to-array (data/bitset/shift-left (data/bitset 64) 0))")) == "[]")
        let bitset = BitsetObj(capacity: 64)
        bitset.set(1)
        bitset.set(3)
        #expect(bitset.lispFormat(vm) == "#<bitset 2/64 [1u64 3u64]>")
    }

    // MARK: Ring buffer

    @Test("ring buffer overwrites the oldest value when full")
    func ringBufferOverwrite() {
        let ring = RingBufferObj(capacity: 3)
        #expect(ring.push(.i64(1)) == nil)
        #expect(ring.push(.i64(2)) == nil)
        #expect(ring.push(.i64(3)) == nil)
        #expect(ring.push(.i64(4)) == .i64(1))
        #expect(ring.items() == [.i64(2), .i64(3), .i64(4)])
        #expect(ring.pop() == .i64(2))
        #expect(ring.push(.i64(5)) == nil)
        #expect(ring.items() == [.i64(3), .i64(4), .i64(5)])
        #expect(ring.lispCount == 3)
        #expect(ring.capacity == 3)
    }

    @Test("ring buffer builtins")
    func ringBufferBuiltins() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        #expect(vm.formatVal(vm.evalSource("""
        (let [r (data/ring-buffer 3)]
          (do (data/ring-buffer/push! r 1)
              (data/ring-buffer/push! r 2)
              (data/ring-buffer/push! r 3)
              (let [evicted (data/ring-buffer/push! r 4)]
                [evicted (data/ring-buffer/to-array r) (data/ring-buffer/peek r) (data/ring-buffer/len r) (data/ring-buffer/capacity r)])))
        """)) == "[1 [2 3 4] 2 3u64 3u64]")
        #expect(vm.formatVal(vm.evalSource("(data/ring-buffer/pop! (data/ring-buffer 2))")) == "nil")
    }

    // MARK: Union-find

    @Test("union-find components are deterministic")
    func unionFindComponents() {
        let uf = UnionFindObj(keys: [.i64(1), .i64(2), .i64(3), .i64(4)])
        #expect(uf.find(.i64(1)) == .i64(1))
        #expect(uf.find(.i64(9)) == nil)
        #expect(uf.union(.i64(1), .i64(2)) == true)
        #expect(uf.union(.i64(1), .i64(2)) == false)
        #expect(uf.union(.i64(3), .i64(4)) == true)
        #expect(uf.connected(.i64(2), .i64(1)) == true)
        #expect(uf.connected(.i64(1), .i64(3)) == false)
        #expect(uf.connected(.i64(1), .i64(9)) == nil)
        #expect(uf.components() == [
            [.i64(1), .i64(2)],
            [.i64(3), .i64(4)],
        ])
        #expect(uf.lispCount == 4)
        #expect(uf.union(.i64(2), .i64(3)) == true)
        #expect(uf.components() == [[.i64(1), .i64(2), .i64(3), .i64(4)]])
    }

    @Test("union-find builtins")
    func unionFindBuiltins() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        #expect(vm.formatVal(vm.evalSource("""
        (let [u (data/union-find :a :b :c :d)]
          (do (data/union-find/union u :a :b)
              (data/union-find/union u :c :d)
              [(data/union-find/find u :b)
               (data/union-find/connected? u :a :b)
               (data/union-find/connected? u :a :c)
               (data/union-find/components u)
               (len u)]))
        """)) == "[:a true false [[:a :b] [:c :d]] 4u64]")
        #expect(vm.evalSource("(data/union-find/find (data/union-find :a) :missing)").isErr)
    }

    // MARK: LRU cache

    @Test("lru cache evicts the least-recently used entry")
    func lruEvictionAndRecency() {
        let cache = LRUCacheObj(capacity: 2)
        #expect(cache.put(.i64(1), .i64(10)) == .i64(10))
        #expect(cache.put(.i64(2), .i64(20)) == .i64(20))
        #expect(cache.get(.i64(1)) == .i64(10))
        #expect(cache.put(.i64(3), .i64(30)) == .i64(30))
        #expect(cache.keysMRU() == [.i64(3), .i64(1)])
        #expect(cache.get(.i64(2)) == nil)
        #expect(cache.lispCount == 2)
        #expect(cache.capacity == 2)
        #expect(cache.hits == 1)
        #expect(cache.misses == 1)
        #expect(cache.evictions == 1)
    }

    @Test("lru peek does not update recency or stats")
    func lruPeek() {
        let cache = LRUCacheObj(capacity: 2)
        cache.put(.i64(1), .i64(10))
        cache.put(.i64(2), .i64(20))
        #expect(cache.peek(.i64(1)) == .i64(10))
        #expect(cache.keysMRU() == [.i64(2), .i64(1)])
        #expect(cache.hits == 0)
        #expect(cache.misses == 0)
        cache.put(.i64(3), .i64(30))
        #expect(cache.keysMRU() == [.i64(3), .i64(2)])
        #expect(cache.evictions == 1)
    }

    @Test("lru builtins")
    func lruBuiltins() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        #expect(vm.formatVal(vm.evalSource("""
        (let [c (data/lru-cache 2)]
          (do (data/lru-cache/put! c :a 1)
              (data/lru-cache/put! c :b 2)
              (data/lru-cache/get c :a)
              (data/lru-cache/put! c :c 3)
              [(data/lru-cache/keys c)
               (data/lru-cache/get c :b :miss)
               (data/lru-cache/peek c :a)
               (len c)
               (data/lru-cache/capacity c)
               (data/lru-cache/stats c)]))
        """)) == "[[:c :a] :miss 1 2u64 2u64 {:evictions 1u64, :hits 1u64, :misses 1u64}]")
    }

    // MARK: Validation

    @Test("data builtins report errors instead of trapping")
    func validationErrors() {
        let harness = makeVM()
        let vm = harness.vm
        defer { withExtendedLifetime(harness) {} }
        let typeError = vm.evalSource("(data/deque/pop-front 42)")
        #expect(typeError.isErr)
        #expect(vm.formatVal(typeError).contains(":type-error"))

        let arityError = vm.evalSource("(data/deque/push-front!)")
        #expect(arityError.isErr)
        #expect(vm.formatVal(arityError).contains(":type-error"))

        let negativeBitset = vm.evalSource("(data/bitset/set! (data/bitset) -1)")
        #expect(negativeBitset.isErr)
        #expect(vm.formatVal(negativeBitset).contains(":bounds-error"))

        let negativeDeque = vm.evalSource("(data/deque/get (data/deque) -1)")
        #expect(negativeDeque.isErr)
        #expect(vm.formatVal(negativeDeque).contains(":bounds-error"))

        let badHeapMode = vm.evalSource("(data/heap :median)")
        #expect(badHeapMode.isErr)
        #expect(vm.formatVal(badHeapMode).contains(":type-error"))

        let zeroRing = vm.evalSource("(data/ring-buffer 0)")
        #expect(zeroRing.isErr)
        #expect(vm.formatVal(zeroRing).contains(":bounds-error"))

        let zeroLRU = vm.evalSource("(data/lru-cache 0)")
        #expect(zeroLRU.isErr)
        #expect(vm.formatVal(zeroLRU).contains(":bounds-error"))

        let badBitset = vm.evalSource("(data/bitset/and (data/bitset) 1)")
        #expect(badBitset.isErr)
        #expect(vm.formatVal(badBitset).contains(":type-error"))
    }
}
