import Testing
@testable import PristineCore

/// Weak handle used to observe whether the collector actually released a
/// cycle. Returning only this from an `@inline(never)` helper guarantees no
/// caller-side strong local keeps the cycle alive.
private final class WeakObjectBox {
    weak var value: AnyObject?

    init(_ value: AnyObject) {
        self.value = value
    }
}

@inline(never)
private func makeUnreachableArrayCycle(_ vm: VM) -> WeakObjectBox {
    let array = ArrayObj()
    array.items.append(.obj(array))
    vm.trackCycleCandidate(array)
    return WeakObjectBox(array)
}

@inline(never)
private func makeUnreachableMapCycle(_ vm: VM) -> WeakObjectBox {
    let map = MapObj()
    map.set(.obj(map), .obj(map))
    vm.trackCycleCandidate(map)
    return WeakObjectBox(map)
}

@inline(never)
private func makeUnreachableClosureCycle(_ vm: VM) -> WeakObjectBox {
    let array = ArrayObj()
    let proto = FnProto(nameSym: 0)
    let closure = ClosureObj(proto: proto, upvalues: [.obj(array)])
    array.items.append(.obj(closure))
    vm.trackCycleCandidate(array)
    vm.trackCycleCandidate(closure)
    return WeakObjectBox(array)
}

@inline(never)
private func makeUnreachableCoreCycles(_ vm: VM) -> [WeakObjectBox] {
    var boxes: [WeakObjectBox] = []

    let array = ArrayObj()
    array.items.append(.obj(array))
    vm.trackCycleCandidate(array)
    boxes.append(WeakObjectBox(array))

    let map = MapObj()
    map.set(.obj(map), .obj(map))
    vm.trackCycleCandidate(map)
    boxes.append(WeakObjectBox(map))

    let set = SetObj()
    set.set = ValSet([.obj(set)])
    vm.trackCycleCandidate(set)
    boxes.append(WeakObjectBox(set))

    let tree = TreeObj()
    tree.insert(.obj(tree), .u64(1))
    vm.trackCycleCandidate(tree)
    boxes.append(WeakObjectBox(tree))

    let graph = GraphObj()
    _ = graph.findOrAdd(.obj(graph))
    vm.trackCycleCandidate(graph)
    boxes.append(WeakObjectBox(graph))

    let descriptor = StructDesc(
        typeSym: 0,
        byteSize: 8,
        alignment: 8,
        fields: [StructFieldDesc(nameSym: 0, expectedTag: .ptr, offset: 0, size: 8)]
    )
    let structure = StructObj(desc: descriptor)
    structure.slots[0] = .obj(structure)
    vm.trackCycleCandidate(structure)
    boxes.append(WeakObjectBox(structure))

    let proto = FnProto(nameSym: 0)
    let closure = ClosureObj(proto: proto)
    closure.upvalues = [.obj(closure)]
    vm.trackCycleCandidate(closure)
    boxes.append(WeakObjectBox(closure))

    let iter = IterObj(kind: .map)
    iter.inner = iter
    vm.trackCycleCandidate(iter)
    boxes.append(WeakObjectBox(iter))

    return boxes
}

@inline(never)
private func makeOpaqueContainerCycle(_ vm: VM) -> (array: WeakObjectBox, deque: WeakObjectBox) {
    let array = ArrayObj([.u64(7)])
    vm.trackCycleCandidate(array)
    let deque = DequeObj(items: [.obj(array)])
    array.items.append(.obj(deque))
    return (WeakObjectBox(array), WeakObjectBox(deque))
}

@inline(never)
private func makeManyUnreachableCycles(_ vm: VM, count: Int) -> [WeakObjectBox] {
    let proto = FnProto(nameSym: 0)
    var boxes: [WeakObjectBox] = []
    boxes.reserveCapacity(count)
    for _ in 0..<count {
        let array = ArrayObj()
        let closure = ClosureObj(proto: proto, upvalues: [.obj(array)])
        array.items.append(.obj(closure))
        vm.trackCycleCandidate(array)
        vm.trackCycleCandidate(closure)
        boxes.append(WeakObjectBox(array))
    }
    return boxes
}

@Suite("ARC cycle collector")
struct CycleCollectorTests {
    @Test("unreachable array self-cycle is reclaimed")
    func unreachableArraySelfCycle() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let box = makeUnreachableArrayCycle(vm)
        #expect(box.value != nil)

        let stats = vm.collectCycles()
        #expect(stats.clearedObjects == 1)
        #expect(stats.cycles == 1)
        #expect(stats.retainedObjects == 0)
        #expect(box.value == nil)
    }

    @Test("unreachable map key/value self-cycle is reclaimed")
    func unreachableMapCycle() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let box = makeUnreachableMapCycle(vm)
        #expect(box.value != nil)

        let stats = vm.collectCycles()
        #expect(stats.clearedObjects == 1)
        #expect(stats.cycles == 1)
        #expect(box.value == nil)
    }

    @Test("closure and captured container cycle is reclaimed")
    func unreachableClosureContainerCycle() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let box = makeUnreachableClosureCycle(vm)
        #expect(box.value != nil)

        let stats = vm.collectCycles()
        #expect(stats.clearedObjects == 2)
        #expect(stats.cycles == 1)
        #expect(box.value == nil)
    }

    @Test("every supported container shape is collected")
    func allContainerShapes() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let boxes = makeUnreachableCoreCycles(vm)
        #expect(boxes.allSatisfy { $0.value != nil })

        let stats = vm.collectCycles()
        #expect(stats.clearedObjects >= boxes.count)
        #expect(stats.cycles >= boxes.count)
        #expect(stats.retainedObjects == 0)
        #expect(boxes.allSatisfy { $0.value == nil })
        #expect(vm.cycleRegistry.count == 0)
    }

    @Test("reachable cycle survives and is reclaimed after the root is dropped")
    func reachableCycleSurvives() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let array = ArrayObj()
        array.items.append(.obj(array))
        vm.trackCycleCandidate(array)
        let symbol = vm.intern("gc-test-reachable-cycle")
        vm.setGlobal(symbol, .obj(array))

        let liveStats = vm.collectCycles()
        #expect(liveStats.clearedObjects == 0)
        #expect(array.items.count == 1)

        vm.setGlobal(symbol, .nil)
        let deadStats = vm.collectCycles()
        #expect(deadStats.clearedObjects == 1)
        #expect(deadStats.cycles == 1)
        #expect(array.items.isEmpty)
    }

    @Test("opaque data/* containers are traversed conservatively")
    func opaqueContainerTraversal() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let array = ArrayObj([.u64(7)])
        array.items.append(.u64(8))
        vm.trackCycleCandidate(array)

        let deque = DequeObj(items: [.obj(array)])
        let symbol = vm.intern("gc-test-opaque-deque")
        vm.setGlobal(symbol, .obj(deque))

        let stats = vm.collectCycles()
        #expect(stats.clearedObjects == 0)
        #expect(array.items.count == 2)
        #expect(deque.lispSnapshot().count == 1)

        // The collector can also break a cycle that passes through an opaque
        // container as long as one member is a registered clearable object.
        vm.setGlobal(symbol, .nil)
        let boxes = makeOpaqueContainerCycle(vm)
        let cycleStats = vm.collectCycles()
        #expect(cycleStats.clearedObjects == 1)
        #expect(cycleStats.cycles == 1)
        #expect(cycleStats.retainedObjects == 0)
        #expect(boxes.array.value == nil)
        #expect(boxes.deque.value == nil)
    }

    @Test("global assignment registers containers and closures")
    func globalAssignmentTracking() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let leaf = ArrayObj()
        let array = ArrayObj([.obj(leaf)])
        let arraySym = vm.intern("gc-test-global-array")
        vm.setGlobal(arraySym, .obj(array))
        #expect(vm.cycleRegistry.contains(ObjectIdentifier(array)))

        let proto = FnProto(nameSym: 0)
        let closure = ClosureObj(proto: proto, upvalues: [.obj(array)])
        let closureSym = vm.intern("gc-test-global-closure")
        vm.setGlobal(closureSym, .closureVal(closure))
        #expect(vm.cycleRegistry.contains(ObjectIdentifier(closure)))

        vm.setGlobal(arraySym, .nil)
        vm.setGlobal(closureSym, .nil)
    }

    @Test("scalar-only global containers stay out of the registry")
    func scalarGlobalContainersNotTracked() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let array = ArrayObj([.u64(1)])
        let symbol = vm.intern("gc-test-scalar-global")
        vm.setGlobal(symbol, .obj(array))
        #expect(!vm.cycleRegistry.contains(ObjectIdentifier(array)))
        vm.setGlobal(symbol, .nil)
    }

    @Test("overwritten global value is registered conservatively")
    func overwrittenGlobalTracking() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let oldArray = ArrayObj()
        let slot = vm.intern("gc-test-overwritten-global")
        vm.setGlobal(slot, .obj(oldArray))
        #expect(!vm.cycleRegistry.contains(ObjectIdentifier(oldArray)))

        let deque = DequeObj(items: [.obj(oldArray)])
        let replacement = vm.intern("gc-test-overwrite-source")
        vm.setGlobal(replacement, .obj(deque))
        vm.setGlobal(slot, .obj(deque))
        #expect(vm.cycleRegistry.contains(ObjectIdentifier(oldArray)))

        vm.setGlobal(slot, .nil)
        vm.setGlobal(replacement, .nil)
    }

    @Test("dead weak registry entry is replaced on re-registration")
    func deadRegistryEntryReplacement() {
        let registry = CycleRegistry()
        let replacement = ArrayObj()
        let id = ObjectIdentifier(replacement)
        registry.debugInstallDeadEntry(at: id)
        #expect(!registry.contains(id))

        registry.register(replacement, kind: .array)
        #expect(registry.contains(id))
        #expect(registry.object(for: id) === replacement)
    }

    @Test("raw FFI mode aborts collection conservatively")
    func ffiModeAbortsCollection() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let array = ArrayObj()
        array.items.append(.obj(array))
        vm.trackCycleCandidate(array)

        vm.ffiInUse = true
        let aborted = vm.collectCycles()
        #expect(aborted.abortedUncertain)
        #expect(aborted.clearedObjects == 0)
        #expect(array.items.count == 1)

        vm.ffiInUse = false
        let collected = vm.collectCycles()
        #expect(collected.abortedUncertain == false)
        #expect(collected.clearedObjects == 1)
        #expect(array.items.isEmpty)
    }

    @Test("def-c-lib marks the VM raw-FFI-unsafe")
    func defCLibSetsFFIFlag() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let result = vm.evalSource("(def-c-lib cstd nil [strlen :i32 [:cstr] \"strlen\"])")
        #expect(result.isErr == false)
        #expect(vm.ffiInUse)
    }

    @Test("10k unreachable cycles are all reclaimed")
    func tenThousandCycles() {
        let reactor = Reactor()
        let vm = VM(reactor: reactor)
        let boxes = makeManyUnreachableCycles(vm, count: 10_000)
        #expect(boxes.allSatisfy { $0.value != nil })
        #expect(vm.cycleRegistry.count == 20_000)

        let stats = vm.collectCycles()
        #expect(stats.clearedObjects == 20_000)
        #expect(stats.cycles == 10_000)
        #expect(stats.retainedObjects == 0)
        #expect(boxes.allSatisfy { $0.value == nil })
        #expect(vm.cycleRegistry.count == 0)
    }
}
