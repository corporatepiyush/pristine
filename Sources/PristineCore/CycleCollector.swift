//
//  CycleCollector.swift
//  Pristine
//
//  ARC cycle policy for mutable Lisp containers.
//
//  Swift ARC cannot reclaim reference cycles. This file implements a
//  registry-based cycle breaker for the containers that can participate in
//  user-visible cycles:
//
//    * ArrayObj, MapObj, StructObj, TreeObj  (mutated after construction)
//    * SetObj, GraphObj                      (registered defensively; the
//                                             language currently exposes no
//                                             post-construction mutation)
//    * ClosureObj                            (captures a container, or an
//                                             upvalue is later overwritten)
//    * IterObj                               (retains a source/function)
//
//  An object is registered only when it gains an edge that can close a cycle.
//  Construction is acyclic (the constructor arguments exist before the new
//  object can be referenced by them), so every cycle must contain at least one
//  mutation edge, and every supported mutation edge is hooked below.
//
//  The registry stores weak references, so it never keeps an object alive.
//  Collection runs only at top-level form boundaries, reactor task-yield
//  boundaries, or when the program explicitly calls `gc/collect`; `exec`,
//  `iterStepStackless` and `formatVal` never call the collector.
//
//  Roots are conservative: globals, macros, live VMTask register files/frames/
//  closures, reactor-ready and parked tasks, disk-work tasks, and any extra
//  value supplied by the caller. Reachability is traversed through every
//  known object edge, including `FnProto.consts`, and unknown object types are
//  inspected through Mirror. If an opaque traversal cannot be completed, the
//  collection aborts without clearing anything ("if unsure, retain").
//
//  Sweep does not clear every unreachable object. It computes strongly
//  connected components of the unmarked object graph and clears only members
//  of genuine cycles that contain at least one registered, clearable
//  container. Acyclic garbage unreachable through a broken cycle is released
//  by ordinary ARC once the cycle edge disappears.
//

#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

// MARK: - Registry

enum CycleObjectKind: UInt8 {
    case array
    case map
    case set
    case tree
    case graph
    case structure
    case closure
    case iterator
}

final class CycleWeakEntry {
    weak var object: AnyObject?
    let kind: CycleObjectKind

    init(_ object: AnyObject, _ kind: CycleObjectKind) {
        self.object = object
        self.kind = kind
    }
}

/// Per-VM weak registry of objects that may be part of a cycle.
///
/// `pruneDead` is intentionally separate from collection: a long-running loop
/// can allocate and drop many candidates before the next top-level boundary.
/// Pruning dead weak entries keeps the registry proportional to live
/// candidates instead of all candidates ever created.
final class CycleRegistry {
    private(set) var entries: [ObjectIdentifier: CycleWeakEntry] = [:]
    private var pruneThreshold = 1024

    var count: Int { entries.count }

    var aliveCount: Int {
        var n = 0
        for (_, entry) in entries where entry.object != nil { n += 1 }
        return n
    }

    func contains(_ id: ObjectIdentifier) -> Bool {
        entries[id]?.object != nil
    }

    func object(for id: ObjectIdentifier) -> AnyObject? {
        entries[id]?.object
    }

    func kind(for id: ObjectIdentifier) -> CycleObjectKind? {
        entries[id]?.kind
    }

    func register(_ object: AnyObject, kind: CycleObjectKind) {
        let id = ObjectIdentifier(object)
        // A dead weak entry can occupy this identifier after its object was
        // released (pruning is amortized). Only a *live* target means the
        // object is already tracked. Replacing the dead entry is essential:
        // otherwise a new object reusing the address would set its gcTracked
        // flag while never being registered.
        if entries[id]?.object != nil { return }
        entries[id] = CycleWeakEntry(object, kind)
        if entries.count >= pruneThreshold {
            pruneDead()
        }
    }

    /// Deterministic test hook for the dead-entry replacement path. The
    /// scratch object is released before this method returns, leaving a weak
    /// entry keyed by `id` whose target is nil.
    func debugInstallDeadEntry(at id: ObjectIdentifier) {
        let scratch = ArrayObj()
        entries[id] = CycleWeakEntry(scratch, .array)
    }

    func pruneDead() {
        if entries.isEmpty { return }
        var dead: [ObjectIdentifier] = []
        dead.reserveCapacity(entries.count / 4)
        for (id, entry) in entries where entry.object == nil {
            dead.append(id)
        }
        for id in dead { entries.removeValue(forKey: id) }
        pruneThreshold = max(1024, entries.count * 2)
    }
}

// MARK: - Statistics

struct CycleTotals {
    var collections: UInt64 = 0
    var clearedObjects: UInt64 = 0
    var cycles: UInt64 = 0
    var bytes: UInt64 = 0
}

struct CycleCollectionStats {
    var clearedObjects: Int = 0
    var cycles: Int = 0
    var bytes: Int = 0
    var registrySize: Int = 0
    var liveObjects: Int = 0
    var scannedObjects: Int = 0
    var unmarkedObjects: Int = 0
    var retainedObjects: Int = 0
    var unbreakableCycles: Int = 0
    var abortedUncertain: Bool = false
    var totalCollections: UInt64 = 0
    var totalClearedObjects: UInt64 = 0
    var totalCycles: UInt64 = 0
    var totalBytes: UInt64 = 0
}

// MARK: - Edge traversal

/// Edge discovery and storage breaking for every supported object shape.
/// This code is cold-path only; correctness and conservative coverage matter
/// more than avoiding a cast per object.
enum CycleGraph {
    @inline(__always)
    static func appendVal(_ value: Val, into out: inout [AnyObject]) {
        if value.tag == .obj || value.tag == .cfunc, let object = value.obj {
            out.append(object)
        }
    }

    /// True when a closure upvalue can reach mutable heap state. Scalars,
    /// strings, byte buffers, errors, weak cells, streams and FFI handles are
    /// leaves and do not need a closure registration by themselves.
    @inline(__always)
    static func valCanReachContainer(_ value: Val) -> Bool {
        guard let object = value.obj else { return false }
        if object is StrObj || object is ByteBufObj || object is ErrObj ||
            object is WeakRefObj || object is StreamObj || object is CFfiObj ||
            object is CFuncBox || object is StructDesc || object is FnProto ||
            object is KeyObj || object is BitsetObj || object is BloomObj {
            return false
        }
        return true
    }

    /// Every strong object edge, including immutable constant pools and
    /// conservative Mirror traversal for foreign/opaque object types.
    static func collectEdges(of object: AnyObject, into out: inout [AnyObject], // scan:allow function-length, complexity exhaustive object-shape switch; splitting hides the coverage contract
                             uncertain: inout Bool) {
        if let array = object as? ArrayObj {
            for value in array.items { appendVal(value, into: &out) }
            return
        }
        if let map = object as? MapObj {
            let count = map.gcEntryCount
            for i in 0..<count {
                let entry = map.gcEntry(at: i)
                appendVal(entry.key, into: &out)
                appendVal(entry.value, into: &out)
            }
            return
        }
        if let set = object as? SetObj {
            for value in set.set { appendVal(value, into: &out) }
            return
        }
        if let tree = object as? TreeObj {
            var stack: [AVLNode] = []
            if let root = tree.root { stack.append(root) }
            while let node = stack.popLast() {
                appendVal(node.key, into: &out)
                appendVal(node.val, into: &out)
                if let left = node.left { stack.append(left) } // scan:allow DOD02 tree traversal is intentional pointer chasing on the cold collector path
                if let right = node.right { stack.append(right) }
            }
            return
        }
        if let graph = object as? GraphObj {
            for vertex in graph.vertices { appendVal(vertex.node, into: &out) }
            for key in graph.indexMap.keys { appendVal(key, into: &out) }
            for (_, values) in graph.bfsCache {
                for value in values { appendVal(value, into: &out) }
            }
            for (_, path) in graph.spCache {
                for value in path.path { appendVal(value, into: &out) }
            }
            return
        }
        if let structure = object as? StructObj {
            for value in structure.slots { appendVal(value, into: &out) }
            return
        }
        if let closure = object as? ClosureObj {
            for value in closure.upvalues { appendVal(value, into: &out) }
            out.append(closure.proto)
            return
        }
        if let iter = object as? IterObj {
            appendVal(iter.fnVal, into: &out)
            if let inner = iter.inner { out.append(inner) }
            if let inner = iter.inner2 { out.append(inner) }
            for value in iter.snapshot { appendVal(value, into: &out) }
            appendVal(iter.tempItem, into: &out)
            return
        }
        if let proto = object as? FnProto {
            for value in proto.consts { appendVal(value, into: &out) }
            return
        }
        if let ast = object as? AstNode {
            appendVal(ast.val, into: &out)
            for child in ast.items { out.append(child) }
            return
        }
        // Leaves that own no Lisp values. WeakRefObj is deliberately skipped:
        // a weak target must not become a root.
        if object is StrObj || object is ByteBufObj || object is ErrObj ||
            object is WeakRefObj || object is StreamObj || object is StructDesc ||
            object is CFfiObj || object is CFuncBox ||
            object is KeyObj || object is BitsetObj || object is BloomObj {
            return
        }
        // Foreign/opaque container (data/* structures, key objects, future
        // types). Mirror reveals stored properties regardless of access
        // control, which keeps live values reachable through them marked.
        let mirror = Mirror(reflecting: object)
        for child in mirror.children {
            appendMirrorValue(child.value, into: &out, depth: 1, uncertain: &uncertain)
        }
    }

    /// Edges that sweep can actually remove from a registered object. The
    /// constant pool of an FnProto is immutable and shared, so a closure's
    /// `proto.consts` edge is intentionally absent here.
    static func collectClearableEdges(of object: AnyObject, into out: inout [AnyObject]) { // scan:allow function-length, complexity exhaustive object-shape switch; one arm per clearable container
        if let array = object as? ArrayObj {
            for value in array.items { appendVal(value, into: &out) }
            return
        }
        if let map = object as? MapObj {
            let count = map.gcEntryCount
            for i in 0..<count {
                let entry = map.gcEntry(at: i)
                appendVal(entry.key, into: &out)
                appendVal(entry.value, into: &out)
            }
            return
        }
        if let set = object as? SetObj {
            for value in set.set { appendVal(value, into: &out) }
            return
        }
        if let tree = object as? TreeObj {
            var stack: [AVLNode] = []
            if let root = tree.root { stack.append(root) }
            while let node = stack.popLast() {
                appendVal(node.key, into: &out)
                appendVal(node.val, into: &out)
                if let left = node.left { stack.append(left) } // scan:allow DOD02 tree traversal is intentional pointer chasing on the cold collector path
                if let right = node.right { stack.append(right) }
            }
            return
        }
        if let graph = object as? GraphObj {
            for vertex in graph.vertices { appendVal(vertex.node, into: &out) }
            for key in graph.indexMap.keys { appendVal(key, into: &out) }
            for (_, values) in graph.bfsCache {
                for value in values { appendVal(value, into: &out) }
            }
            for (_, path) in graph.spCache {
                for value in path.path { appendVal(value, into: &out) }
            }
            return
        }
        if let structure = object as? StructObj {
            for value in structure.slots { appendVal(value, into: &out) }
            return
        }
        if let closure = object as? ClosureObj {
            for value in closure.upvalues { appendVal(value, into: &out) }
            return
        }
        if let iter = object as? IterObj {
            appendVal(iter.fnVal, into: &out)
            if let inner = iter.inner { out.append(inner) }
            if let inner = iter.inner2 { out.append(inner) }
            for value in iter.snapshot { appendVal(value, into: &out) }
            appendVal(iter.tempItem, into: &out)
            return
        }
    }

    /// Walk a value's stored properties/collections. `Val` is handled before
    /// Mirror so the tagged union is never mistaken for an ordinary struct.
    private static func appendMirrorValue(_ value: Any, into out: inout [AnyObject],
                                          depth: Int, uncertain: inout Bool) {
        if depth > 32 {
            // Retaining is always safe; guessing is not.
            uncertain = true
            return
        }
        if let val = value as? Val {
            appendVal(val, into: &out)
            return
        }
        let mirror = Mirror(reflecting: value)
        switch mirror.displayStyle {
        case .class:
            if let object = value as AnyObject? { out.append(object) }
        case .optional, .collection, .set, .dictionary, .tuple, .struct, .enum:
            for child in mirror.children { // scan:allow DOD02 Mirror child traversal is the conservative foreign-object fallback; cold path
                appendMirrorValue(child.value, into: &out, depth: depth + 1, uncertain: &uncertain) // scan:allow self-recursion depth is capped at 32 and overflow aborts the sweep
            }
        default:
            break
        }
    }

    /// Break all references owned by a registered container. The object was
    /// proven to be inside an unreachable cycle, so dropping its outgoing
    /// edges cannot affect a reachable value.
    static func clearStorage(of object: AnyObject) {
        if let array = object as? ArrayObj {
            array.items.removeAll(keepingCapacity: false)
            return
        }
        if let map = object as? MapObj {
            map.gcClearStorage()
            return
        }
        if let set = object as? SetObj {
            set.gcClearStorage()
            return
        }
        if let tree = object as? TreeObj {
            tree.gcClearStorage()
            return
        }
        if let graph = object as? GraphObj {
            graph.gcClearStorage()
            return
        }
        if let structure = object as? StructObj {
            structure.gcClearStorage()
            return
        }
        if let closure = object as? ClosureObj {
            closure.gcClearStorage()
            return
        }
        if let iter = object as? IterObj {
            iter.gcClearStorage()
        }
    }

    /// Approximate retained payload, used for diagnostics only.
    static func estimatedBytes(of object: AnyObject) -> Int {
        let valSize = MemoryLayout<Val>.stride
        if let array = object as? ArrayObj { return array.items.count * valSize }
        if let map = object as? MapObj { return map.gcEntryCount * (valSize * 2) }
        if let set = object as? SetObj { return set.set.count * valSize }
        if let tree = object as? TreeObj { return tree.count * (valSize * 2 + 24) }
        if let graph = object as? GraphObj { return graph.vertices.count * (valSize + 32) }
        if let structure = object as? StructObj { return structure.slots.count * valSize }
        if let closure = object as? ClosureObj { return closure.upvalues.count * valSize }
        if let iter = object as? IterObj { return iter.snapshot.count * valSize }
        return 0
    }

    /// True when a container currently owns any edge to a cycle-capable heap
    /// object. Used by global assignment: an empty/scalar-only container cannot
    /// be in a cycle yet, and registering it would add weak-side-table cost to
    /// hot loops for no correctness benefit.
    @inline(never)
    static func objectCanReachHeap(_ object: AnyObject) -> Bool { // scan:allow function-length, complexity exhaustive object-shape check; cold path
        if let array = object as? ArrayObj {
            for value in array.items where value.tag == .obj {
                if valCanReachContainer(value) { return true }
            }
            return false
        }
        if let map = object as? MapObj {
            let count = map.gcEntryCount
            for i in 0..<count {
                let entry = map.gcEntry(at: i)
                if entry.key.tag == .obj && valCanReachContainer(entry.key) { return true }
                if entry.value.tag == .obj && valCanReachContainer(entry.value) { return true }
            }
            return false
        }
        if let set = object as? SetObj {
            for value in set.set where value.tag == .obj {
                if valCanReachContainer(value) { return true }
            }
            return false
        }
        if let tree = object as? TreeObj {
            var stack: [AVLNode] = []
            if let root = tree.root { stack.append(root) }
            while let node = stack.popLast() {
                if node.key.tag == .obj && valCanReachContainer(node.key) { return true }
                if node.val.tag == .obj && valCanReachContainer(node.val) { return true }
                if let left = node.left { stack.append(left) } // scan:allow DOD02 tree walk is cold-path global-assignment inspection
                if let right = node.right { stack.append(right) }
            }
            return false
        }
        if let graph = object as? GraphObj {
            for vertex in graph.vertices where vertex.node.tag == .obj {
                if valCanReachContainer(vertex.node) { return true }
            }
            for key in graph.indexMap.keys where key.tag == .obj {
                if valCanReachContainer(key) { return true }
            }
            return false
        }
        if let structure = object as? StructObj {
            for value in structure.slots where value.tag == .obj {
                if valCanReachContainer(value) { return true }
            }
            return false
        }
        if let iter = object as? IterObj {
            if iter.fnVal.tag == .obj && valCanReachContainer(iter.fnVal) { return true }
            if iter.tempItem.tag == .obj && valCanReachContainer(iter.tempItem) { return true }
            for value in iter.snapshot where value.tag == .obj {
                if valCanReachContainer(value) { return true }
            }
            if iter.inner != nil { return true }
            if iter.inner2 != nil { return true }
            return false
        }
        return false
    }
}

// MARK: - Mark phase

final class CycleMarker {
    private(set) var visited: Set<ObjectIdentifier> = []
    private(set) var uncertain = false
    private var worklist: [AnyObject] = []

    var count: Int { visited.count }

    func contains(_ id: ObjectIdentifier) -> Bool {
        visited.contains(id)
    }

    func visit(_ value: Val) {
        if value.tag == .obj || value.tag == .cfunc, let object = value.obj {
            visit(object) // scan:allow self-recursion,call-cycle overload delegates to the object worklist; no recursive call path
        }
    }

    func visit(_ object: AnyObject) { // scan:allow call-cycle overloads share a name; this one only appends to the worklist
        let id = ObjectIdentifier(object)
        if visited.contains(id) { return }
        worklist.append(object)
    }

    func visitTask(_ task: VMTask) {
        for i in 0..<task.regs.count { visit(task.regs[i]) }
        for i in 0..<task.frames.count { visit(task.frames[i].closure) }
        visit(task.currentErr)
        visit(task.result)
    }

    func run() {
        while let object = worklist.popLast() {
            let id = ObjectIdentifier(object)
            if !visited.insert(id).inserted { continue }
            var children: [AnyObject] = [] // scan:allow DOD07,DOD18 heterogeneous edge buffer is required by the object graph; collector is cold-path only
            CycleGraph.collectEdges(of: object, into: &children, uncertain: &uncertain)
            for child in children {
                let childID = ObjectIdentifier(child)
                if !visited.contains(childID) { worklist.append(child) } // scan:allow DOD05 identity-set membership is the mark algorithm, not a hot loop
            }
        }
    }
}

// MARK: - Strongly connected components

struct CycleSCCResult {
    var componentOf: [Int]
    var components: [[Int]] // scan:allow DOD18 SCC component lists are the Tarjan output shape; cold path
}

/// Iterative Tarjan. The collector is called at safe points, but the graph
/// can still be large, so no recursion is used.
func cycleStronglyConnectedComponents(_ adjacency: [[Int]]) -> CycleSCCResult { // scan:allow function-length, DOD18 iterative Tarjan takes an adjacency list; collector is cold-path only
    let n = adjacency.count
    var index = [Int](repeating: -1, count: n)
    var low = [Int](repeating: 0, count: n)
    var onStack = [Bool](repeating: false, count: n)
    var stack: [Int] = []
    var nextIndex = 0
    var components: [[Int]] = [] // scan:allow DOD18 SCC component lists are the Tarjan output shape; cold path
    var componentOf = [Int](repeating: -1, count: n)

    for start in 0..<n where index[start] < 0 {
        var nodes: [Int] = [start]
        var edgePos: [Int] = [0]
        index[start] = nextIndex
        low[start] = nextIndex
        nextIndex += 1
        stack.append(start)
        onStack[start] = true

        while let node = nodes.last {
            let position = edgePos[edgePos.count - 1]
            if position < adjacency[node].count {
                let target = adjacency[node][position]
                edgePos[edgePos.count - 1] = position + 1
                if index[target] < 0 {
                    index[target] = nextIndex
                    low[target] = nextIndex
                    nextIndex += 1
                    stack.append(target)
                    onStack[target] = true
                    nodes.append(target)
                    edgePos.append(0)
                } else if onStack[target] && index[target] < low[node] {
                    low[node] = index[target]
                }
            } else {
                nodes.removeLast()
                edgePos.removeLast()
                if let parent = nodes.last {
                    if low[node] < low[parent] { low[parent] = low[node] }
                }
                if low[node] == index[node] {
                    var component: [Int] = []
                    while let member = stack.popLast() {
                        onStack[member] = false
                        component.append(member)
                        if member == node { break }
                    }
                    let componentIndex = components.count
                    for member in component { componentOf[member] = componentIndex }
                    components.append(component)
                }
            }
        }
    }
    return CycleSCCResult(componentOf: componentOf, components: components)
}

// MARK: - VM integration

extension VM {
    // Registration is called from mutation builtins/opcodes. The per-object
    // Boolean makes the common "already tracked" case one load and branch;
    // benchmark loops that mutate the same array/map/struct do not pay a
    // dictionary lookup on every element.

    @inline(__always)
    func trackCycleCandidate(_ object: ArrayObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .array)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: MapObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .map)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: SetObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .set)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: TreeObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .tree)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: GraphObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .graph)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: StructObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .structure)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: IterObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .iterator)
    }

    @inline(__always)
    func trackCycleCandidate(_ object: ClosureObj) {
        if object.gcTracked { return }
        object.gcTracked = true
        cycleRegistry.register(object, kind: .closure)
    }

    /// Out-of-line wrapper for the `.setUpval` opcode. Keeping the mutation
    /// bookkeeping out of the dispatch switch reduces hot-loop code size.
    @inline(never)
    func trackClosureUpvalueMutation(_ closure: ClosureObj) {
        trackCycleCandidate(closure)
    }

    /// Track a newly created closure only when it captures an object that is
    /// already a cycle candidate. A closure that captures an untracked
    /// container cannot be in a cycle yet: any later edge from that container
    /// back to the closure is a mutation, and that mutation registers the
    /// container (or `setUpval` registers the closure).
    @inline(never)
    func trackClosureIfNeeded(_ closure: ClosureObj) {
        if closure.gcTracked { return }
        for value in closure.upvalues {
            guard value.tag == .obj, let object = value.obj else { continue } // scan:allow DOD04 closure creation is not a per-element loop; tracked-object lookup is required
            if cycleRegistry.contains(ObjectIdentifier(object)) {
                trackCycleCandidate(closure)
                return
            }
        }
    }

    /// Track an iterator only when it already retains a registered candidate.
    /// This keeps scalar-only iterators (the common benchmark shape) free of
    /// weak-side-table overhead while still covering iterators that can be
    /// part of a real cycle.
    @inline(never)
    func trackIterIfNeeded(_ iter: IterObj) {
        if iter.gcTracked { return }
        var linked = false
        if iter.fnVal.tag == .obj, let object = iter.fnVal.obj,
           cycleRegistry.contains(ObjectIdentifier(object)) {
            linked = true
        }
        if !linked, let inner = iter.inner, cycleRegistry.contains(ObjectIdentifier(inner)) {
            linked = true
        }
        if !linked, let inner = iter.inner2, cycleRegistry.contains(ObjectIdentifier(inner)) {
            linked = true
        }
        if !linked {
            for value in iter.snapshot where value.tag == .obj {
                if let object = value.obj, cycleRegistry.contains(ObjectIdentifier(object)) { // scan:allow DOD04 iterator creation is not a per-element loop; snapshot scan is cold
                    linked = true
                    break
                }
            }
        }
        if !linked, iter.tempItem.tag == .obj, let object = iter.tempItem.obj,
           cycleRegistry.contains(ObjectIdentifier(object)) {
            linked = true
        }
        if linked { trackCycleCandidate(iter) }
    }

    /// Sets/graphs are constructed acyclic. Register them only when they
    /// actually retain a heap-object value; scalar-only collections cannot be
    /// part of a cycle.
    @inline(never)
    func trackSetIfNeeded(_ set: SetObj) {
        if set.gcTracked { return }
        for value in set.set where value.tag == .obj && CycleGraph.valCanReachContainer(value) {
            trackCycleCandidate(set)
            return
        }
    }

    @inline(never)
    func trackGraphIfNeeded(_ graph: GraphObj) {
        if graph.gcTracked { return }
        for vertex in graph.vertices
        where vertex.node.tag == .obj && CycleGraph.valCanReachContainer(vertex.node) {
            trackCycleCandidate(graph)
            return
        }
        for key in graph.indexMap.keys where key.tag == .obj && CycleGraph.valCanReachContainer(key) {
            trackCycleCandidate(graph)
            return
        }
    }

    /// When a container stores a heap value, a closure/iterator in that value
    /// may now be able to reach the container. Register the stored object
    /// after the destination container has been registered, so a closure that
    /// captures the destination is recognized as linked.
    @inline(never)
    func trackStoredValue(_ value: Val) {
        guard value.tag == .obj, CycleGraph.valCanReachContainer(value), let object = value.obj else {
            return
        }
        if let closure = object as? ClosureObj {
            trackClosureIfNeeded(closure)
        } else if let iter = object as? IterObj {
            trackIterIfNeeded(iter)
        }
    }

    /// Track a cycle-capable value that is being overwritten in a global
    /// slot. This is deliberately type-based and unconditional: the old value
    /// may be the only core container in a cycle with an opaque `data/*`
    /// structure, and it is about to lose its global root. A redefinition is
    /// not a per-element operation, so one weak-entry check is cheap.
    @inline(never)
    func trackOverwrittenGlobal(_ value: Val) {
        guard value.tag == .obj, let object = value.obj else { return }
        if let array = object as? ArrayObj {
            trackCycleCandidate(array)
        } else if let map = object as? MapObj {
            trackCycleCandidate(map)
        } else if let set = object as? SetObj {
            trackCycleCandidate(set)
        } else if let tree = object as? TreeObj {
            trackCycleCandidate(tree)
        } else if let graph = object as? GraphObj {
            trackCycleCandidate(graph)
        } else if let structure = object as? StructObj {
            trackCycleCandidate(structure)
        } else if let iter = object as? IterObj {
            trackCycleCandidate(iter)
        } else if let closure = object as? ClosureObj {
            trackClosureIfNeeded(closure)
        }
    }

    /// Track a value assigned to a global slot. `def`/`defn`/`def-syntax`
    /// create edges from the global root set to a container, so a cycle can
    /// exist without any array/map/tree/struct mutation. The type dispatch is
    /// one guard for the common scalar case; global assignment is not a
    /// per-element operation.
    @inline(never)
    func trackGlobalAssignment(_ value: Val) { // scan:allow complexity, function-length one arm per global-assignable container shape; cold path
        guard value.tag == .obj, let object = value.obj else { return }
        if let array = object as? ArrayObj {
            guard CycleGraph.objectCanReachHeap(array) else { return }
            trackCycleCandidate(array)
            for element in array.items { trackStoredValue(element) }
        } else if let map = object as? MapObj {
            guard CycleGraph.objectCanReachHeap(map) else { return }
            trackCycleCandidate(map)
            let count = map.gcEntryCount
            for i in 0..<count {
                let entry = map.gcEntry(at: i)
                trackStoredValue(entry.key)
                trackStoredValue(entry.value)
            }
        } else if let set = object as? SetObj {
            guard CycleGraph.objectCanReachHeap(set) else { return }
            trackCycleCandidate(set)
            for element in set.set { trackStoredValue(element) }
        } else if let tree = object as? TreeObj {
            guard CycleGraph.objectCanReachHeap(tree) else { return }
            trackCycleCandidate(tree)
        } else if let graph = object as? GraphObj {
            guard CycleGraph.objectCanReachHeap(graph) else { return }
            trackCycleCandidate(graph)
            for vertex in graph.vertices { trackStoredValue(vertex.node) }
        } else if let structure = object as? StructObj {
            guard CycleGraph.objectCanReachHeap(structure) else { return }
            trackCycleCandidate(structure)
            for element in structure.slots { trackStoredValue(element) }
        } else if let iter = object as? IterObj {
            guard CycleGraph.objectCanReachHeap(iter) else { return }
            trackCycleCandidate(iter)
        } else if let closure = object as? ClosureObj {
            trackClosureIfNeeded(closure)
        }
    }

    /// Automatic safe point: called after a top-level form completes. The
    /// heuristic only decides *when* to scan; it never caps memory or changes
    /// language behavior. A long-lived registry that is not growing is scanned
    /// at most every 512 forms, so a program with many live containers does
    /// not pay a full mark/sweep per form. Programs with no registered
    /// containers (the common startup/benchmark path) pay one integer check
    /// per form and do not clear the completed task early.
    func maybeCollectCycles(lastResult: Val, task: VMTask?) {
        cycleFormsSinceCollection += 1
        let count = cycleRegistry.count
        if count == 0 {
            cycleFormsSinceCollection = 0
            return
        }
        let grew = count >= cycleRegistryCountAtLastCollection + 1024
        let dueToGrowth = count >= 2048 && grew
        let dueToTime = cycleFormsSinceCollection >= 512
        guard dueToGrowth || dueToTime else { return }
        cycleFormsSinceCollection = 0
        // Release the completed root task only when a scan is actually about
        // to run; doing it on every form is pure overhead for normal scripts.
        task?.releaseCompletedState()
        _ = collectCycles(extraRoots: [lastResult], currentTask: nil)
    }

    /// Yield-time safe point for long-running services and loops. `exec` has
    /// returned, so every live value is in the task register file or reactor
    /// queues; no C builtin frame is active. Only a registry that grew by at
    /// least 1024 candidates since the last collection triggers a scan, so a
    /// stable service does not pay collector work on every budget yield.
    func maybeCollectAtYield() {
        let count = cycleRegistry.count
        guard count > 0, count >= cycleRegistryCountAtLastCollection + 1024 else { return }
        _ = collectCycles()
    }

    /// End-of-source collection. Runs after the final form so dropped cycles
    /// do not outlive a short script just because the automatic threshold was
    /// not reached.
    func collectCyclesAtExit(lastResult: Val, task: VMTask?) {
        guard cycleRegistry.count > 0 else { return }
        _ = collectCycles(extraRoots: [lastResult], currentTask: task)
    }

    /// Mark from every conservative root. Tasks currently executing are
    /// supplied by the caller; every other live task is registered in the
    /// reactor's ready/parked/disk queues.
    func cycleMarkRoots(extraRoots: [Val], currentTask: VMTask?) -> CycleMarker {
        let marker = CycleMarker()
        for value in globalSlots { marker.visit(value) }
        for (_, macroClosure) in macros { marker.visit(macroClosure) }
        for descriptor in structs { marker.visit(descriptor) }
        if let currentTask { marker.visitTask(currentTask) }
        if let reactor {
            var tasks: [VMTask] = []
            tasks.reserveCapacity(16)
            reactor.cycleRootTasks(into: &tasks)
            for task in tasks { marker.visitTask(task) }
        }
        for value in extraRoots { marker.visit(value) }
        marker.run()
        return marker
    }

    /// Mark/sweep cycle collection. This is a cycle breaker: it only clears
    /// containers that are members of an unreachable cyclic SCC. Ordinary
    /// acyclic objects are left to ARC.
    @discardableResult
    func collectCycles(extraRoots: [Val] = [], currentTask: VMTask? = nil) -> CycleCollectionStats { // scan:allow function-length, complexity mark/sweep/SCC/stats pipeline; phases are explicit and cold-path
        var stats = CycleCollectionStats()
        cycleRegistry.pruneDead()
        stats.registrySize = cycleRegistry.count
        // Raw FFI can hide object references outside the visible graph. Once
        // any escape hatch is used, retaining everything is the only safe
        // answer; the flag is process-lifetime and reported to the caller.
        guard !ffiInUse else {
            stats.abortedUncertain = true
            stats.liveObjects = cycleRegistry.aliveCount
            recordCycleStats(&stats)
            return stats
        }
        guard cycleRegistry.count > 0 else {
            recordCycleStats(&stats)
            return stats
        }

        let marker = cycleMarkRoots(extraRoots: extraRoots, currentTask: currentTask)
        stats.scannedObjects = marker.count
        guard !marker.uncertain else {
            stats.abortedUncertain = true
            stats.registrySize = cycleRegistry.count
            stats.liveObjects = cycleRegistry.aliveCount
            recordCycleStats(&stats)
            return stats
        }

        // Start from unmarked registered candidates, then expand the entire
        // unmarked object graph. Unregistered objects can sit in the middle of
        // a cycle (data/* containers, FnProto constants), so SCC detection
        // must include them even though only registered objects are clearable.
        var unmarked: [ObjectIdentifier: AnyObject] = [:]
        var queue: [AnyObject] = []
        for (id, entry) in cycleRegistry.entries {
            if let object = entry.object, !marker.contains(id) {
                unmarked[id] = object // scan:allow DOD05 identity map indexes the unmarked object graph; cold path
                queue.append(object)
            }
        }
        if unmarked.isEmpty {
            stats.registrySize = cycleRegistry.count
            stats.liveObjects = cycleRegistry.aliveCount
            recordCycleStats(&stats)
            return stats
        }

        var uncertainExpansion = false
        while let object = queue.popLast() {
            var children: [AnyObject] = [] // scan:allow DOD07,DOD18 heterogeneous edge buffer is required by the object graph; collector is cold-path only
            CycleGraph.collectEdges(of: object, into: &children, uncertain: &uncertainExpansion)
            for child in children {
                let childID = ObjectIdentifier(child)
                if marker.contains(childID) { continue }
                if unmarked[childID] == nil {
                    unmarked[childID] = child
                    queue.append(child)
                }
            }
        }
        guard !uncertainExpansion else {
            // A foreign object could not be inspected exhaustively. Retain
            // everything rather than risk clearing a live container.
            unmarked.removeAll(keepingCapacity: false)
            stats.abortedUncertain = true
            stats.unmarkedObjects = 0
            stats.registrySize = cycleRegistry.count
            stats.liveObjects = cycleRegistry.aliveCount
            recordCycleStats(&stats)
            return stats
        }
        stats.unmarkedObjects = unmarked.count

        let ids = Array(unmarked.keys)
        var indexByID: [ObjectIdentifier: Int] = [:]
        indexByID.reserveCapacity(ids.count)
        for (i, id) in ids.enumerated() { indexByID[id] = i }

        var adjacency = [[Int]](repeating: [], count: ids.count)
        for (i, id) in ids.enumerated() {
            guard let object = unmarked[id] else { continue }
            var children: [AnyObject] = []
            CycleGraph.collectEdges(of: object, into: &children, uncertain: &uncertainExpansion)
            var seen: Set<Int> = []
            var row: [Int] = []
            for child in children {
                if let target = indexByID[ObjectIdentifier(child)], seen.insert(target).inserted {
                    row.append(target)
                }
            }
            adjacency[i] = row
        }
        guard !uncertainExpansion else {
            unmarked.removeAll(keepingCapacity: false)
            stats.abortedUncertain = true
            stats.unmarkedObjects = 0
            stats.registrySize = cycleRegistry.count
            stats.liveObjects = cycleRegistry.aliveCount
            recordCycleStats(&stats)
            return stats
        }

        // Only registered objects have clearable storage. An SCC is breakable
        // when it contains a registered object with at least one clearable
        // edge to another member of the same SCC.
        var clearable: [Int: [Int]] = [:]
        for (i, id) in ids.enumerated() where cycleRegistry.contains(id) {
            guard let object = unmarked[id] else { continue }
            var children: [AnyObject] = []
            CycleGraph.collectClearableEdges(of: object, into: &children)
            var seen: Set<Int> = []
            var row: [Int] = []
            for child in children {
                if let target = indexByID[ObjectIdentifier(child)], seen.insert(target).inserted {
                    row.append(target)
                }
            }
            clearable[i] = row
        }

        let scc = cycleStronglyConnectedComponents(adjacency)
        var breakable = [Bool](repeating: false, count: scc.components.count)
        for (componentIndex, component) in scc.components.enumerated() {
            let cyclic: Bool
            if component.count > 1 {
                cyclic = true
            } else {
                let only = component[0]
                cyclic = adjacency[only].contains(only)
            }
            guard cyclic else { continue }

            var hasRegistered = false
            var hasClearableInternalEdge = false
            for node in component {
                let id = ids[node]
                guard cycleRegistry.contains(id) else { continue }
                hasRegistered = true
                guard let row = clearable[node] else { continue }
                for target in row where scc.componentOf[target] == componentIndex {
                    hasClearableInternalEdge = true
                    break
                }
            }
            if hasRegistered && hasClearableInternalEdge {
                breakable[componentIndex] = true
            } else {
                stats.unbreakableCycles += 1
            }
        }

        var clearedIDs: [ObjectIdentifier] = []
        for (componentIndex, component) in scc.components.enumerated() where breakable[componentIndex] {
            stats.cycles += 1
            for node in component {
                let id = ids[node]
                guard let object = unmarked[id], cycleRegistry.contains(id) else { continue }
                stats.bytes += CycleGraph.estimatedBytes(of: object)
                CycleGraph.clearStorage(of: object)
                stats.clearedObjects += 1
                clearedIDs.append(id)
            }
        }

        // Drop the collector's own strong references, then ask the weak
        // registry what actually died. Survivors mean either a missed root or
        // an SCC whose only edges are immutable constant-pool edges; both are
        // reported rather than silently treated as reclaimed.
        unmarked.removeAll(keepingCapacity: false)
        queue.removeAll(keepingCapacity: false)
        for id in clearedIDs where cycleRegistry.object(for: id) != nil {
            stats.retainedObjects += 1
        }

        cycleRegistry.pruneDead()
        stats.registrySize = cycleRegistry.count
        stats.liveObjects = cycleRegistry.aliveCount
        recordCycleStats(&stats)
        return stats
    }

    private func recordCycleStats(_ stats: inout CycleCollectionStats) {
        cycleTotals.collections &+= 1
        cycleTotals.clearedObjects &+= UInt64(stats.clearedObjects)
        cycleTotals.cycles &+= UInt64(stats.cycles)
        cycleTotals.bytes &+= UInt64(stats.bytes)
        stats.totalCollections = cycleTotals.collections
        stats.totalClearedObjects = cycleTotals.clearedObjects
        stats.totalCycles = cycleTotals.cycles
        stats.totalBytes = cycleTotals.bytes
        cycleLastStats = stats
        cycleRegistryCountAtLastCollection = cycleRegistry.count
    }

    /// Map value returned by `gc/collect` and `gc/stats`.
    func gcStatsValue(_ stats: CycleCollectionStats) -> Val {
        let pairs: [(key: Val, value: Val)] = [
            (key: .kw(intern("collected")), value: .u64(UInt64(stats.clearedObjects))),
            (key: .kw(intern("cycles")), value: .u64(UInt64(stats.cycles))),
            (key: .kw(intern("bytes")), value: .u64(UInt64(stats.bytes))),
            (key: .kw(intern("registry")), value: .u64(UInt64(cycleRegistry.count))),
            (key: .kw(intern("live")), value: .u64(UInt64(cycleRegistry.aliveCount))),
            (key: .kw(intern("scanned")), value: .u64(UInt64(stats.scannedObjects))),
            (key: .kw(intern("unmarked")), value: .u64(UInt64(stats.unmarkedObjects))),
            (key: .kw(intern("retained")), value: .u64(UInt64(stats.retainedObjects))),
            (key: .kw(intern("unbreakable")), value: .u64(UInt64(stats.unbreakableCycles))),
            (key: .kw(intern("aborted")), value: .bool(stats.abortedUncertain)),
            (key: .kw(intern("collections")), value: .u64(stats.totalCollections)),
            (key: .kw(intern("total-collected")), value: .u64(stats.totalClearedObjects)),
            (key: .kw(intern("total-cycles")), value: .u64(stats.totalCycles)),
            (key: .kw(intern("total-bytes")), value: .u64(stats.totalBytes))
        ]
        return .obj(MapObj(uniquePairs: pairs))
    }

    /// `--gc-stats` output. Stderr only, so golden stdout and benchmark
    /// checksums are unaffected.
    func printGCStats() {
        let line = "pristine: gc-stats: collections=\(cycleTotals.collections)" +
            " collected=\(cycleTotals.clearedObjects) cycles=\(cycleTotals.cycles)" +
            " bytes=\(cycleTotals.bytes) registry=\(cycleRegistry.count)" +
            " live=\(cycleRegistry.aliveCount) retained=\(cycleLastStats.retainedObjects)" +
            " unbreakable=\(cycleLastStats.unbreakableCycles)" +
            " aborted=\((cycleLastStats.abortedUncertain || ffiInUse) ? 1 : 0)\n"
        gcWriteStderr(line)
    }
}

private func gcWriteStderr(_ text: String) {
    #if canImport(Darwin)
    fputs(text, stderr)
    #else
    text.withCString { _ = write(2, $0, strlen($0)) }
    #endif
}
