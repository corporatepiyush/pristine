---------------------------- MODULE ReactorOwnership ----------------------------
(**
 * A small, bounded TLA+ model of the PRISTINE reactor's disk-worker queue and
 * accepted-fd ownership handoff.
 *
 * Scope and the mapping to Swift (Sources/PristineCore/PristineCore.swift) are
 * documented in docs/TLA.md.  This module models *design invariants*; it does
 * not model the Swift implementation itself.
 *
 * Model summary
 * -------------
 *  - One reactor thread, a bounded set of disk work items, N workers
 *    (N = 2 in ReactorOwnership.cfg; the Swift code uses 4), a request queue
 *    and a done queue.
 *  - The disk mutex is an explicit ownership token (lockHolder).  Workers
 *    acquire it only to pop a work item or to post a completion; they release
 *    it before pread/pwrite.  The reactor acquires it only to enqueue work or
 *    to drain the done queue.
 *  - A condvar wait is modelled as a worker in state "waiting"; it may wake
 *    spuriously at any time, exactly as pthread_cond_wait is permitted to do.
 *    Safety must not depend on signal delivery order.
 *  - Each accepted fd moves through: listen -> accepted -> stream -> closed,
 *    or listen -> accepted -> closed on the TLS wrap error path.  Each fd is
 *    accepted at most once and closed at most once.
 *  - The reactor runs at most one ready task at a time and never holds the
 *    disk lock while a ready task runs.
 *
 * The model is deliberately bounded so TLC can exhaust it; the configuration
 * file fixes Workers = {w1, w2}, Items = {i1, i2, i3}, Fds = {f1, f2}.
 *)

EXTENDS Naturals, Sequences

CONSTANTS Workers, Items, Fds

ASSUME Workers # {}
ASSUME Items # {}
ASSUME Fds # {}

NoThread == "none"
NoItem   == "none"

WorkerStates  == {"idle", "scanning", "waiting", "running", "posting", "postingLocked"}
ReactorStates == {"idle", "enqueueLocked", "drainLocked", "draining"}
ItemStates    == {"new", "pending", "processing", "done"}
FdStates      == {"listen", "accepted", "stream", "closed"}

VARIABLES
    lockHolder,     \* mutex owner: NoThread, "reactor", or a worker
    reactorPc,      \* reactor loop phase
    diskReq,        \* request queue (ordered, abstracted FIFO)
    diskDone,       \* completion queue
    drained,        \* completions removed from diskDone, awaiting completion handling
    workerState,    \* worker -> phase
    current,        \* worker -> work item it owns, or NoItem
    itemStatus,     \* item -> new/pending/processing/done
    readyQueue,     \* tasks made runnable on the reactor
    runningTask,    \* the single task currently executing (or NoItem)
    fdState,        \* accepted fd -> owner state
    acceptCount,    \* accepted fd -> number of successful accept() calls
    closeCount      \* accepted fd -> number of close operations

vars == <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState, current,
          itemStatus, readyQueue, runningTask, fdState, acceptCount, closeCount>>

\* ---------------------------------------------------------------------------
\* Initial state
\* ---------------------------------------------------------------------------

Init ==
    /\ lockHolder = NoThread
    /\ reactorPc = "idle"
    /\ diskReq = <<>>
    /\ diskDone = <<>>
    /\ drained = <<>>
    /\ workerState = [w \in Workers |-> "idle"]
    /\ current = [w \in Workers |-> NoItem]
    /\ itemStatus = [i \in Items |-> "new"]
    /\ readyQueue = <<>>
    /\ runningTask = NoItem
    /\ fdState = [f \in Fds |-> "listen"]
    /\ acceptCount = [f \in Fds |-> 0]
    /\ closeCount = [f \in Fds |-> 0]

\* ---------------------------------------------------------------------------
\* Derived views
\* ---------------------------------------------------------------------------

Range(s) == { s[k] : k \in 1..Len(s) }

OwnedByWorker(i) == \E w \in Workers: current[w] = i

NoDuplicates(s) == \A a, b \in 1..Len(s): a # b => s[a] # s[b]

\* ---------------------------------------------------------------------------
\* Reactor: enqueue disk work
\* Models enqueueDiskWork: acquire diskLock, append, signal condvar, unlock.
\* The condvar signal is not a separate action because waiting workers may wake
\* spontaneously; correctness must not depend on which waiter is signalled.
\* ---------------------------------------------------------------------------

RBeginEnqueue ==
    /\ reactorPc = "idle"
    /\ runningTask = NoItem
    /\ lockHolder = NoThread
    /\ (\E i \in Items: itemStatus[i] = "new")
    /\ lockHolder' = "reactor"
    /\ reactorPc' = "enqueueLocked"
    /\ UNCHANGED <<diskReq, diskDone, drained, workerState, current, itemStatus,
                    readyQueue, runningTask, fdState, acceptCount, closeCount>>

REnqueue(i) ==
    /\ reactorPc = "enqueueLocked"
    /\ lockHolder = "reactor"
    /\ itemStatus[i] = "new"
    /\ diskReq' = Append(diskReq, i)
    /\ itemStatus' = [itemStatus EXCEPT ![i] = "pending"]
    /\ lockHolder' = NoThread
    /\ reactorPc' = "idle"
    /\ UNCHANGED <<diskDone, drained, workerState, current, readyQueue, runningTask,
                    fdState, acceptCount, closeCount>>

\* ---------------------------------------------------------------------------
\* Reactor: drain the done queue and make completed tasks ready
\* Models drainDiskCompletions: copy the queue under lock, release, then handle
\* each item outside the lock and enqueueReady(task).
\* ---------------------------------------------------------------------------

RBeginDrain ==
    /\ reactorPc = "idle"
    /\ runningTask = NoItem
    /\ lockHolder = NoThread
    /\ Len(diskDone) > 0
    /\ lockHolder' = "reactor"
    /\ reactorPc' = "drainLocked"
    /\ UNCHANGED <<diskReq, diskDone, drained, workerState, current, itemStatus,
                    readyQueue, runningTask, fdState, acceptCount, closeCount>>

RDrainTake ==
    /\ reactorPc = "drainLocked"
    /\ lockHolder = "reactor"
    /\ Len(diskDone) > 0
    /\ drained' = diskDone
    /\ diskDone' = <<>>
    /\ lockHolder' = NoThread
    /\ reactorPc' = "draining"
    /\ UNCHANGED <<diskReq, workerState, current, itemStatus, readyQueue, runningTask,
                    fdState, acceptCount, closeCount>>

RComplete ==
    /\ reactorPc = "draining"
    /\ lockHolder = NoThread
    /\ Len(drained) > 0
    /\ LET i == Head(drained)
      IN /\ drained' = Tail(drained)
         /\ itemStatus' = [itemStatus EXCEPT ![i] = "done"]
         /\ readyQueue' = Append(readyQueue, i)
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, workerState, current,
                    runningTask, fdState, acceptCount, closeCount>>

RDrainEnd ==
    /\ reactorPc = "draining"
    /\ Len(drained) = 0
    /\ reactorPc' = "idle"
    /\ UNCHANGED <<lockHolder, diskReq, diskDone, drained, workerState, current,
                    itemStatus, readyQueue, runningTask, fdState, acceptCount,
                    closeCount>>

\* ---------------------------------------------------------------------------
\* Reactor: single-owner ready-task loop
\* Models run(): popReady(), exec exactly one task, then repeat.  There is one
\* reactor thread, so at most one task runs.
\* ---------------------------------------------------------------------------

RRun ==
    /\ reactorPc = "idle"
    /\ runningTask = NoItem
    /\ Len(readyQueue) > 0
    /\ runningTask' = Head(readyQueue)
    /\ readyQueue' = Tail(readyQueue)
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState,
                    current, itemStatus, fdState, acceptCount, closeCount>>

RFinish ==
    /\ runningTask # NoItem
    /\ runningTask' = NoItem
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState,
                    current, itemStatus, readyQueue, fdState, acceptCount, closeCount>>

\* ---------------------------------------------------------------------------
\* Disk workers
\* Models diskWorkerLoop: lock, cond-wait while empty, pop one item, unlock,
\* pread/pwrite (lock NOT held), lock, append to done queue, unlock, wakeOS.
\* ---------------------------------------------------------------------------

WBeginScan(w) ==
    /\ workerState[w] = "idle"
    /\ lockHolder = NoThread
    /\ lockHolder' = w
    /\ workerState' = [workerState EXCEPT ![w] = "scanning"]
    /\ UNCHANGED <<reactorPc, diskReq, diskDone, drained, current, itemStatus,
                    readyQueue, runningTask, fdState, acceptCount, closeCount>>

WPop(w) ==
    /\ workerState[w] = "scanning"
    /\ lockHolder = w
    /\ Len(diskReq) > 0
    /\ LET i == Head(diskReq)
      IN /\ diskReq' = Tail(diskReq)
         /\ current' = [current EXCEPT ![w] = i]
         /\ itemStatus' = [itemStatus EXCEPT ![i] = "processing"]
    /\ lockHolder' = NoThread
    /\ workerState' = [workerState EXCEPT ![w] = "running"]
    /\ UNCHANGED <<reactorPc, diskDone, drained, readyQueue, runningTask, fdState,
                    acceptCount, closeCount>>

WWaits(w) ==
    /\ workerState[w] = "scanning"
    /\ lockHolder = w
    /\ Len(diskReq) = 0
    /\ lockHolder' = NoThread
    /\ workerState' = [workerState EXCEPT ![w] = "waiting"]
    /\ UNCHANGED <<reactorPc, diskReq, diskDone, drained, current, itemStatus,
                    readyQueue, runningTask, fdState, acceptCount, closeCount>>

WWake(w) ==
    \* pthread_cond_wait may return spuriously; the loop re-checks the queue.
    /\ workerState[w] = "waiting"
    /\ workerState' = [workerState EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, current,
                    itemStatus, readyQueue, runningTask, fdState, acceptCount,
                    closeCount>>

WDisk(w) ==
    \* The blocking disk operation runs after the worker released the lock.
    /\ workerState[w] = "running"
    /\ lockHolder # w
    /\ workerState' = [workerState EXCEPT ![w] = "posting"]
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, current,
                    itemStatus, readyQueue, runningTask, fdState, acceptCount,
                    closeCount>>

WBeginPost(w) ==
    /\ workerState[w] = "posting"
    /\ lockHolder = NoThread
    /\ lockHolder' = w
    /\ workerState' = [workerState EXCEPT ![w] = "postingLocked"]
    /\ UNCHANGED <<reactorPc, diskReq, diskDone, drained, current, itemStatus,
                    readyQueue, runningTask, fdState, acceptCount, closeCount>>

WPostDone(w) ==
    /\ workerState[w] = "postingLocked"
    /\ lockHolder = w
    /\ current[w] # NoItem
    /\ LET i == current[w]
      IN /\ diskDone' = Append(diskDone, i)
         /\ current' = [current EXCEPT ![w] = NoItem]
    /\ lockHolder' = NoThread
    /\ workerState' = [workerState EXCEPT ![w] = "idle"]
    /\ UNCHANGED <<reactorPc, diskReq, drained, itemStatus, readyQueue, runningTask,
                    fdState, acceptCount, closeCount>>

\* ---------------------------------------------------------------------------
\* Accepted-fd ownership handoff
\* Models completePending(.accept) / net/accept and StreamObj.closeSafely:
\*   listen    : connection is in the kernel accept backlog (fd not yet returned)
\*   accepted  : accept() returned cfd; reactor local, StreamObj(cfd) constructed
\*   stream    : cfd is owned by a StreamObj and handed to the VM (or is parked
\*               in a TLS handshake PendingIo that owns the stream)
\*   closed    : closeSafely ran exactly once
\* TLS wrap failure (tlsWrapAccepted == nil) moves accepted -> closed directly.
\* closeSafely is idempotent in Swift (the `closed` guard); the model represents
\* that by allowing the first close only, so a duplicate close is a no-op and
\* not a separate transition.
\* ---------------------------------------------------------------------------

AcceptFd(f) ==
    /\ fdState[f] = "listen"
    /\ fdState' = [fdState EXCEPT ![f] = "accepted"]
    /\ acceptCount' = [acceptCount EXCEPT ![f] = @ + 1]
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState,
                    current, itemStatus, readyQueue, runningTask, closeCount>>

TlsWrapOk(f) ==
    /\ fdState[f] = "accepted"
    /\ fdState' = [fdState EXCEPT ![f] = "stream"]
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState,
                    current, itemStatus, readyQueue, runningTask, acceptCount,
                    closeCount>>

TlsWrapFail(f) ==
    /\ fdState[f] = "accepted"
    /\ fdState' = [fdState EXCEPT ![f] = "closed"]
    /\ closeCount' = [closeCount EXCEPT ![f] = @ + 1]
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState,
                    current, itemStatus, readyQueue, runningTask, acceptCount>>

StreamClose(f) ==
    /\ fdState[f] = "stream"
    /\ fdState' = [fdState EXCEPT ![f] = "closed"]
    /\ closeCount' = [closeCount EXCEPT ![f] = @ + 1]
    /\ UNCHANGED <<lockHolder, reactorPc, diskReq, diskDone, drained, workerState,
                    current, itemStatus, readyQueue, runningTask, acceptCount>>

\* ---------------------------------------------------------------------------
\* Next-state relation
\* ---------------------------------------------------------------------------

Next ==
    \/ RBeginEnqueue
    \/ (\E i \in Items: REnqueue(i))
    \/ RBeginDrain
    \/ RDrainTake
    \/ RComplete
    \/ RDrainEnd
    \/ RRun
    \/ RFinish
    \/ (\E w \in Workers:
        \/ WBeginScan(w)
        \/ WPop(w)
        \/ WWaits(w)
        \/ WWake(w)
        \/ WDisk(w)
        \/ WBeginPost(w)
        \/ WPostDone(w))
    \/ (\E f \in Fds:
        \/ AcceptFd(f)
        \/ TlsWrapOk(f)
        \/ TlsWrapFail(f)
        \/ StreamClose(f))

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ lockHolder \in ({NoThread, "reactor"} \cup Workers)
    /\ reactorPc \in ReactorStates
    /\ diskReq \in Seq(Items)
    /\ diskDone \in Seq(Items)
    /\ drained \in Seq(Items)
    /\ \A w \in Workers: workerState[w] \in WorkerStates
    /\ \A w \in Workers: current[w] \in (Items \cup {NoItem})
    /\ \A i \in Items: itemStatus[i] \in ItemStates
    /\ readyQueue \in Seq(Items)
    /\ runningTask \in (Items \cup {NoItem})
    /\ \A f \in Fds: fdState[f] \in FdStates
    /\ \A f \in Fds: acceptCount[f] \in 0..1
    /\ \A f \in Fds: closeCount[f] \in 0..1

\* Every work item occupies exactly one lifecycle position: not-yet-enqueued,
\* queued, owned by a worker / in the done pipeline, or completed.
QueueAccounting ==
    /\ NoDuplicates(diskReq)
    /\ NoDuplicates(diskDone)
    /\ NoDuplicates(drained)
    /\ \A i \in Items:
        LET inReq     == i \in Range(diskReq)
            inDone    == i \in Range(diskDone)
            inDrained == i \in Range(drained)
            inWorker  == OwnedByWorker(i)
        IN /\ (itemStatus[i] = "pending")    <=> inReq
           /\ (itemStatus[i] = "processing") <=> (inWorker \/ inDone \/ inDrained)
           /\ (itemStatus[i] = "new")        => ~(inReq \/ inDone \/ inDrained \/ inWorker)
           /\ (itemStatus[i] = "done")       => ~(inReq \/ inDone \/ inDrained \/ inWorker)
           /\ inWorker => itemStatus[i] = "processing"

\* Queue items are exactly the pending items; done-queue/drained items are
\* still "processing" until the reactor completes them.
QueuedItemsArePending ==
    \A i \in Range(diskReq): itemStatus[i] = "pending"

WorkerConsistency ==
    /\ \A w \in Workers:
        /\ (workerState[w] = "running")       => current[w] # NoItem
        /\ (workerState[w] = "posting")       => current[w] # NoItem
        /\ (workerState[w] = "postingLocked") => current[w] # NoItem
        /\ (workerState[w] = "scanning")      => current[w] = NoItem
        /\ (workerState[w] = "waiting")       => current[w] = NoItem
        /\ (workerState[w] = "idle")          => current[w] = NoItem

NoTwoWorkersOwnSameItem ==
    \A w1, w2 \in Workers:
        w1 # w2 /\ current[w1] # NoItem => current[w1] # current[w2]

\* A mutex holder is always inside a queue critical section, never inside a
\* disk operation or interpreter execution.
LockHeldOnlyInCriticalSection ==
    /\ (lockHolder = "reactor") => reactorPc \in {"enqueueLocked", "drainLocked"}
    /\ \A w \in Workers:
        (lockHolder = w) => workerState[w] \in {"scanning", "postingLocked"}

NoDiskIoUnderLock ==
    \A w \in Workers:
        workerState[w] \in {"running", "posting"} => lockHolder # w

\* The reactor thread may run a task while a worker holds the disk lock, but the
\* reactor itself never holds the disk lock while executing a ready task.
NoInterpreterUnderLock ==
    runningTask # NoItem => lockHolder # "reactor"

SingleReadyOwner ==
    /\ NoDuplicates(readyQueue)
    /\ (runningTask # NoItem) => runningTask \notin Range(readyQueue)

\* The fd state machine is total: every fd has exactly one owner state.  The
\* transition system is the proof that an fd is never in two places at once.
FdSingleOwner ==
    \A f \in Fds: fdState[f] \in FdStates

FdOwnership ==
    \A f \in Fds:
        /\ (fdState[f] = "listen")   => (acceptCount[f] = 0 /\ closeCount[f] = 0)
        /\ (fdState[f] = "accepted") => (acceptCount[f] = 1 /\ closeCount[f] = 0)
        /\ (fdState[f] = "stream")   => (acceptCount[f] = 1 /\ closeCount[f] = 0)
        /\ (fdState[f] = "closed")   => (acceptCount[f] = 1 /\ closeCount[f] = 1)

\* No descriptor can leave the ownership state machine without exactly one
\* close, and no fd can be accepted twice.
NoFdLeak ==
    \A f \in Fds:
        /\ (fdState[f] = "closed") => closeCount[f] = 1
        /\ (fdState[f] \in {"accepted", "stream"}) => acceptCount[f] = 1

NoDoubleClose ==
    \A f \in Fds: closeCount[f] <= 1

AcceptHandoffExactlyOnce ==
    \A f \in Fds:
        /\ acceptCount[f] <= 1
        /\ (acceptCount[f] = 1) <=> (fdState[f] \in {"accepted", "stream", "closed"})

\* During any drain, an item waiting in drained or doneQueue was produced by
\* exactly one worker; this is implied by QueueAccounting + NoTwoWorkers... and
\* is restated here as the completion-queue analogue of the worker invariant.
NoDuplicateCompletions ==
    /\ NoDuplicates(diskDone)
    /\ NoDuplicates(drained)
    /\ Range(diskDone) \cap Range(drained) = {}

===============================================================================
