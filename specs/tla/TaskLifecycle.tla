---------------------------- MODULE TaskLifecycle ----------------------------
(**
 * Bounded TLA+ model of the reactor's task lifecycle and active-task
 * accounting.
 *
 * This is the design contract for N10 (thread contract). It abstracts the
 * ready queue as a set because only safety is checked; FIFO order and
 * fairness are out of scope. The model captures the operations that actually
 * change ownership:
 *
 *   Create   - root task or spawn child: new -> ready, active + 1
 *   Start    - reactor pops a ready task: ready -> running
 *   Yield    - budget yield: running -> ready (enqueueReady)
 *   Park     - I/O wait: running -> parked (no ready entry)
 *   Wake     - I/O completion: parked -> ready
 *   Finish   - VMStatus.done: running -> done, active - 1
 *   Fail     - VMStatus.err: running -> failed, active - 1
 *
 * Invariants: at most one running task, active equals ready + running +
 * parked, a task is in exactly one location, terminal tasks are never queued,
 * and active never goes negative.
 *
 * Non-claims: this is not a refinement proof of VMTask/Reactor. It does not
 * model registers, cancellation tokens, memory ordering, fd reuse, or
 * liveness. Swift TSAN stress and the reactor ownership models cover the
 * implementation side.
 *)

EXTENDS Naturals, FiniteSets

CONSTANTS Tasks

ASSUME Tasks # {}

New      == "new"
Ready    == "ready"
Running  == "running"
Parked   == "parked"
Done     == "done"
Failed   == "failed"
NoTask   == "none"

Terminal == {Done, Failed}

VARIABLES
    status,   \* task -> new/ready/running/parked/done/failed
    ready,    \* set of tasks in the ready queue
    parked,   \* set of tasks waiting on I/O
    running,  \* the single executing task, or NoTask
    active    \* outstanding non-terminal tasks

vars == <<status, ready, parked, running, active>>

Init ==
    /\ status = [t \in Tasks |-> New]
    /\ ready = {}
    /\ parked = {}
    /\ running = NoTask
    /\ active = 0

\* ---------------------------------------------------------------------------
\* Actions
\* ---------------------------------------------------------------------------

Create(t) ==
    /\ status[t] = New
    /\ status' = [status EXCEPT ![t] = Ready]
    /\ ready' = ready \cup {t}
    /\ active' = active + 1
    /\ UNCHANGED <<parked, running>>

Start(t) ==
    /\ status[t] = Ready
    /\ t \in ready
    /\ running = NoTask
    /\ status' = [status EXCEPT ![t] = Running]
    /\ ready' = ready \ {t}
    /\ running' = t
    /\ UNCHANGED <<parked, active>>

Yield(t) ==
    /\ status[t] = Running
    /\ running = t
    /\ status' = [status EXCEPT ![t] = Ready]
    /\ ready' = ready \cup {t}
    /\ running' = NoTask
    /\ UNCHANGED <<parked, active>>

Park(t) ==
    /\ status[t] = Running
    /\ running = t
    /\ status' = [status EXCEPT ![t] = Parked]
    /\ parked' = parked \cup {t}
    /\ running' = NoTask
    /\ UNCHANGED <<ready, active>>

Wake(t) ==
    /\ status[t] = Parked
    /\ t \in parked
    /\ status' = [status EXCEPT ![t] = Ready]
    /\ parked' = parked \ {t}
    /\ ready' = ready \cup {t}
    /\ UNCHANGED <<running, active>>

Finish(t) ==
    /\ status[t] = Running
    /\ running = t
    /\ status' = [status EXCEPT ![t] = Done]
    /\ running' = NoTask
    /\ active' = active - 1
    /\ UNCHANGED <<ready, parked>>

Fail(t) ==
    /\ status[t] = Running
    /\ running = t
    /\ status' = [status EXCEPT ![t] = Failed]
    /\ running' = NoTask
    /\ active' = active - 1
    /\ UNCHANGED <<ready, parked>>

Next ==
    \/ \E t \in Tasks: Create(t)
    \/ \E t \in Tasks: Start(t)
    \/ \E t \in Tasks: Yield(t)
    \/ \E t \in Tasks: Park(t)
    \/ \E t \in Tasks: Wake(t)
    \/ \E t \in Tasks: Finish(t)
    \/ \E t \in Tasks: Fail(t)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ status \in [Tasks -> {New, Ready, Running, Parked, Done, Failed}]
    /\ ready \subseteq Tasks
    /\ parked \subseteq Tasks
    /\ running \in Tasks \cup {NoTask}
    /\ active \in 0..Cardinality(Tasks)

ActiveCount ==
    active = Cardinality({t \in Tasks: status[t] \in {Ready, Running, Parked}})

SingleRunner ==
    /\ (running = NoTask) <=> ~(\E t \in Tasks: status[t] = Running)
    /\ running # NoTask => status[running] = Running

ReadyConsistent ==
    \A t \in Tasks: (status[t] = Ready) <=> (t \in ready)

ParkedConsistent ==
    \A t \in Tasks: (status[t] = Parked) <=> (t \in parked)

RunningConsistent ==
    \A t \in Tasks: (status[t] = Running) <=> (running = t)

TerminalNotQueued ==
    \A t \in Tasks:
        status[t] \in Terminal => t \notin ready /\ t \notin parked

LocationUnique ==
    ready \cap parked = {}

NoNegativeActive ==
    active >= 0

ActiveNeverExceedsTasks ==
    active <= Cardinality(Tasks)

=============================================================================
