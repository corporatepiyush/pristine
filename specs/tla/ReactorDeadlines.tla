---------------------------- MODULE ReactorDeadlines ----------------------------
(**
 * Bounded TLA+ model of the PRISTINE reactor's deadline and cancellation
 * semantics for *plain* (non-TLS) socket waiters and sleep timers.
 *
 * This model is the design contract for the C5a slice:
 *
 *   - a task parks exactly once on a socket read/write/connect waiter or on a
 *     sleep timer;
 *   - a parked socket waiter may complete because of readiness, its deadline,
 *     or an explicit stream close;
 *   - a deadline only fires when the logical clock has reached it;
 *   - a timed-out or closed socket waiter closes its stream exactly once;
 *   - a task is completed at most once, and a completed task owns no waiter
 *     and no timer.
 *
 * The model is deliberately small: Tasks = {t1,t2}, Fds = {f1,f2},
 * MaxTime = 3 in ReactorDeadlines.cfg. TLC exhausts the reachable graph.
 *
 * Scope: this is a protocol model, not a refinement proof of the Swift code.
 * It does not model kqueue/epoll, fd reuse, memory ordering, or the TLS
 * handshake state machine. Those are covered by the implementation tests,
 * TSAN, and the separate ReactorOwnership model.
 *)

EXTENDS Naturals

CONSTANTS Tasks, Fds, MaxTime

ASSUME Tasks # {}
ASSUME Fds # {}
ASSUME MaxTime > 0

None     == "none"
Parked   == "parked"
Ready    == "ready"
Done     == "done"

NoFd     == "none"
Open     == "open"
Closed   == "closed"

VARIABLES
    now,          \* logical monotonic clock, 0..MaxTime
    waiter,       \* task -> none | parked | ready | done
    location,     \* task -> none | "fd" | "timer"
    deadline,     \* task -> 0..MaxTime; 0 means no deadline
    fdOf,         \* task -> Fds \cup {NoFd}; retained after completion
    fdState,      \* fd -> open | closed
    closeCount,   \* fd -> 0..1
    result,       \* task -> none | "ok" | "timeout" | "closed"
    resultAt,     \* task -> 0..MaxTime; logical time of completion
    completions   \* task -> 0..1

vars == <<now, waiter, location, deadline, fdOf, fdState, closeCount,
          result, resultAt, completions>>

Init ==
    /\ now = 0
    /\ waiter = [t \in Tasks |-> None]
    /\ location = [t \in Tasks |-> None]
    /\ deadline = [t \in Tasks |-> 0]
    /\ fdOf = [t \in Tasks |-> NoFd]
    /\ fdState = [f \in Fds |-> Open]
    /\ closeCount = [f \in Fds |-> 0]
    /\ result = [t \in Tasks |-> None]
    /\ resultAt = [t \in Tasks |-> 0]
    /\ completions = [t \in Tasks |-> 0]

\* A socket fd is busy exactly while a parked socket waiter owns it.
FdBusy(f) ==
    \E t \in Tasks: waiter[t] = Parked /\ location[t] = "fd" /\ fdOf[t] = f

\* ---------------------------------------------------------------------------
\* Actions
\* ---------------------------------------------------------------------------

ParkFd(t, f, d) ==
    /\ waiter[t] = None
    /\ fdState[f] = Open
    /\ ~FdBusy(f)
    /\ d \in 1..MaxTime
    /\ waiter'      = [waiter EXCEPT ![t] = Parked]
    /\ location'    = [location EXCEPT ![t] = "fd"]
    /\ deadline'    = [deadline EXCEPT ![t] = d]
    /\ fdOf'        = [fdOf EXCEPT ![t] = f]
    /\ result'      = [result EXCEPT ![t] = None]
    /\ resultAt'    = [resultAt EXCEPT ![t] = 0]
    /\ UNCHANGED <<now, fdState, closeCount, completions>>

ParkTimer(t, d) ==
    /\ waiter[t] = None
    /\ d \in 1..MaxTime
    /\ waiter'      = [waiter EXCEPT ![t] = Parked]
    /\ location'    = [location EXCEPT ![t] = "timer"]
    /\ deadline'    = [deadline EXCEPT ![t] = d]
    /\ fdOf'        = [fdOf EXCEPT ![t] = NoFd]
    /\ result'      = [result EXCEPT ![t] = None]
    /\ resultAt'    = [resultAt EXCEPT ![t] = 0]
    /\ UNCHANGED <<now, fdState, closeCount, completions>>

Tick ==
    /\ now < MaxTime
    /\ now' = now + 1
    /\ UNCHANGED <<waiter, location, deadline, fdOf, fdState, closeCount,
                   result, resultAt, completions>>

\* I/O readiness wins over the deadline when both are enabled.
IoReady(t) ==
    /\ waiter[t] = Parked
    /\ waiter'   = [waiter EXCEPT ![t] = Ready]
    /\ location' = [location EXCEPT ![t] = None]
    /\ result'   = [result EXCEPT ![t] = "ok"]
    /\ resultAt' = [resultAt EXCEPT ![t] = now]
    /\ UNCHANGED <<now, deadline, fdOf, fdState, closeCount, completions>>

Timeout(t) ==
    /\ waiter[t] = Parked
    /\ deadline[t] > 0
    /\ now >= deadline[t]
    /\ waiter'   = [waiter EXCEPT ![t] = Ready]
    /\ location' = [location EXCEPT ![t] = None]
    /\ result'   = [result EXCEPT ![t] = "timeout"]
    /\ resultAt' = [resultAt EXCEPT ![t] = now]
    /\ fdState'  = IF location[t] = "fd"
                    THEN [fdState EXCEPT ![fdOf[t]] = Closed]
                    ELSE fdState
    /\ closeCount' = IF location[t] = "fd" /\ fdState[fdOf[t]] = Open
                       THEN [closeCount EXCEPT ![fdOf[t]] = closeCount[fdOf[t]] + 1]
                       ELSE closeCount
    /\ UNCHANGED <<now, deadline, fdOf, completions>>

\* Explicit stream close while a socket waiter is parked. Sleep timers are not
\* cancellable through a stream, so this action is fd-only.
CancelStream(t) ==
    /\ waiter[t] = Parked
    /\ location[t] = "fd"
    /\ waiter'   = [waiter EXCEPT ![t] = Ready]
    /\ location' = [location EXCEPT ![t] = None]
    /\ result'   = [result EXCEPT ![t] = "closed"]
    /\ resultAt' = [resultAt EXCEPT ![t] = now]
    /\ fdState'  = IF fdState[fdOf[t]] = Open
                    THEN [fdState EXCEPT ![fdOf[t]] = Closed]
                    ELSE fdState
    /\ closeCount' = IF fdState[fdOf[t]] = Open
                       THEN [closeCount EXCEPT ![fdOf[t]] = closeCount[fdOf[t]] + 1]
                       ELSE closeCount
    /\ UNCHANGED <<now, deadline, fdOf, completions>>

\* Closing an idle stream (no parked waiter). This keeps fd lifecycle total.
CloseIdle(f) ==
    /\ fdState[f] = Open
    /\ ~FdBusy(f)
    /\ fdState' = [fdState EXCEPT ![f] = Closed]
    /\ closeCount' = [closeCount EXCEPT ![f] = closeCount[f] + 1]
    /\ UNCHANGED <<now, waiter, location, deadline, fdOf, result, resultAt,
                   completions>>

Complete(t) ==
    /\ waiter[t] = Ready
    /\ waiter'      = [waiter EXCEPT ![t] = Done]
    /\ completions' = [completions EXCEPT ![t] = completions[t] + 1]
    /\ UNCHANGED <<now, location, deadline, fdOf, fdState, closeCount,
                   result, resultAt>>

Next ==
    \/ \E t \in Tasks, f \in Fds, d \in 1..MaxTime: ParkFd(t, f, d)
    \/ \E t \in Tasks, d \in 1..MaxTime: ParkTimer(t, d)
    \/ Tick
    \/ \E t \in Tasks: IoReady(t)
    \/ \E t \in Tasks: Timeout(t)
    \/ \E t \in Tasks: CancelStream(t)
    \/ \E f \in Fds: CloseIdle(f)
    \/ \E t \in Tasks: Complete(t)

Spec == Init /\ [][Next]_vars

\* ---------------------------------------------------------------------------
\* Invariants
\* ---------------------------------------------------------------------------

TypeOK ==
    /\ now \in 0..MaxTime
    /\ waiter \in [Tasks -> {None, Parked, Ready, Done}]
    /\ location \in [Tasks -> {None, "fd", "timer"}]
    /\ deadline \in [Tasks -> 0..MaxTime]
    /\ fdOf \in [Tasks -> Fds \cup {NoFd}]
    /\ fdState \in [Fds -> {Open, Closed}]
    /\ closeCount \in [Fds -> 0..1]
    /\ result \in [Tasks -> {None, "ok", "timeout", "closed"}]
    /\ resultAt \in [Tasks -> 0..MaxTime]
    /\ completions \in [Tasks -> 0..1]

ParkedWellFormed ==
    \A t \in Tasks:
        waiter[t] = Parked =>
            /\ location[t] # None
            /\ (location[t] = "fd" => fdOf[t] # NoFd)
            /\ (location[t] = "timer" => fdOf[t] = NoFd)
            /\ deadline[t] > 0

ReadyWellFormed ==
    \A t \in Tasks:
        waiter[t] = Ready =>
            /\ location[t] = None
            /\ result[t] # None

DoneWellFormed ==
    \A t \in Tasks:
        waiter[t] = Done =>
            /\ location[t] = None
            /\ result[t] # None
            /\ completions[t] = 1

AtMostOneCompletion ==
    \A t \in Tasks: completions[t] <= 1

NoDoubleClose ==
    \A f \in Fds: closeCount[f] <= 1

TimeoutHonorsDeadline ==
    \A t \in Tasks:
        result[t] = "timeout" =>
            /\ deadline[t] > 0
            /\ resultAt[t] >= deadline[t]

TimedOutFdIsClosed ==
    \A t \in Tasks:
        result[t] = "timeout" /\ fdOf[t] # NoFd =>
            fdState[fdOf[t]] = Closed

ClosedFdIsClosed ==
    \A t \in Tasks:
        result[t] = "closed" =>
            /\ fdOf[t] # NoFd
            /\ fdState[fdOf[t]] = Closed

ParkedFdUnique ==
    \A t, u \in Tasks:
        t # u /\ waiter[t] = Parked /\ location[t] = "fd"
              /\ waiter[u] = Parked /\ location[u] = "fd" =>
            fdOf[t] # fdOf[u]

NoTimerAfterDone ==
    \A t \in Tasks:
        waiter[t] = Done => location[t] = None

NoResultWithoutCompletion ==
    \A t \in Tasks:
        result[t] # None => waiter[t] \in {Ready, Done}

NoCompletionWithoutResult ==
    \A t \in Tasks:
        completions[t] = 1 => result[t] # None

=============================================================================
