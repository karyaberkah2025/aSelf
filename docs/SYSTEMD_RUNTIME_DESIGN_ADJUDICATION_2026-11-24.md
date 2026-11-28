# FRONTIER — Systemd 255 Runtime Design Adjudication

**Date:** 24 November 2026  
**Evidence:** official systemd 255 D-Bus interface documentation plus source inspection. Runtime experiment: NOT_RUN.

## Facts from the systemd 255 API contract

1. GetUnit(name) resolves a unit already loaded in the manager and fails when the name is not loaded.
2. LoadUnit(name) loads a unit from disk if possible and returns the object path. It can therefore be evaluated before starting a not-yet-loaded template instance.
3. StartUnit(name, mode) enqueues an asynchronous start job and returns its job object path. The method reply is not proof that activation completed.
4. systemd documents a race-free job-result sequence: call Subscribe and install the JobRemoved match first, invoke StartUnit, then match the JobRemoved event to the returned job path.
5. The documented JobRemoved results are done, canceled, timeout, failed, dependency and skipped. Only done is successful job execution.
6. Unit objects expose Ref and Unref. Holding a reference keeps the object loaded while referenced; it does not by itself prove invocation properties survive fast exit, manager restart or another activation.

Official sources:
- https://www.freedesktop.org/software/systemd/man/255/org.freedesktop.systemd1.html
- https://www.freedesktop.org/software/systemd/man/255/systemd.unit.html

## Proposed implementation order

### A. Pre-start transaction

1. Verify peer credentials, process start time, boot ID, policy and sealed payload before external side effects.
2. Generate a cryptographically random single-use run ID and controller nonce.
3. Persist an immutable START_INTENT record before contacting systemd. Bind schema/version, monotonic sequence, boot ID, unit, run ID, nonce, backend PID/UID/GID/start time, policy digest and payload digest. Create exclusively; fsync record and parent directory.
4. Load the exact template instance with LoadUnit, pin its object with Ref, and record its object path. Object identity is not a substitute for invocation identity.
5. Subscribe and install sender/unit-filtered JobRemoved before StartUnit. Buffer signals in a bounded queue; overflow is BLOCKED, not silent loss.
6. Call StartUnit, then correlate its exact job path, unit and result. Preserve events received before the method reply.
7. Observe InvocationID, ControlGroup, ActiveState, LoadState, NRestarts and cgroup path/inode through the pinned object. Missing identity after fast exit remains BLOCKED until target systemd behavior is experimentally verified.
8. Persist signed enrollment only after all post-start facts are verified.

### B. Compensation and recovery

- Every failure after a possible StartUnit side effect must use the pinned object and correlated StopUnit; then reconcile unit state, cgroup identity/removal and intent journal. Stop failure or bus loss remains BLOCKED.
- A crash after START_INTENT but before observed start must replay idempotently. Never infer not-started merely because a later GetUnit returns NoSuchUnit.
- Adoption requires a valid durable intent, controller nonce, signed identity, backend process identity and exact pinned cgroup device/inode chain. Otherwise quarantine; do not kill or adopt.
- A controller nonce with missing intent is an integrity/rollback alarm. Quarantine and alert.
- Hash chaining and sequence numbers detect internal edits/reordering but cannot prove the tail was not deleted. Rollback resistance requires an external high-water anchor outside the journal truncation domain.
- Pin the systemd unique D-Bus owner across each transaction. If it changes, discard the old proof and mark BLOCKED; reconnect must establish a new complete transaction.

## Mandatory experiments

| Case | Required observation |
|---|---|
| Unit not loaded | LoadUnit returns exact template-instance object before start |
| Normal start | early Subscribe + StartUnit + exact JobRemoved(done) |
| Fast exit | Determine which properties remain readable while Unit.Ref is held |
| CollectMode=inactive | Compare object/property retention after fast exit |
| CollectMode=inactive-or-failed | Measure effects on retained properties and result metadata |
| systemd owner restart | Owner change causes BLOCKED |
| Method reply lost | Reconcile with durable intent; no false not-started verdict |
| Crash after start before enrollment | Intent enables attribution; stop only if controller ownership is proved |
| Unit name ABA | Single-use lease and cgroup identity reject subsequent invocation |

The unresolved question is not whether LoadUnit and Ref exist; systemd 255 documents both. It is whether a pinned object plus job correlation yields stable, sufficient run identity after a service fast-exits. This remains an empirical question for an isolated VM.

## Current implementation status

Committed UnitPin work covers a stop-job flow only. It does not yet implement LoadUnit, pre-start Ref, StartUnit or durable START_INTENT in the active TCB controller. This document is a design contract, not an implementation claim.
