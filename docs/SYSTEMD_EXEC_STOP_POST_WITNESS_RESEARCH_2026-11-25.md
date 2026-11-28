# FRONTIER — systemd 255 ExecStopPost Witness Feasibility Study

Date: 25 November 2026  
Target: `karyaberkah2025/aSelf`, branch `integration/source-reconciliation-2026-11-23`  
Research status: `DESIGN CANDIDATE / NOT IMPLEMENTED / NOT QUALIFIED`  
Actions/runtime: no GitHub Actions and no systemd VM experiment were run.

## 1. Problem

There is a failure window in the current Stop WAL:

1. The controller has appended the exact `STOP_JOB_DONE` event.
2. The TCB process crashes before it appends `POST_STOP_PROPERTIES`.
3. The daemon-owned D-Bus connection closes, releasing `Unit.Ref()`.
4. systemd may garbage-collect the inactive Unit object before a recovery process can read its post-stop properties.

The current recovery must remain BLOCKED if those properties cannot be recovered. Missing evidence must never be synthesized from the Stop job result or an empty `GetUnit`.

## 2. systemd 255 facts from the official documentation

The systemd 255 `systemd.exec` documentation states:

- `$INVOCATION_ID` is a randomized, unique 128-bit identifier for a unit runtime cycle, formatted as 32 hexadecimal characters, and is passed to all processes run as part of that unit.
- `$SERVICE_RESULT`, `$EXIT_CODE`, and `$EXIT_STATUS` are passed to `ExecStop=` and `ExecStopPost=` processes. The latter two describe the main process exit code/status; these variables are only defined when systemd successfully started and identified the main process.
- The `systemd.service` documentation states that `ExecStopPost=` is invoked after the service is stopped, including when the service exits unexpectedly and when startup failed partway. `ExecStopPost=` execution participates in unit ordering.

Sources:
- https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html
- https://www.freedesktop.org/software/systemd/man/255/systemd.service.html

The systemd 255 D-Bus documentation states that `StartUnit`/`StopUnit` return asynchronous job object paths and that `JobRemoved` reports a result such as `done`, `canceled`, `timeout`, `failed`, `dependency`, or `skipped`; `done` means the job executed successfully.

Source:
- https://www.freedesktop.org/software/systemd/man/255/org.freedesktop.systemd1.html

## 3. What these facts do not prove

The documentation does **not** establish that an `ExecStopPost=` process, by itself, proves all final state predicates currently checked by FRONTIER:

- final Unit `ActiveState=inactive` and `SubState=dead`;
- final `ControlGroup` value and exact cgroup root/parent device+inode;
- final `NRestarts` value and stability;
- final `Result` property semantics equivalent to the D-Bus property read;
- cgroup subtree empty/removal after the post-stop command exits;
- exact StopUnit `JobRemoved(done)` for the particular job returned by the controller;
- exact systemd manager unique D-Bus owner continuity.

Therefore `ExecStopPost=` output is not interchangeable with `POST_STOP_PROPERTIES`, `STOP_JOB_DONE`, or `CLEANUP_VERIFIED`. It must not be used to mark a run verified until a separate proof contract and runtime tests establish the equivalence or explicitly define a narrower non-verified status.

## 4. Candidate architecture for adversarial review

A tightly constrained root-owned helper attached to the exact template instance could emit a durable *supplemental stop witness* before the unit is fully collected.

Candidate fields:

- schema/version and canonical run ID/unit instance;
- `$INVOCATION_ID` from systemd;
- the controller nonce and start-intent digest read from the existing immutable start-intent record;
- Linux boot ID;
- `$SERVICE_RESULT`, `$EXIT_CODE`, and `$EXIT_STATUS` (preserving the distinction between unset and empty);
- an independently obtained `ControlGroup` path plus root/parent device+inode;
- OOM counter snapshot and explicit read status, not a defaulted zero;
- helper binary digest/version and the systemd manager unique owner observed at witness creation;
- a monotonic witness sequence/record digest linked to the existing WAL head.

The write would need to use a root-owned, non-writable parent directory, `O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC`, canonical JSON, exact owner/mode/link-count checks, file fsync, and parent-directory fsync. It must not overwrite a previous witness for the same single-use unit instance.

### Open trust-boundary question

The helper must not gain broad authority merely because it runs during Stop. The reviewers must compare at least these designs:

1. A root-owned `ExecStopPost=+` helper writes one immutable per-run witness file into a protected directory.
2. A narrow privileged broker accepts a witness message only from a verified helper identity and binds it to the existing start intent/nonce.
3. A journald-backed witness using the trusted `_SYSTEMD_INVOCATION_ID` metadata, with an explicit persistence/flush requirement and a threat model for journal loss, rotation and tampering.

Do not assume any design is safe without proving who can invoke it, which fields are trusted, and whether a worker/backend can forge or replay a witness.

## 5. Required state-machine behavior

- A witness is supplemental until all evidence predicates are proven.
- A witness with missing/malformed `INVOCATION_ID`, mismatched unit/run ID/nonce/boot ID, or a different manager identity is rejected.
- `ExecStopPost` may also run after a failed/partial start. It must not turn an un-enrolled start intent into an enrolled/verified run.
- A witness alone never proves the Stop job result was `done`.
- After TCB restart, require exact validation of witness file ownership/mode/canonical bytes, start-intent and WAL linkage, systemd owner/NoSuchUnit classification, cgroup path absence under the original pinned parent identity, and all remaining cleanup predicates.
- If any property is not independently recoverable, leave the run BLOCKED or assign an explicitly non-verified terminal state. Do not silently relax the acceptance contract.

## 6. Required experiments before integration

| Experiment | Positive evidence | Negative control |
|---|---|---|
| Normal stop | Exactly one witness with expected invocation ID and service result; StopUnit JobRemoved(done); cgroup cleanup verified | Wrong run ID/nonce or malformed witness |
| Fast exit before TCB snapshot | Witness survives Unit GC and is tied to the StartJob invocation | A foreign unit with matching name prefix is rejected |
| Startup failure before MainPID | ExecStopPost witness is classified as partial-start/abort, not successful enrollment | Missing `$EXIT_CODE`/result fields cannot be defaulted |
| Stop timeout/canceled job | Witness does not upgrade a non-done Stop job to successful | JobRemoved(timeout/canceled) remains non-clean |
| TCB crash after witness write | Recovery validates witness plus cgroup/Unit-GC evidence | Crash before file+directory fsync leaves no accepted witness |
| systemd manager restart | Recovery detects the owner boundary and does not reuse stale manager evidence | New owner cannot claim an old invocation without exact evidence |
| Unit-name ABA | Nonce/InvocationID/cgroup inode reject a second activation | Same unit name, different invocation ID |
| OOM before/during Stop | OOM evidence remains attributable or verdict remains incomplete | Missing counter is not treated as zero |

Run only in a disposable Ubuntu 24.04/systemd255 VM; do not use production cgroups. No Actions workflow has been authorized for this research.

## 7. Decision

**Do not implement this as a replacement for post-stop properties yet.** The current safest behavior remains BLOCKED after the crash window. Qwen and Claude should first review the authority model, the possible root helper/broker designs, and the accept/reject matrix. A supplemental witness implementation may be developed on a separate concern branch only after its exact provenance and recovery state transitions are agreed.
