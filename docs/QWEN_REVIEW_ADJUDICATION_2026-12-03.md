# Qwen review adjudication — 3 December 2026

**Repository:** `karyaberkah2025/aSelf`  
**Adjudicated baseline before this patch:** `main` at `7c28768feb5db36cab952e3852c748a2f185cdd9`  
**Review scope:** the three findings supplied in the owner message.  
**Evidence class:** SOURCE_INSPECTED. The regression test changes below are committed but were not executed in a repository runtime.

## Summary

| Finding | Disposition | Reason |
|---|---|---|
| RT2-02 — sibling-cgroup migration / false removal | CONFIRMED IN HELPER; FIXED FAIL-CLOSED | A missing name under the pinned parent cannot distinguish deletion from a move to another parent. |
| RT-75 — backend owner liveness as escape oracle | REJECT PROPOSED PATCH; RETEST THE ACTUAL WORKER ORACLE | `backend_pid` identifies the backend owner, not the worker/descendant set inside the cgroup. |
| RT-90 — blank InvocationID accepted in DIRECT | NOT PROVEN; RETEST BEFORE CHANGING | Existing recovery contract and tests intentionally accept blank post-stop properties when anchored cleanup evidence is complete. |

## RT2-02 — confirmed helper defect

**Source:** `sandbox/cgroup_finalization.py`, `PinnedCgroupEntry.observe_removal()`.

Before this change, `FileNotFoundError` from `os.stat(name, dir_fd=parent_fd)` set `entry_removed=True`. That only proves the original name is absent from the pinned parent. A directory can be renamed to a sibling parent while its already-open directory FD remains valid, so the old observation could produce a false positive.

The proposed Qwen `os.fstat(root_fd)` test is not a sufficient discriminator: an open directory FD remains usable after both rename and unlink. The adopted patch therefore treats the missing parent entry as **indeterminate** (`entry_missing_from_parent=True`, `entry_removed=False`) and refuses to derive subtree-removal proof from it.

Regression coverage was added for both rmdir and sibling rename. The tests are **NOT_RUN** in this GitHub-only phase; no test result is claimed. The current TCB controller imports `CgroupDirectoryPin` from `sandbox.run_envelope`, not `PinnedCgroupEntry`; production-path reachability of this helper is therefore not established by this review.

## RT-75 — proposed liveness check rejected

**Source:** `sandbox/run_envelope.py` (`RunEnvelopeIdentity`) and `sandbox/systemd_tcb_controller.py` (`_backend_owner_is_live`, `recover_startup_orphans`, `observe_after_stop`).

`RunEnvelopeIdentity.backend_pid` is bound to backend-owner UID/GID, process start time, and boot ID. `_backend_owner_is_live()` checks that backend owner identity. Startup recovery uses it to preserve a run with a still-live owner before attempting orphan cleanup.

That check is not a worker PID or a complete worker-descendant identity oracle. Adding its result to `process_empty` would not detect an escaped worker/descendant, and could reject a legitimate stop/finalize path solely because the backend owner process remains alive. The proposed patch is therefore not accepted.

The historical RT-75 false-clean reproduction remains a security finding in `SECURITY.md`. It must be addressed with evidence bound to the enrolled worker/process-tree and cgroup containment contract, not by reusing backend-owner liveness. No claim is made here that the overall RT-75 issue is closed.

## RT-90 — proposed tightening not accepted without runtime evidence

**Source:** `sandbox/systemd_tcb_controller.py` (`observe_after_stop`) and `sandbox/tcb_stop_recovery.py` (`_post_properties_are_stable`).

The current implementation accepts the enrolled InvocationID/ControlGroup or blank post-stop values, but only alongside the anchored Stop WAL, stable inactive/dead properties, unchanged restart count, and accepted DIRECT/VERIFIED_GC termination evidence. The recovery suite includes `test_empty_invocation_id_is_accepted_only_with_anchored_cleanup`.

The Qwen assertion that DIRECT necessarily means those properties cannot be blank is not established by the source supplied. Restricting blank values to VERIFIED_GC would change an explicit tested recovery contract. Keep the existing fail-closed evidence chain and add a target-systemd runtime falsification test before changing the rule. Current runtime validation is **NOT_RUN**.

## Branch-selection decision

At pre-change `main` HEAD `7c28768feb5db36cab952e3852c748a2f185cdd9`, `integration/green-baseline-run257-2026-11-28` had an identical tree except for its root `README.md`. That README and the documented baseline record were copied to `main`; no bulk merge from the later consolidation candidates was performed.

The selected baseline is documented as source commit `b9ec88f27aa6a6fde8582061c8364137eac70af8`, with Run #257 evidence of 824 passed and 1 deselected. The evidence is scoped to that exact snapshot, not to later source changes.

On 3 December 2026, `main` received explicit merge commit `95900a4b8f69c98444a9a75a0ea1e9ee5cd670b7`, whose second parent is the selected green-baseline branch head `833cc8fdd8e8eb407de46d17204e59bf3298d68c`. The merge preserved the then-current `main` tree: it did not reintroduce superseded handoff documents or revert the later fail-closed RT2-02 patch. This records baseline ancestry; it does not extend Run #257's test evidence to later changes.

The later mainline-consolidation candidate contains workflow files contrary to the repository contribution policy and is excluded by the existing integration evidence because later runs #330–#332 failed their TCB runtime probe. It is not promoted as a whole.

**Branch pruning is not complete.** The connected GitHub interface used for this work exposes branch listing and ref updates, but no branch-delete operation. The repository currently still has 11 non-main branch refs. No claim is made that the repository is already reduced to one branch.

## Repository cleanup — 3 December 2026

Twelve superseded handoff/status/index Markdown files were removed from `main`. Core governance, architecture, security, baseline evidence, source provenance, and current Qwen adjudication documents were retained. The remaining Markdown inventory still includes historical technical evidence and research references; no claim is made that every historical note is required.

## Validation and remaining limits

- Source changes committed on `main`: yes.
- New regression tests committed: yes.
- Tests executed in this change: **NOT_RUN**.
- GitHub Actions triggered: **No**; the repository contribution policy prohibits it during this phase.
- Linux/systemd runtime validation: **NOT_RUN**.
- Remaining non-main branch refs deleted: **No; deletion operation unavailable through the connected interface**.
- Production security acceptance: **NOT_GRANTED**.
