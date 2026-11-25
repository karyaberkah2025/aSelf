# FRONTIER — Qwen / Claude Adversarial Handoff

Review target: `karyaberkah2025/aSelf`, branch `integration/source-reconciliation-2026-11-23`, source baseline `633e04156b83e605b536489ccdad5230fbcd01a2`; current review-branch HEAD after this handoff update is recorded in the latest branch ref. `main` remains `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a`.

## Latest GPT engineering changes (not independently reviewed yet)

- `34adb6c8de7e3620a32b34adc3b457a2adde97ce` — `StopRecoveryBlocked` now carries the still-live `UnitPin`; the coordinator no longer closes it on blocked exits. Reason: the TCB controller already owns the same handle and stores it in `_pending_unit_pins`; closing it in the coordinator defeated that retry mechanism.
- `a18ecfeb362096c423d088fda05ab79f6b2536ab`, `0c407e16af2973899c82f7697e652c3a428e9945`, and `c03b9f057dfd48a56f3cfd5d555be1542cdd277b` — Stop-recovery tests now require the pin to remain open on timeout, sender mismatch, non-done result, populated cgroup, and incomplete OOM cleanup; tests also assert that the exception returns the exact live pin.
- `b7f46c4317a948acc9d68642db7cca5d2c118049` — anchor broker closes every FD installed from an unexpected `SCM_RIGHTS` ancillary message, including descriptors received alongside `MSG_CTRUNC`.
- `6900dbcb1496087ccf589261bbf81609447e088d` — handler-level regression tests cover ordinary and truncated `SCM_RIGHTS` packets and require every received descriptor to be closed.
- `a4f3d6a72a5f9cbf62097b3e6a073f0dc4c1faee` — controller explicitly accepts the pin returned by `StopRecoveryBlocked` and transfers it to the pending recovery table.

These are narrow fixes, not overall qualification. Do not infer they solve every restart or Unit-GC crash window.

## Local evidence boundary

- A standalone local reproduction of the descriptor-close primitive passed for multiple FDs and confirmed that the ancillary packet remains rejected. This is a focused harness of the new primitive, not execution of the repository's complete pytest module.
- The repository pytest tests added/changed in the commits above have **NOT_RUN** in this environment. Do not describe them as passing.
- Full pytest, exact node-ID continuity, Pyflakes/static gates, real Jeepney 0.9 D-Bus tests, disposable Ubuntu 24.04/systemd255 runtime tests, RT2-02 and RT-75 reruns remain **NOT_RUN** for the current integration source.
- No GitHub Actions were run. No changes to `main`, legacy `endoweers-dotcom/aSELF-`, deployment, or paid services.

## Required adversarial review

1. Verify UnitPin ownership on every blocked exception: coordinator-to-controller handoff, pending-map retention, retry reuse, and final close. Check for leaked pins when no controller run handle exists.
2. Verify every SCM_RIGHTS FD is closed for valid credentials plus rights, duplicate credentials plus rights, malformed ancillary records, and truncated ancillary buffers. Ensure no received descriptor is double-closed or confused with a broker-owned descriptor.
3. Verify WAL append/replay order, STOP_INTENT identity, OOM baseline reuse, duplicate/reordered retry records, CAS failure, unanchored tails and malformed/extra files.
4. Analyze crash after STOP_JOB_DONE but before POST_STOP_PROPERTIES/CLEANUP_VERIFIED. Current GC recovery requires the anchored post-stop snapshot and cleanup record; determine whether this leaves a permanent BLOCKED window after Unit.Ref disappears. Propose evidence-safe recovery, not guessed properties.
5. Analyze failed enrollment after StartUnit and StartUnit reply/JobRemoved loss. The active controller still has a compensation path that must be checked against durable Stop WAL semantics.
6. Audit Unit-GC classification: exact NoSuchUnit versus AccessDenied/timeout/bus loss; pinned root and parent identities; path replacement; and whether post-stop properties are necessary or can be replaced by a separately labeled, fully justified GC proof.
7. State the broker threat boundary accurately: a root-owned file-backed monotonic anchor protects against WAL rollback by a process lacking broker authority; it is not TPM-grade anti-rollback and does not survive whole-host/root snapshot rollback.
8. Inspect the current branch at the latest HEAD, not only the earlier `633e041...` snapshot. Use exact path+line references and distinguish CONFIRMED / DISPROVED / INFERRED / NEEDS_EVIDENCE.
9. Report exact pytest node-ID additions/removals and concrete mutation tests for every new invariant.

## Review restrictions

Do not run GitHub Actions. Owner authorization is required for any future workflow or runtime qualification. Do not change `main`, branch protection, the historical endoweers repository, or deployment configuration. Avoid replacing the architecture unless source inspection demonstrates that the existing design cannot meet its stated invariants.
