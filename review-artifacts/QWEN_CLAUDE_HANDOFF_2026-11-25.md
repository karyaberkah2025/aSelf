# FRONTIER — Qwen / Claude Adversarial Handoff

**Review target:** `karyaberkah2025/aSelf` (private)  
**Branch:** `integration/source-reconciliation-2026-11-23`  
**Exact source baseline for this handoff:** `af3950d815b3c4efde49d5558dcb761da74fe43b`  
**`main` observed HEAD:** `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a` (unchanged)  
**Evidence class:** code/source inspection and local focused harness only; repository pytest NOT_RUN.

## 1. New GPT engineering changes since the prior handoff

### Stop recovery ownership and failure compensation

- `34adb6c8de7e3620a32b34adc3b457a2adde97ce` — `StopRecoveryBlocked` carries the exact still-live `UnitPin`; coordinator no longer closes it on blocked exits.
- `a18ecfeb362096c423d088fda05ab79f6b2536ab`, `0c407e16af2973899c82f7697e652c3a428e9945`, `c03b9f057dfd48a56f3cfd5d555be1542cdd277b` — regression cases require UnitPin retention across timeout, sender mismatch, non-done result, incomplete OOM proof and cleanup blockage.
- `a4f3d6a72a5f9cbf62097b3e6a073f0dc4c1faee` — controller accepts the returned pin and stores the exact object in its pending recovery state.
- `d047ba5499ba122912d3ed2a65a8e99689f3e66e` — removes direct unjournaled Stop compensation from `begin_run()`. A complete signed identity is stopped through `stop_exact_invocation()` and the same anchored Stop WAL used by normal finalization. Before a signed identity exists, the UnitPin is retained and the durable start intent is quarantined; no unit-name-only kill is attempted.
- `ac31d178db8f700d6330868ed9bb618235164599` — startup retry reuses an existing in-memory identity-bearing handle and its exact UnitPin instead of opening a replacement pin.
- `0a3a5e55dc00ce26926f17c21fcaccdbc7ef3f03` — tests for retry reuse and quarantine while the pin remains open.
- `119993ddf9642e0d340b4506bd06678bc4231080` — validates the start-intent and anchored StartJob chain before reusing a pending in-memory handle.

### Startup recovery inventory

- `b5fbad211afdcc7c0149226269da0bff68262b71` — recovery now inventories cgroup roots, enrollment files and start-intent files as a union. A start-intent without enrollment is explicitly quarantined, classified according to whether StartJobDone is anchored and whether the cgroup root is present.
- `87ae0ada83a0c337c4b890a9e10800897ac5e74b` and `817f935d6d24a7157b123fd6fb34bf38a9f01f66` — startup-recovery tests for intent-only, StartJobDone without enrollment, untrusted anchor and explicit quarantine reasons.

### Stop WAL structural and cross-record integrity

- `06b3984686261504affc17d62fbd8b40d6fd6134` — exact event-body schema validation on append and replay for RUN_START_INTENT, START_JOB_DONE, STOP_INTENT, STOP_RETRY_INTENT, STOP_JOB_FAILED, STOP_JOB_DONE, POST_STOP_PROPERTIES, CLEANUP_VERIFIED and UNIT_GC_VERIFIED.
- `4136d2d92a36f74fa71b49e52b22c5fa5c4c4ee4` — WAL test fixtures rewritten with complete event bodies and tamper/transition controls.
- `673b63cb12035fcd27ff28dce225f42357d4f85d`, `cbb28296a52f6eb5f4bdc8155e935da93b70fa19` — normalize numeric restart counters and reject Boolean counters masquerading as integers.
- `694afa243ef194cc26e847037967c92fda44fefe` — cross-record validation binds STOP_INTENT to the exact anchored start intent, binds POST_STOP_PROPERTIES/CLEANUP_VERIFIED to the exact Stop job and cgroup/parent inode and OOM evidence, and binds UNIT_GC_VERIFIED to that same Stop job.
- `64561ee3617577c84a6917816a23d9d965db3aba` — mutation tests for cross-record identity, wrong job path, inode mismatch and OOM regression.
- `77d1354f5be4bdec2f263398777ab88606c21dc8`, `139bcd3285fc0831b45c7e150084426e0059cee0` — validates boot UUID syntax and requires StartJob/StopJob to use the same unique systemd D-Bus owner.
- `f882538a7b7e15b1f41e91fd2ea2575f102477c0`, `33a2d8143db036316c08ecab6fe82679434c28ef` — fixtures and tests for exact boot identity and systemd owner continuity.
- `0df7a45059769167cb14605ba43a83da708e0249`, `db558f9a5b29fc7747b2cff2419f3677d908643f` — post-stop InvocationID and ControlGroup must match the signed/enrolled identity or be explicitly absent; mutation controls added.
- `3d4b4cb431ee55f5f84a2f951b99942e83f26729`, `1c933b0d53f2f53bc39a8207dc217030d79d6f5a` — WAL raw envelope must equal canonical JSON; duplicate keys and alternate whitespace representations are rejected, with regression tests.

### Root-owned WAL anchor broker ancillary handling

- `b7f46c4317a948acc9d68642db7cca5d2c118049` — closes every FD received through unexpected SCM_RIGHTS ancillary data, including descriptors accompanying MSG_CTRUNC.
- `6900dbcb1496087ccf589261bbf81609447e088d` — initial handler-level FD cleanup tests.
- `b869b45551f41482d991b3f202ba4d87f316c88b` — root-owned anchor record must be canonical JSON; broker receives ancillary descriptors with MSG_CMSG_CLOEXEC.
- `692c92b02079225f8e9f4d4bfdf7f408141084ee` — tests for canonical anchor records and CLOEXEC receive flags.
- `af3950d815b3c4efde49d5558dcb761da74fe43b` — MSG_CMSG_CLOEXEC is now mandatory at broker startup and per receive; no fallback to zero flags.

## 2. Important invariants now encoded in source

- Stop cannot be considered complete from method reply alone. The durable chain requires exact Stop job completion, post-stop properties, cleanup evidence and Unit GC/direct-empty evidence as applicable.
- StartJob and StopJob must use the same unique D-Bus systemd owner. A systemd manager restart or owner mismatch makes the proof BLOCKED.
- Every WAL event must have its exact structural schema and types on both write and replay.
- The raw envelope bytes must be canonical, preventing JSON duplicate-key ambiguity.
- STOP_INTENT embeds the exact anchored RUN_START_INTENT and binds policy/payload digest, nonce, invocation, cgroup/parent identity, restart count and pre-stop OOM count.
- Cleanup must bind the same Stop job, enrolled cgroup/parent inode and non-regressing OOM count.
- A pending handle retains the exact UnitPin across same-daemon retry. The D-Bus reference is process-connection scoped and does **not** survive daemon process death.
- Start-intent-only, StartJobDone-without-enrollment and untrusted/mismatched start chains are explicitly quarantined. They are never killed or adopted by unit-name prefix.

## 2A. Resource-close and shutdown hardening after WAL pass

- `797832844c9d86c022811823cfcb7e907727430d` — `CgroupDirectoryPin.close()` invalidates `fd` and marks the pin closed before calling `os.close()`. A late close error therefore cannot make a later call close an unrelated descriptor that reused the old integer.
- `67c77539a9498cb03086c09a6961e89a6d0536c8` — `SystemdTcbController.close_run()` now attempts proof-FD, leaf-FD, root pin, parent pin and UnitPin cleanup independently. It aggregates failures only after all attempts, and retains a UnitPin in the pending map whenever its closed state is not proven.
- `b51fd81e565f43f50c9593f43e45bdb9a138b20a` — failure-injection tests ensure a root pin close error does not skip parent pin or UnitPin close, and an uncertain UnitPin remains referenced.
- `cc2dee863f76d8107226248297d5496a5a3e03cf` — late close error test reuses the same numeric FD and asserts a second pin.close() does not close the reused descriptor.
- `d40767da3dae05233aaa6c529135f290bb1e60e1` — proof-FD registry is cleared before close attempts, duplicate descriptor references are closed once, and errors are returned instead of silently swallowed.
- `444bb43c78d9b3444b311ebbe935705e9dc44f35` — failure-injection test exercises multiple proof FDs, a duplicate reference, and a close error while ensuring all descriptors receive one close attempt.
- `f33fa2a64e20d7bc01739a34b5bc1e7dbfc59fa9` — `begin_run()` and startup-recovery partial cleanup now attempt leaf/root/parent/proof FD cleanup independently; cleanup failure changes recovered status to incomplete rather than leaving VERIFIED.
- `2e9fe5555a67faafdb1d9c91d302af8fe95abaca` — malformed proof-FD registry entries are reported without aborting attempts for remaining descriptors.
- `131deb5cdef65cc2f2fb188009389386ba5350a9` — controller shutdown attempts all run handles, pending UnitPins, launcher FD and private-key FD; pending pins with uncertain close state remain in the pending map.
- `23c79a578f3ec91fa87ec9fd05809e93926a56e5` — shutdown failure-injection test proves private-key FD close is still attempted after a late launcher FD close error and uncertain UnitPin is retained.

A focused local Python harness printed `FOCUSED_RESOURCE_CLOSE_HARNESS=PASS` for the late-close/reused-FD and multi-resource close-order semantics. This is **not** execution of the repository pytest modules.

## 2B. New systemd255 research item: ExecStopPost witness

- `docs/SYSTEMD_EXEC_STOP_POST_WITNESS_RESEARCH_2026-11-25.md` is now committed as a **design candidate only**.
- Official systemd255 docs support that `$INVOCATION_ID` is a per-runtime-cycle 128-bit ID passed to all unit processes, and that `ExecStopPost=` receives `$SERVICE_RESULT`, `$EXIT_CODE`, and `$EXIT_STATUS`. `ExecStopPost=` is invoked after service stop, including unexpected exits and partial startup failures.
- Those facts do not prove final `ActiveState`, `SubState`, `ControlGroup`, `NRestarts`, final `Result`, cgroup emptiness, or the exact StopUnit `JobRemoved(done)` event. Therefore the witness is supplemental only and must not replace `POST_STOP_PROPERTIES`, `STOP_JOB_DONE`, or `CLEANUP_VERIFIED` yet.
- Qwen/Claude review requested: attack helper privilege, spoofing/replay, failed-start semantics, systemd owner change, Unit ABA, cgroup inode/OOM provenance, durable fsync, and crash after witness but before Stop job completion.

Do not implement the witness as a verified-cleanup fallback before its trust boundary and positive/negative tests are agreed and run in a disposable Ubuntu 24.04/systemd255 VM.

## 3. Focused local evidence

A standalone Python harness passed the exact semantic primitives for:
- valid vs malformed Linux boot UUID;
- canonical JSON equality vs whitespace/duplicate-key representations;
- closing two received SCM_RIGHTS descriptors.

This harness did **not** execute the repository modules or pytest tests. Every changed repository test remains **NOT_RUN**.

## 4. Remaining P0 risks to attack

### P0-A — Crash after STOP_JOB_DONE before POST_STOP_PROPERTIES

If the TCB process dies after the Stop job is anchored but before POST_STOP_PROPERTIES is persisted, the D-Bus Unit.Ref is dropped with the connection. If systemd garbage-collects the inactive Unit before recovery reads the post-stop properties, the existing WAL cannot reconstruct them. Current result must remain BLOCKED. Do not synthesize values.

Review a separate durable systemd post-stop witness (for example, a tightly constrained host-side ExecStopPost recorder) or another evidence source. It must prove InvocationID, ControlGroup, ActiveState/SubState, Restart, NRestarts, Result and OOM provenance with an accept and reject control. Any design that relies only on JobRemoved(done) must justify the exact semantics of every property it replaces.

### P0-B — Failure before signed identity/enrollment is built

`begin_run()` now avoids direct Stop and quarantines if StartUnit may have succeeded but no signed cgroup identity/handle exists yet. This is intentionally fail-closed but can leave an orphan. Determine whether a minimal signed recovery witness can be persisted after InvocationID/ControlGroup and pinned root/parent inode are captured, before fallible leaf-policy checks. It must not be treated as an accepted enrollment or VERIFIED run; it may authorize only exact cleanup of the same run.

### P0-C — StartUnit reply/JobRemoved loss

If systemd performed StartUnit but the controller crashed before START_JOB_DONE is anchored, startup recovery records the ambiguity and quarantines. It must not infer not-started, adopt or kill. Design a recovery mechanism only if exact controller attribution can be established from durable start intent plus an independently pinned systemd/cgroup identity.

### P0-D — WAL anchor trust boundary

The root-owned file-backed anchor protects rollback against actors unable to modify the broker's state directory. It is not TPM-grade, does not survive whole-host/root snapshot rollback, and cannot protect against compromise of the root broker or TCB signing authority. Keep the trust boundary explicit.

## 5. Remaining P1 review

1. Verify every received FD is closed for valid, duplicate, missing and malformed SCM_CREDENTIALS, unknown ancillary types, multiple rights descriptors and MSG_CTRUNC. Assert MSG_CMSG_CLOEXEC is actually passed to recvmsg.
2. Verify close_run/daemon shutdown releases every FD/pin exactly once even when one close operation raises.
3. Audit all UnitPin retry paths and ensure no fresh connection silently substitutes for the pinned systemd owner.
4. Verify all WAL event bodies and cross-record links against real coordinator output; no test-only schema that differs from production.
5. Inspect start-intent readback for exact canonical bytes, exact keys, no-follow, file owner/mode/link count and fsync ordering.
6. Preserve separate RT2-02 sibling migration and RT-75 process-group escape negative controls; rerun them only against the reconciled source in a qualified disposable environment.
7. Compare exact historical/current pytest node-ID sets; report node additions/removals, not only aggregate counts.

## 6. Qualification status and constraints

| Activity | Current status |
|---|---|
| New source/docs commits on integration branch | COMMITTED |
| Focused local primitive harness | PASS (not repository pytest) |
| Repository pytest for changed modules | NOT_RUN |
| Full pytest / node-ID continuity | NOT_RUN |
| Pyflakes/static gate | NOT_RUN for current tree |
| Real Jeepney 0.9 D-Bus integration | NOT_RUN |
| Ubuntu 24.04/systemd255 disposable VM | NOT_RUN |
| RT2-02 and RT-75 negative controls on current source | NOT_RUN |
| GitHub Actions | NOT RUN; explicit Owner authorization still required |
| `main`, legacy `endoweers-dotcom/aSELF-`, `dongOw` | NOT modified |

Do not describe the branch as ready for overall Actions/systemd255 qualification. Phase 11.1 remains PARTIAL / BLOCKED.

## 7. Review protocol

Review exact HEAD `23c79a578f3ec91fa87ec9fd05809e93926a56e5` and the files:
- `sandbox/systemd_tcb_controller.py`
- `sandbox/tcb_stop_recovery.py`
- `sandbox/tcb_state_wal.py`
- `sandbox/tcb_anchor_broker.py`
- `tests/test_systemd_tcb_startup_recovery.py`
- `tests/test_tcb_stop_recovery.py`
- `tests/test_tcb_state_wal.py`
- `tests/test_tcb_anchor_broker.py`

Return exact path/line, a concrete attack/failure sequence, severity, and an executable positive + negative test. Distinguish CONFIRMED / DISPROVED / INFERRED / NEEDS_EVIDENCE. Do not run workflows, change `main`, or mutate the legacy repository.
