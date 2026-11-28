# Source Reconciliation Integration Status

**As of:** 25 November 2026  
**Repository:** `karyaberkah2025/aSelf` (private)  
**Branch:** `integration/source-reconciliation-2026-11-23`  
**Source baseline before this status update:** `23c79a578f3ec91fa87ec9fd05809e93926a56e5`  
**`main` HEAD:** `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a` (unchanged)  
**Phase 11.1:** `PARTIAL / BLOCKED`

## Repository identity and protected boundaries

The new `karyaberkah2025/aSelf` repository is separate from historical `endoweers-dotcom/aSELF-`. Read-only historical refs:

- old `aSELF-/main`: `766edf769e2184e4764667fe20d0a9751478b8d7`;
- old `aSELF-/engineering/rt90-aeda-kill-closure-2026-11-22`: `46d70f2ecd70ca17333926235b58449089773fdc`;
- RT90 historical TCB controller blob: `066041f76a301c39811a8274e7c7be3f220cce59`.

No write was made to old `aSELF-` or `dongOw`. `main` remains unchanged. Branch protection is **UNKNOWN** because the connected integration cannot read the private branch-protection endpoint (403). Do not infer that protection is enabled from the fact that `main` was not modified.

## Engineering changes committed

### Systemd identity, start and stop

- UnitPin loads and references the exact unit before StartUnit.
- StartUnit/StopUnit completion is correlated to the pinned unique D-Bus sender, canonical unit name and exact JobRemoved job path; only result `done` is accepted.
- Job signals use a bounded, fail-closed queue to preserve messages arriving before the method reply reveals the job path.
- The exact UnitPin is retained across same-daemon Stop retry. On a blocked Stop exception, the coordinator returns the still-live pin to the controller rather than closing it.
- The controller no longer performs direct, unjournaled Stop compensation after signed identity creation. It routes compensation through the same anchored Stop WAL as normal finalization.
- If StartUnit may have succeeded but no signed cgroup identity exists yet, the controller retains the UnitPin and quarantines the start intent rather than guessing or killing by unit-name prefix.
- Same-daemon startup retry verifies the durable start intent and anchored StartJob chain before reusing the original handle and pin.

### Startup recovery inventory

Startup recovery now reconciles three inventories: systemd cgroup roots, signed enrollment files and durable start-intent files. Missing enrollment is no longer silently omitted:

- start intent without anchored StartJobDone → `QUARANTINED_START_INTENT_NO_ENROLLMENT`;
- anchored StartJobDone without signed enrollment → `QUARANTINED_START_JOB_NO_ENROLLMENT` or `QUARANTINED_START_JOB_NO_CGROUP`;
- mismatched/untrusted start WAL → `QUARANTINED_UNTRUSTED_START_CHAIN`;
- cgroup root without a matching start intent → `QUARANTINED_NO_ENROLLMENT`.

These states are intentionally not adopted or stopped based only on a unit-name prefix.

### Stop WAL integrity

The WAL now validates event shape and event relationships on both append and replay:

- Exact schemas and types for RUN_START_INTENT, START_JOB_DONE, STOP_INTENT, STOP_RETRY_INTENT, STOP_JOB_FAILED, STOP_JOB_DONE, POST_STOP_PROPERTIES, CLEANUP_VERIFIED and UNIT_GC_VERIFIED.
- Canonical raw JSON envelope equality; duplicate keys and noncanonical whitespace/representations fail closed.
- Boot UUID, backend owner and policy/payload digest validation in RUN_START_INTENT.
- STOP_INTENT must embed the exact anchored RUN_START_INTENT and be linked to one exact StartJob event.
- StartJob and StopJob must report the same unique systemd D-Bus owner. A manager-owner change invalidates the continuity proof.
- POST_STOP_PROPERTIES must bind the exact Stop job, enrolled InvocationID/ControlGroup and original NRestarts value.
- CLEANUP_VERIFIED must bind the same Stop job, cgroup root/parent inode and non-regressing OOM counter.
- UNIT_GC_VERIFIED must bind the same enrolled unit and Stop job.
- Retry records must reference the immediately preceding anchored sequence; Boolean values cannot masquerade as integer counters.

The retry path reuses the original STOP_INTENT and its pre-stop OOM provenance; it does not replace that baseline with a later read.

### Root-owned anchor broker ancillary hardening

- Every descriptor received through unexpected SCM_RIGHTS ancillary data is closed, including all complete descriptors present when MSG_CTRUNC is set.
- recvmsg now uses MSG_CMSG_CLOEXEC, and broker startup fails closed if the platform does not provide it; there is no fallback to flags=0.
- Root-owned anchor records must use canonical JSON. Duplicate-key and noncanonical records are rejected.
- Existing root-owned file state, flock serialization, atomic replacement, fsync and compare-and-swap remain the monotonic high-water mechanism.

The root-owned file anchor protects against rollback by an actor lacking broker-state authority. It is not TPM-grade anti-rollback and does not protect against root compromise or whole-host snapshot rollback.

## Key commits from the latest engineering pass

| Commit | Scope |
|---|---|
| `34adb6c8de7e3620a32b34adc3b457a2adde97ce` | Preserve exact UnitPin on blocked Stop recovery |
| `b7f46c4317a948acc9d68642db7cca5d2c118049`, `6900dbcb1496087ccf589261bbf81609447e088d` | Close received SCM_RIGHTS FDs and add broker-handler tests |
| `a4f3d6a72a5f9cbf62097b3e6a073f0dc4c1faee` | Controller takes ownership of returned UnitPin |
| `d047ba5499ba122912d3ed2a65a8e99689f3e66e` | Replace direct enrollment-failure Stop with anchored Stop recovery |
| `b5fbad211afdcc7c0149226269da0bff68262b71`, `87ae0ada83a0c337c4b890a9e10800897ac5e74b` | Quarantine start-intent-only/no-enrollment recovery states |
| `ac31d178db8f700d6330868ed9bb618235164599`, `0a3a5e55dc00ce26926f17c21fcaccdbc7ef3f03`, `119993ddf9642e0d340b4506bd06678bc4231080` | Reuse pending UnitPin and verify anchored StartJob chain before retry |
| `06b3984686261504affc17d62fbd8b40d6fd6134`, `4136d2d92a36f74fa71b49e52b22c5fa5c4c4ee4` | Exact WAL event schemas on append/replay and valid-chain tests |
| `694afa243ef194cc26e847037967c92fda44fefe`, `64561ee3617577c84a6917816a23d9d965db3aba` | Cross-record Stop/cleanup identity bindings and mutation controls |
| `77d1354f5be4bdec2f263398777ab88606c21dc8`, `139bcd3285fc0831b45c7e150084426e0059cee0` | Boot UUID validation and StartJob/StopJob D-Bus owner continuity |
| `0df7a45059769167cb14605ba43a83da708e0249`, `db558f9a5b29fc7747b2cff2419f3677d908643f` | Bind post-stop properties to enrolled InvocationID/ControlGroup |
| `3d4b4cb431ee55f5f84a2f951b99942e83f26729`, `1c933b0d53f2f53bc39a8207dc217030d79d6f5a` | Canonical WAL envelopes and duplicate-key/noncanonical tests |
| `b869b45551f41482d991b3f202ba4d87f316c88b`, `692c92b02079225f8e9f4d4bfdf7f408141084ee`, `af3950d815b3c4efde49d5558dcb761da74fe43b` | Anchor record canonicality, CLOEXEC receive and mandatory broker preflight |
| `9ff0174106c1f879293072615b1612c9003fe40a` | Updated exact-HEAD Qwen/Claude handoff |

## Remaining P0 blockers

1. **Crash after STOP_JOB_DONE but before POST_STOP_PROPERTIES.** If the TCB process dies and its UnitPin connection closes before the post-stop snapshot is anchored, systemd may GC the inactive Unit. Current recovery cannot reconstruct missing properties and must remain BLOCKED. Do not invent InvocationID, ControlGroup, ActiveState/SubState, Restart, NRestarts, Result or OOM values. A separate durable systemd-side stop witness may be researched, but it needs independent positive/negative proof.
2. **Failure before signed identity/enrollment exists.** A failure after StartUnit but before the controller has a signed cgroup identity is quarantined with the UnitPin retained only for the current daemon lifetime. It is not stopped by name. This is safe but can leave an orphan; a minimal signed recovery witness may be needed after exact InvocationID/ControlGroup and root/parent inode capture.
3. **StartUnit reply/JobRemoved loss.** The start intent exists before the side effect, but if the systemd start may have happened and START_JOB_DONE was not anchored, recovery correctly quarantines. No false not-started inference or prefix-only kill is allowed. A stronger recovery path still needs evidence.
4. **UnitPin cannot survive a daemon process crash.** Its D-Bus connection/reference is process-scoped. Same-daemon retry is addressed; process restart requires a durable, separately anchored recovery proof or a distinct long-lived reference keeper. Never describe the pin as durable across TCB process death.

## Remaining P1 security and integration work

- Complete FD inventory across clone3 launcher, worker, TCB daemon, socket APIs, SCM_RIGHTS, exec boundaries and bootstrap descriptors.
- Verify UnitPin close paths, including exceptions from one descriptor close; no leaked or double-closed descriptors.
- Complete real polkit UID/account/verb/unit precedence tests and Jeepney 0.9.0 package hash/import isolation.
- Complete deterministic parent-directory/symlink TOCTOU race tests.
- Audit cleanup/teardown of migration and systemd probes for every exception and verify they only touch disposable test cgroups.
- Re-run RT2-02 sibling migration and RT-75 process-group escape as separate negative controls against this exact reconciled source in a qualified disposable environment.
- Run systemd255 tests for fast exit, Unit GC, daemon restart, NameOwnerChanged, lost replies, unit ABA, timeout, AccessDenied, exact NoSuchUnit, and zombie/cgroup counter behavior.

## Qualification evidence and limitations

| Check | Status for this branch |
|---|---|
| Incremental source/docs commits verified on GitHub | PASS |
| Focused local harness: boot UUID, canonical JSON, SCM_RIGHTS multi-FD close, resource-close ordering | PASS (equivalent harness; not repository pytest) |
| Repository tests added/modified in this pass, including resource-close fault injection | NOT_RUN |
| Full pytest and exact historic/current node-ID diff | NOT_RUN |
| Pyflakes/static gates | NOT_RUN |
| Real Jeepney 0.9 D-Bus integration | NOT_RUN |
| Ubuntu 24.04/systemd255 disposable runtime | NOT_RUN |
| RT2-02 and RT-75 on this source | NOT_RUN |
| GitHub Actions | NOT RUN; Owner authorization pending |

Historical counts (436/29, 467/30, 59/15) are from other local candidate snapshots and do not certify this branch HEAD.

## Governance and readiness

- `main` remains at `f1ee0fa975531f7044e6805f8c71c95ff5b88f8a`.
- Branch protection remains UNKNOWN due private API 403.
- Old `endoweers-dotcom/aSELF-` and `dongOw` remain read-only.
- No Actions, workflow dispatch, merge or deployment was performed.

**Disposition:** targeted fixes and tests are committed, but Phase 11.1 remains **PARTIAL / BLOCKED**. This branch is **not ready for overall GitHub Actions or systemd255 qualification**.


## Resource-close and shutdown hardening (25 November)

The latest incremental work closes additional descriptor ownership gaps:

- `CgroupDirectoryPin.close()` sets `fd=-1` and `_closed=True` before calling `os.close()`. A late close error cannot leave a stale numeric FD for a second close attempt.
- `_close_cgroup_proof_files()` snapshots and clears its registry before syscalls, deduplicates descriptor integers, attempts every valid FD once, and returns close errors.
- `close_run()` attempts proof FDs, leaf FD, root pin, parent pin, and systemd UnitPin independently. It aggregates failures after every resource has received a close attempt. An uncertain UnitPin remains in `_pending_unit_pins`.
- Partial cleanup in `begin_run()` and startup recovery independently attempts proof/leaf/root/parent closure. Startup recovery downgrades the recovered result when resource close fails.
- Controller shutdown attempts every active run, pending UnitPin, launcher FD, and private-key FD. It invalidates launcher/private-key FD fields before close, and retains pending UnitPins unless `_closed is True`.

### New commits

| Commit | Scope |
|---|---|
| `797832844c9d86c022811823cfcb7e907727430d` | Invalidate CgroupDirectoryPin FD before close syscall |
| `67c77539a9498cb03086c09a6961e89a6d0536c8` | Exhaustive close attempts in close_run; retain uncertain UnitPin |
| `b51fd81e565f43f50c9593f43e45bdb9a138b20a` | close_run fault injection for pin and UnitPin errors |
| `cc2dee863f76d8107226248297d5496a5a3e03cf` | Late-close error cannot double-close a reused FD |
| `d40767da3dae05233aaa6c529135f290bb1e60e1` | Clear/deduplicate proof-FD registry before close and report errors |
| `444bb43c78d9b3444b311ebbe935705e9dc44f35` | Proof-FD close failure and duplicate reference regression |
| `f33fa2a64e20d7bc01739a34b5bc1e7dbfc59fa9` | Exhaust partial cleanup attempts and downgrade startup result on close failure |
| `2e9fe5555a67faafdb1d9c91d302af8fe95abaca` | Malformed proof-FD registry is reported without skipping other FDs |
| `131deb5cdef65cc2f2fb188009389386ba5350a9` | Exhaust controller shutdown; retain pins with uncertain close state |
| `23c79a578f3ec91fa87ec9fd05809e93926a56e5` | Shutdown FD/UnitPin fault-injection test |

A focused local Python harness returned `FOCUSED_RESOURCE_CLOSE_HARNESS=PASS` for late-close/reused-FD and multi-resource close ordering. This was a standalone semantic harness, not the repository pytest suite.



## systemd255 ExecStopPost witness research

`docs/SYSTEMD_EXEC_STOP_POST_WITNESS_RESEARCH_2026-11-25.md` records a candidate for the crash window after Stop job completion but before post-stop property snapshot. Official systemd255 docs expose `INVOCATION_ID`, `SERVICE_RESULT`, `EXIT_CODE`, and `EXIT_STATUS` to `ExecStopPost=` and state that the command is invoked after stop and for partial-start failures. The docs do not establish equivalence with every post-stop property/cleanup predicate currently required by the evaluator. Accordingly, this is supplemental research only, not an implementation or a pass condition. Qwen/Claude are asked to attack the trust boundary and positive/negative test matrix before any source integration.

Sources: https://www.freedesktop.org/software/systemd/man/255/systemd.exec.html and https://www.freedesktop.org/software/systemd/man/255/systemd.service.html

