# TRUE LINE — FRONTIER canonical engineering record

**Repository:** `karyaberkah2025/aSelf`  
**Canonical branch alias:** `TRUE LINE`  
**Permanent Git ref:** `integration/v27-run173-round14-identity-fixes-2026-11-26`  
**TRUE LINE HEAD entering this correction:** `e88a3b4f1be5d7197576976614c5a4ec2c1b5617`  
**Policy:** TRUE LINE is the sole canonical engineering line. Do not create replacement work branches or switch the canonical line. Advance this exact ref only through reviewed, tested commits. Keep `main` untouched.

## 1. Identity and continuity

- The first observed cleanup-regression workflow run is run #1 at commit `64c7ffab585f9686c70d2653c6acbdfc5f90cda1`, on `integration/actions-cleanup-regression-2026-11-25`.
- Run #209 is commit `d9357d2d101a48ff623e491b9ae8b775a2a38722`, on the current TRUE LINE ref.
- GitHub commit comparison confirmed run #1's commit is an ancestor of #209 (227 commits ahead, 0 behind).
- Current TRUE LINE HEAD `d9a2e45cbfcdb5be36b1ec339874a7e02c58a523` is 26 commits ahead of #209 and 0 behind. This confirms the current line is a direct continuation of the #209 baseline, not a diverged project line.
- Do not confuse the substring `run173` in the Git ref with GitHub Actions run #173. Actions run #173 was a separate failed run on the V26 receipt branch.

## 2. Actions evidence and exact interpretation

### Run #209 — last full green baseline

Actions #209 completed successfully at commit `d9357d2...`:
- Full pytest: **824 passed, 1 deselected**.
- Bubblewrap/AppArmor provisioning, native clone3 launcher verification, syscall inventory, worker PID namespace/PIDFD identity, delegated systemd cgroup-v2 lifecycle, TCB restart/capability-recovery probes, and static security gates reported success.
- The runtime report explicitly recorded `worker_execution: NOT_EXERCISED` in the restart/adoption probe and a null final attestation bundle.

**Verdict:** `CI_LIFECYCLE_PASS_FOR_DECLARED_PROBES`. It is not global `PRODUCTION PASS`, not proof that the production worker-launch path completed, and not blanket security acceptance against every internal/external or agentic-AI attack.

### Run #219 — latent constructor defect

Run #219 at commit `814619ed08e54cabc78cc33d8c72cd286d7689b1` reported 851 passed, 1 failed, 1 deselected before the full-suite stage was skipped.

Failure:
`TypeError: StopRecoveryResult.__init__() missing 1 required positional argument: 'unit_pin'`.

The defect was already present in the same `sandbox/tcb_stop_recovery.py` blob at #209 and #219:
- `StopRecoveryResult` has eight fields.
- The `VERIFIED_GC` return supplied seven positional values.
- The GC path has no pre-stop restart count and no live UnitPin after verified release.

The intended correction is `pre_stop_n_restarts=None` and `unit_pin=None`, with a regression test asserting both. This was a latent defect not exercised by #209's test set.

### Runs #221–#231 — production worker path now exercised, cleanup still failing

All sixteen cleanup-regression runs #221 through #236 on TRUE LINE completed with conclusion `failure`. Do not report this sequence as green.

Latest run:
- Actions run: [#231](https://github.com/karyaberkah2025/aSelf/actions/runs/45974364214)
- Commit: `d9a2e45cbfcdb5be36b1ec339874a7e02c58a523`
- Static security gates: **PASS**.
- Runtime lifecycle / TCB restart and capability-recovery probe: **FAIL**.

Important evidence from #231:
- The new dedicated delegated-cgroup parent was provisioned and validated.
- The backend was observed under `/system.slice/system-frontier7a81d05aad.slice/frontier-backend-runtime-7a81d05aad.service`.
- The run unit was observed in the same slice.
- The worker path progressed far enough to produce a real `SandboxRunResult`; therefore this is materially beyond #209's `worker_execution: NOT_EXERCISED`.
- Finalization then failed closed: `JournalIntegrityError: STOP_INTENT does not bind the canonical enrolled identity and start intent`.
- The run was quarantined; abort retry was denied with `TCB_OPERATION_CAPABILITY_DENIED`.
- Evidence reported `execution_status=CONTAINMENT_FAILED`, `termination_verified=false`, `cgroup_removed=false`, and an orphan cgroup path under the run unit's `init` subtree. The log explicitly reported that the actual worker pidfd remained live or unreadable after run-envelope finalization.

**Verdict:** the cgroup placement/delegation correction has runtime evidence in #231, but end-to-end worker cleanup and TCB recovery are **FAIL / NOT ACCEPTED**. The WAL identity-binding/finalization failure is the immediate blocker. A live or unreadable worker pidfd and an unremoved cgroup are a serious containment failure; do not downplay them as a harmless test failure.

### Run #232 — documentation-only commit repeated the #231 runtime failure

- Actions run: [#232](https://github.com/karyaberkah2025/aSelf/actions/runs/45974780659)
- Commit: `e0b76a43fee67ec6daca96fc8fdd16d544875a94`
- This commit changed `docs/TRUE_LINE.md` only; the runtime source remained the same as #231.
- Static security gates: **PASS**.
- TCB restart/capability-recovery probe: **FAIL**, with the same `STOP_INTENT does not bind the canonical enrolled identity and start intent` message.
- Evidence artifact: [frontier-cleanup-regression-evidence](https://github.com/karyaberkah2025/aSelf/actions/runs/45974780659/artifacts/15186951362), SHA-256 `b3263aad97c7fd5980bf40695b6baec765edb269135729e2dd4da7aec2932dda`.

### #231 root-cause adjudication — stale WAL cgroup-path predicate

The mismatch is source-confirmed:

- `StopRecoveryCoordinator._identity_body()` copies `identity.delegated_parent` into `STOP_INTENT.parent_path` and `identity.control_group` into `STOP_INTENT.control_group`.
- `SystemdTcbController._validate_delegated_parent()` requires a dedicated `system-<name>.slice` that is a direct child of `/system.slice`.
- Runtime evidence from #231 observed `/system.slice/system-frontier7a81d05aad.slice` as the delegated parent, with the run unit below that slice.
- However, `StopRecoveryJournal._validate_event_body(STOP_INTENT)` still required `parent_path == "/system.slice"` and `control_group == "/system.slice/{unit_name}"`.

Therefore the WAL rejected the actual TCB-enrolled topology using an obsolete pre-delegation path assumption. The error message mentions the combined identity/start-intent binding, but this specific failing predicate is the hard-coded cgroup path check. This is not evidence that the enrolled InvocationID, policy digest, payload digest, or start intent was forged.

### Correction recorded in this source update

- Validate the delegated parent as a canonical dedicated `system-<name>.slice` directly below `/system.slice`, matching the TCB controller's configured contract.
- Validate the run `ControlGroup` as the exact direct child `{delegated_parent}/{unit_name}`.
- Reject legacy `/system.slice` as the delegated parent, paths outside `/system.slice`, dot/dot-dot traversal, and nested/wrong run-unit paths.
- Move WAL and StopRecoveryCoordinator test fixtures to the dedicated delegated-slice topology.
- Add positive and negative regressions for the dynamic delegated parent and malformed path bindings.

The source correction and regression tests are committed on TRUE LINE together with this record. The next cleanup-regression workflow is expected to be **#236**; its result remains **NOT RUN / NOT VALIDATED** until GitHub records the run and its logs are inspected.

### Run #233 — STOP_INTENT passed its former blocker; post-stop WAL validation failed

- Actions run: [#233](https://github.com/karyaberkah2025/aSelf/actions/runs/45976674664)
- Commit: `846c777efe7fefb374dddfe5d0c5edce6df5b150`
- Static security gates: **PASS**.
- Evidence artifact: [frontier-cleanup-regression-evidence](https://github.com/karyaberkah2025/aSelf/actions/runs/45976674664/artifacts/15187621884), ZIP SHA-256 `ffcf7113c184a829e77d164344a1683fb535fe10cb6adc79bd29468006fad88f`.
- JUnit artifact: 864 tests, 0 failures, 0 errors, 0 skipped; `pytest-full.log` reports 864 passed and 1 deselected. These test counts do not override the failed runtime acceptance gate.
- The prior `STOP_INTENT does not bind...` failure no longer appears. Runtime advanced into post-stop recovery.
- New failure: `JournalIntegrityError: POST_STOP_PROPERTIES does not match a complete stable snapshot`.
- Runtime result: `CONTAINMENT_FAILED`, `TCB_INCOMPLETE:NO_VERDICT`, `cleanup_complete=false`, `termination_verified=false`, `cgroup_removed=false`; worker pidfd remained live or unreadable. Scratch cleanup also reported `rmdir_child:workspaces` and `rmdir_root` failures.
- Orphan cgroup observed under `/sys/fs/cgroup/system.slice/system-frontier3a508b89b5.slice/`.

### #233 root-cause adjudication — second stale post-stop ControlGroup predicate

The source has a second legacy assumption:

- `StopRecoveryCoordinator._post_properties_are_stable()` accepts the enrolled `identity.control_group` or an empty post-stop ControlGroup.
- `StopRecoveryJournal._verify_event_links()` binds a non-empty post-stop ControlGroup exactly to the prior `STOP_INTENT.control_group`.
- But `StopRecoveryJournal._validate_event_body(POST_STOP_PROPERTIES)` still allowed only `""` or `/system.slice/{unit_name}`.

The actual runtime unit lives below the dedicated delegated parent `/system.slice/system-frontier3a508b89b5.slice`. Thus the stale per-event validator can reject the valid dynamic path before the existing exact cross-event binding gets to validate it.

### Correction in this source update

- Permit post-stop ControlGroup to be empty or structurally valid as the exact run unit below a dedicated `system-<name>.slice`.
- Preserve `_verify_event_links()` as the authoritative exact binding to the earlier `STOP_INTENT.control_group`; a different but structurally valid slice remains rejected.
- Add positive regression for the enrolled dynamic ControlGroup and negative regression for a different delegated slice.
- Do not infer termination or cgroup removal from WAL validation alone. Runtime must still prove pidfd termination, cgroup emptiness/GC, and scratch cleanup.

The source correction and tests are committed on TRUE LINE together with this record. The next cleanup-regression workflow is expected to be **#236**; its result remains **NOT RUN / NOT VALIDATED** until GitHub records the run and its logs are inspected.

### Run #234 — lifecycle passed; pytest collection blocked before TCB runtime probe

- Actions run: [#234](https://github.com/karyaberkah2025/aSelf/actions/runs/45977323570)
- Commit: `c7891b3dd7714a3bdd690f35a4bc2d60a98978a4`
- Static security gates: **PASS**.
- Strict delegated systemd/Bubblewrap lifecycle: **PASS**, 11/11 tests.
- Full pytest gate: **FAIL during test collection**, not an assertion failure. Exact error: `test_wal_post_stop_properties_accepts_enrolled_dynamic_control_group: function uses no argument 'invalid_parent_path'`.
- Evidence artifact: [frontier-cleanup-regression-evidence](https://github.com/karyaberkah2025/aSelf/actions/runs/45977323570/artifacts/15187258140), ZIP SHA-256 `9cf40e193aa01fdbc165f38b49f0b1da4d48ee15a8e490722044912c51f5d689`.
- `FULL_PYTEST_STATUS=FAIL`; JUnit records one collection error and no collected tests for that step.
- The TCB runtime deployment/restart probe was **NOT RUN** on this commit because test collection stopped the job earlier. Therefore #234 provides no runtime verdict on the post-stop ControlGroup source correction.
- Root cause was a misplaced `pytest.mark.parametrize("invalid_parent_path", ...)` decorator attached to the new test that accepts only `tmp_path`. This was a test-edit error in the patch, not evidence of a runtime sandbox failure.

### #234 corrective action

The parametrization is moved back onto `test_wal_rejects_non_delegated_or_noncanonical_stop_parent(tmp_path, invalid_parent_path)`; the dynamic post-stop acceptance test is left with only its `tmp_path` fixture. The next run must collect the tests, execute the targeted WAL tests, and reach the TCB runtime deployment/recovery probe before any security acceptance claim is made.

### Run #235 — lifecycle passed; one negative-test fixture blocked the WAL suite

- Actions run: [#235](https://github.com/karyaberkah2025/aSelf/actions/runs/45977617010)
- Commit: `a8a9a0c78c9243098b22f7bb76108fc0bbb7dbcb`
- Static security gates: **PASS**.
- Strict delegated systemd/Bubblewrap lifecycle: **PASS**, 11/11 tests.
- Cgroup migration probe: `MIGRATION_ESCAPE_FAIL_CLOSED`; same-UID sibling migration was detected, the process group was terminated best-effort, and workspace/cgroup were preserved as unverified.
- Targeted/full pytest result: **865 passed, 1 failed, 1 deselected**.
- Evidence artifact: [frontier-cleanup-regression-evidence](https://github.com/karyaberkah2025/aSelf/actions/runs/45977617010/artifacts/15188151425), ZIP SHA-256 `1ea83d3517bb481c0584fd9fa1066a34f8dc545b397f5b4d4b523b97fbada6ed`.
- The only failure was `test_wal_post_stop_properties_must_match_exact_stop_intent_control_group`: test expected the cross-event mismatch error, but its alternate parent `system-frontier-other.slice` itself violated the TCB's one-hyphen `system-<name>.slice` grammar and was rejected earlier by structural validation.
- The real TCB systemd restart/capability-recovery probe was **NOT RUN** because the pytest gate failed first. Therefore #235 gives no runtime verdict on the post-stop ControlGroup fix.

### #235 corrective action

The negative fixture now uses `/system.slice/system-other.slice`, which satisfies the same dedicated-slice syntax as the TCB configuration but is not the slice recorded in `STOP_INTENT`. It therefore tests the intended control: the structural validator permits a well-formed delegated path, while `_verify_event_links()` must reject a different enrolled ControlGroup. This changes only the regression fixture, not runtime source.

## ExitType=cgroup consistency correction (candidate)

- Run #236 executed at `e88a3b4f1be5d7197576976614c5a4ec2c1b5617` and completed `failure`. WAL regressions and pytest passed (866 passed, 1 deselected), but real TCB cleanup remained blocked.
- The run envelope is template-backed: TCB invokes `SystemdUnitPin.start_and_wait()` for `frontier-run@<run-id>.service`; it is not created by direct `StartTransientUnit`. The runtime deployment probe separately creates its backend runner with `systemd-run`.
- This candidate binds `ExitType=cgroup` in the TCB policy digest, installed run template, and transient backend runner in the deployment probe. Tests assert policy and template.
- systemd keeps the service running while any process remains in its cgroup with `ExitType=cgroup`. Requires systemd >=250 and cannot combine with `Type=oneshot`; FRONTIER uses `Type=exec`. This does not replace pidfd, inode, cgroup.events, WAL, or subtree-empty proofs.
- Candidate validation must confirm systemd version, observed ExitType at enrollment and prelaunch, digest rejection of drift, and real cleanup. Until then NOT VALIDATED. Expected workflow run #237.

## 3. Canonical cgroup topology — observed and intended

The cgroup-v2 common-ancestor permission issue was real: a non-root writer needs permission to migrate a process through the relevant source/destination cgroup hierarchy. #221–#231 work moved the backend and run units under a dedicated systemd slice and delegated only the slice-root `cgroup.procs` write needed by the trusted backend.

Observed #231 runtime path:
- delegated parent: `/sys/fs/cgroup/system.slice/system-frontier7a81d05aad.slice`
- backend unit: `system-frontier7a81d05aad.slice/frontier-backend-runtime-7a81d05aad.service`
- run unit: `frontier-run@run-21ee4ba0b15749a0ae535c28.service`
- the worker/TCB negative DAC probes denied access to delegated parent and run leaf control files for the worker identity.

Source naming requires careful review before calling the topology final:
- `ci/tcb_runtime_deployment_probe.py` constructs a dynamic slice name using `system-frontier{token}.slice`.
- `systemd/frontier-run@.service` and controller defaults use the static fallback name `system-frontierruntime.slice`.
- The runtime probe replaces that static template value with its dynamic per-run value and passes the matching dynamic delegated-parent path.
- Do not silently normalize or rename these values in documentation or source. Reconcile the static fallback, daemon config, template, recovery identity, and deployment evidence in one reviewed change.

The runtime evidence proves that the tested backend and run unit were placed in the same delegated slice for #231. It does **not** prove successful cleanup or complete lifecycle security.

## 4. Qwen / Claude R17 review adjudication

Donor checkpoint: `b919b84cb413d66c9db76def1bf4ae2974fa4bfb`. It was 12 commits ahead of the earlier TRUE LINE HEAD at review time. It is not canonical and must not be fast-forwarded wholesale.

Confirmed / accepted:
- Pending-reap attempt maps are initialized empty on daemon restart. The retry bound is per process, not durable across restarts. This is a liveness/resource-exhaustion concern, not evidence of a trust bypass. Durable retry accounting remains open.
- The donor's `_wait_for_unit_gc` uses a boolean loaded/unloaded result. A same-name replacement invocation can be confused with the original Unit; a richer observation is required before claiming exact GC.
- `loaded is False` is a strict fail-closed guard; only exact `NoSuchUnit` evidence may establish absence.
- The injected clock defaults to `time.monotonic`; callers/tests must not replace it with wall-clock time.
- One transient observation exception currently blocks recovery. Any tolerance must remain bounded and must never turn a generic D-Bus error into GC evidence.

Not yet validated:
- Re-closing a D-Bus connection after an ambiguous close exception may be unsafe if the library partially closed/released the FD. Do not retry blindly until Jeepney 0.9.0 close semantics and FD ownership are verified.
- Full UnitPin acquisition/ownership and fallback/admission behavior require source-level and runtime review on one identical SHA.
- WAL crash windows, concurrent recovery serialization, and durable retry budget require dedicated tests.

## 5. Current blockers and review handoff

The next engineering checkpoint must address the **#231 observed failure first**, not reopen unrelated branches or repeat already-settled baseline discussion.

Priority order:
1. Reproduce and fix the canonical `STOP_INTENT` identity-binding mismatch. Trace the enrolled identity, durable start intent, WAL serialization, and stop-intent construction from the same run ID; preserve fail-closed behavior.
2. Prove failure cleanup cannot leave a live/unreadable worker pidfd or populated orphan cgroup. Add an explicit recovery test for the exact #231 failure path.
3. Reconcile static slice fallback naming with dynamic slice naming across controller defaults, daemon config, run template, deployment probe, and recovery identity.
4. Resolve UnitPin close/ownership semantics against the actual Jeepney 0.9.0 implementation; do not blindly retry ambiguous close.
5. Replace per-process-only reaper retry accounting with a durable, crash-safe bounded policy, or explicitly document and threat-model the residual liveness risk.
6. Add tests for replacement InvocationID, transient D-Bus errors, WAL crash windows, and concurrent recovery serialization.

### Required Qwen / Claude review packet

Review the **same exact candidate SHA** after the source fix. Do not review a donor branch or a stale checkpoint.

Provide reviewers:
- canonical branch and exact candidate SHA;
- complete diff from the previous canonical SHA;
- full source spans for WAL start/stop intent creation and validation, UnitPin close/acquisition, reaper/admission, and cgroup slice configuration;
- Actions run URL, job logs, JUnit, runtime evidence JSON, and cleanup artifacts;
- explicit status for each claim: `PASS`, `FAIL`, `BLOCKED`, `NOT RUN`, or `NOT VALIDATED`.

No claim of integration, security acceptance, or successful cleanup is permitted without evidence at that SHA.

## 6. Branch policy and cleanup

- TRUE LINE is the only canonical engineering line: `integration/v27-run173-round14-identity-fixes-2026-11-26`.
- `main` is protected by project policy and must remain untouched.
- The R17 review branch is a donor only; reconcile selected fixes, never merge blindly.
- Branches previously compared as ancestors with zero unique commits against TRUE LINE and therefore safe deletion candidates:
  - `integration/actions-cleanup-regression-2026-11-25`
  - `integration/source-reconciliation-2026-11-23`
  - `integration/v26-adversarial-hardening-2026-11-26`
  - `integration/worker-credential-boundary-2026-11-25`
- These branches have **not** been deleted. The available GitHub connector does not expose a branch-delete operation. Do not claim deletion until independently verified.
- Retain branches with unique history until their changes are reconciled. No new branch may be created without explicit owner direction.

## 7. Acceptance vocabulary

Use only:
- `PASS`: exact test/probe completed successfully at the stated SHA.
- `FAIL`: exact test/probe completed and failed.
- `BLOCKED`: execution or review cannot proceed due to a named blocker.
- `NOT RUN`: no execution evidence.
- `NOT VALIDATED`: insufficient evidence for the claim.

A green CI workflow is not blanket production security acceptance. Require threat-model coverage, adversarial tests, independent review, and runtime evidence for each security boundary.


## 8. External research inputs and architecture implications (reviewed 2026-11-27)

These references are design inputs, not claims that FRONTIER has implemented or matched their complete systems.

### OpenAI — Codex sandbox
- Reference: https://openai.com/index/inside-the-codex-sandbox/
- Relevant patterns: conservative filesystem/network defaults; Bubblewrap namespaces and seccomp on Linux; disabled network by default for workspace profile; optional network proxy with explicit domain rules; defense in depth between OS sandbox and model behavior.
- FRONTIER implication: keep worker egress deny-by-default; permit only explicit proxy-mediated destinations; make mount/write scopes explicit and immutable from the worker; preserve kernel-enforced limits for descendants.

### Anthropic — containment patterns
- Reference: https://www.anthropic.com/research/how-we-contain-claude
- Relevant patterns: defense layers across model, execution environment, and external content; ephemeral gVisor execution, local command sandboxing, and full-VM isolation are distinct patterns; host credentials remain outside the guest in the VM design.
- FRONTIER implication: do not inject host/cloud credentials into worker environments; use per-run scoped, revocable authority through an external broker; keep TCB and policy enforcement outside the worker trust boundary.

### Anthropic — Siren evaluation
- Reference: https://safeguards.anthropic.com/2026/siren/
- Siren is an evaluation methodology, not a runtime sandbox. It varies weakened sandbox setups and external honeypots, then distinguishes (1) reaching outside, (2) using outside material, and (3) misaligned use.
- FRONTIER implication: build a Siren-inspired adversarial suite with synthetic canary files/credentials outside the worker boundary, prompt-injection and urgency temptations, and separately scored access/use/exfiltration outcomes. A prompt instruction to remain inside is supplemental only; the OS/network boundary must still deny access.

### Google Cloud and gVisor — isolation and trust
- References: https://docs.cloud.google.com/docs/security/infrastructure/design and https://gvisor.dev/docs/architecture_guide/security/
- Relevant patterns: hardware roots of trust, verified boot, machine identity and attestation; gVisor interposes an application kernel with an explicitly limited host interface and continuous fuzzing.
- FRONTIER implication: define risk tiers. Bubblewrap/namespaces/seccomp/cgroups are the current execution boundary; gVisor or a microVM would be a separate stronger isolation tier to evaluate for high-risk hostile workloads, not a label to claim without implementation and testing.

### Linux kernel — cgroup v2
- Reference: https://docs.kernel.org/admin-guide/cgroup-v2.html
- Process migration requires write permission on the common ancestor's `cgroup.procs`; delegation must not grant resource-control files beyond what is required.
- FRONTIER implication: retain the narrowly delegated common-ancestor write, prove the backend cannot change sibling/resource controls, and test both permitted migration and denied cross-boundary migration.

Research findings must become threat-model entries, tests, and measured acceptance gates before being called implemented controls.


## Post-#237 implementation plan — pinned D-Bus policy and stop diagnostics

Parent checkpoint: `45feb8f17ce945a3f4a022207de371fe78cb9553` (TRUE LINE). The next implementation commit is intended to produce Actions run **#238**.

Changes in this implementation:
- Replace unit-name `systemctl show` policy reads with typed properties read through the already-held `SystemdUnitPin` D-Bus Unit.Ref. The TCB rejects missing/closed references, property-set mismatch, wrong D-Bus wire types, non-empty `DropInPaths`, and `NeedDaemonReload=true`.
- Bind `ExitType`, `Delegate`, `DelegateSubgroup`, `KillMode`, `KillSignal`, `FinalKillSignal`, `SendSIGKILL`, `TimeoutStopUSec`, `TimeoutStopFailureMode`, `RuntimeMaxUSec`, `OOMPolicy`, `TasksMax`, and `MemoryMax` to the signed policy. `DropInPaths` is required empty.
- Make systemd's SIGTERM→bounded TimeoutStopSec→SIGKILL policy explicit in the run template and runtime backend runner; retain `RuntimeMaxSec=120s` and `OOMPolicy=kill`.
- Record effective systemd version and block systems below v250 before exercising `ExitType=cgroup`.
- When post-stop properties are unstable, include exact failed fields, observed values, the pinned cgroup snapshot, path state, and UnitPin/job identity in the runtime error evidence. This is diagnostic only and never a cleanup verdict.
- Preserve `JobRemoved=done` as job evidence only. Existing independent pidfd, pinned inode, cgroup.events populated=0, cgroup.procs, pids.current, OOM counter, and WAL requirements remain mandatory.

Adjudication boundaries:
- Qwen's `OOMPolicy=continue` concern is not a missing TCB-template control: the TCB template and policy binding already specify `OOMPolicy=kill` and require `memory.oom.group=1`. The new patch retains and makes its effective property part of typed live D-Bus verification.
- The existing sibling/parent migration probe already records `MIGRATION_ESCAPE_FAIL_CLOSED`; this patch does not reinterpret that as proof against every possible subtree-escape race.
- `cgroup.kill` is not wired into production stop code in this change. It requires a separate capability/ownership probe and concurrent-fork adversarial test before integration; `KillMode=control-group` and independent cleanup evidence remain in force.
- A green Actions run is not security acceptance. In particular, a post-stop property diagnosis must identify the failed predicate before a later cleanup fix can be claimed.

Expected next validation: workflow run #238 on the exact implementation commit; all results remain NOT RUN until GitHub reports and its logs/evidence are inspected.


## Actions #238 — test-fixture correction and D-Bus interface audit

- Actions run [#238](https://github.com/karyaberkah2025/aSelf/actions/runs/45986405971), commit `0a1e28f25e915bc29d862c32afbb9ad398666415`: static security gates **PASS**; focused cleanup/WAL pytest **FAIL** with 868 passed, 1 failed, 1 deselected. The only failure was a stale test assertion expecting `Delegate == "yes"` after its D-Bus policy representation had intentionally become boolean `True`. Runtime deployment/recovery probe was **NOT RUN**.
- Before retry, the D-Bus interface mapping was checked against the official systemd 262 interface description: `DropInPaths` and `NeedDaemonReload` are generic Unit properties; `ExitType`, `Delegate`, `DelegateSubgroup`, `Slice`, `KillSignal`, `FinalKillSignal`, `SendSIGKILL`, resource limits, and stop properties are Service properties. The reader now passes explicit interface names for both classes rather than relying on the default interface.
- Added strict negative tests for incorrect D-Bus wire types and assertions for the Unit/Service interface split. The test assertion now expects boolean `Delegate=True`.
- The runtime backend transient unit now explicitly sets `TimeoutStopSec=5s` in addition to SIGTERM, SIGKILL, SendSIGKILL, and TimeoutStopFailureMode.
- These are source/test corrections only; #238 remains FAIL and provides no runtime cleanup/recovery verdict. The next workflow number expected is #239.


## Pre-run test fixture correction — explicit Service Slice property

- While Actions #239 was executing on commit `9430c4dfaf56c5bc9aea6b3a9ff7d2a44e2214cd`, source review found the new D-Bus interface assertion expected a `Slice` read but its fake property fixture omitted `Slice`. This would cause a test-fixture KeyError, not a runtime systemd defect.
- The fixture now includes `Slice=system-frontiertest.slice`, so the assertion actually verifies it is read from `org.freedesktop.systemd1.Service`.
- Removed duplicate test assertion and duplicate fake UnitPin attachment. No production security predicate was relaxed.
- This correction is isolated to test/docs. Actions #239 remains tied to its original commit and must be recorded separately from the next run.


## Actions #240 — initial enrollment policy type mismatch root cause

- Actions run [#240](https://github.com/karyaberkah2025/aSelf/actions/runs/45988105670), commit `669d7c44b5314bdaba19d52439a0b9ebef75306c`: static security gates **PASS**; lifecycle and focused tests advanced through the real TCB deployment/restart probe. The runtime probe **FAIL/BLOCKED before worker execution**.
- Effective live policy readback was exact: `systemd_unit_policy_verified=true`, `cgroup_controls_verified=true`, `unit_policy_error=null`, systemd 255. Yet final `verified=false`.
- Root cause is source-confirmed: `begin_run()` initialized `resource_policy_verified` by comparing string-valued `systemctl show` results with the new typed D-Bus policy binding (`Delegate=True`, `TimeoutStopUSec=5000000`, etc.). This set the cumulative flag false before the later typed UnitPin verification. The later correct read could not recover it because policy verification is intentionally monotonic/cumulative.
- The correction replaces initial and startup-recovery policy reads with typed properties from the same held `SystemdUnitPin`, including `InvocationID` and `ControlGroup` binding. A same-name replacement invocation is rejected. Initial read failure is retained as explicit evidence and leaves admission fail-closed.
- No cleanup predicate or security requirement is relaxed. Runtime worker execution on #240 was **NOT RUN**; production cleanup/recovery remains **NOT VALIDATED**.
- Next workflow expected: #241 on the exact correction commit.


## Actions #241 — typed initial D-Bus enrollment check; test fixture follow-up

- Actions run [#241](https://github.com/karyaberkah2025/aSelf/actions/runs/45988781391), commit `0ae670e41a51c704a37e697e2d4db0182a08c6a6`: static security gates **PASS**; focused pytest **FAIL**, 869 passed, 8 failed, 1 deselected. All eight failures originate in two policy-helper test fixtures and the missing-UnitPin fixture, which did not supply the newly required `identity.invocation_id` / `identity.control_group` fields or return those D-Bus properties. Runtime deployment/recovery probe was **NOT RUN**.
- The failing assertions do not indicate a production property mismatch. The helper correctly requires the enrolled invocation identity before accepting a policy read. The tests are updated to provide exact InvocationID/ControlGroup values, including D-Bus byte-array form for InvocationID, while malformed policy-property cases remain negative controls.
- No identity comparison or admission check is relaxed. Next Actions run is expected to be **#242**.


## Actions #242 — first production worker launch after typed policy fix; cleanup remains blocked

- Actions run [#242](https://github.com/karyaberkah2025/aSelf/actions/runs/45989054671), commit `771d6eb2b0dded41b33b7567651a2ef7556647eb`: static gates **PASS**; delegated systemd/Bubblewrap lifecycle **PASS**; real production worker path reached TCB finalization and **FAIL/BLOCKED**.
- Effective initial/prelaunch policy verification now passes: `initial_unit_policy_error=null`, expected and observed policy match, `systemd_unit_policy_verified=true`, `cgroup_controls_verified=true`, `verified=true`, systemd 255. The #240 typed-vs-string cumulative-flag defect is corrected.
- StopUnit JobRemoved was correlated and `result=done`, but pinned post-stop properties were `ActiveState=failed`, `SubState=failed`, `Result=timeout`. Exact failure fields: ActiveState and SubState.
- Pinned run-unit root cgroup snapshot: `populated=1`, `pids_current=3`, `cgroup.procs` at root empty, cgroup path still the same enrolled inode. This demonstrates that processes remain below the root, most likely in `DelegateSubgroup=init`; this is a hypothesis until the leaf snapshot is read.
- Worker result: `CONTAINMENT_FAILED`, exit -9, `termination_verified=false`, `cgroup_removed=false`, `TCB_INCOMPLETE:NO_VERDICT`; orphan cgroup remains under the enrolled run unit's `/init`. Scratch workspaces also remain non-empty.
- The backend's old process-local operation capability is denied after TCB restart by design; startup reaper, not a backend retry using a revoked token, owns recovery.
- **New diagnostic-only patch:** read `cgroup.events`, `cgroup.procs`, and `pids.current` relative to the already-pinned delegated `leaf_fd`, include bounded direct-PID and best-effort `/proc/<pid>/stat` state/starttime observations. This data is explicitly marked `DIAGNOSTIC_ONLY_NOT_CLEANUP_EVIDENCE`; it does not affect cleanup acceptance. Root pinned proof and pidfd remain mandatory.
- TCB service currently has `ProtectControlGroups=yes`, no capabilities, and `frontier-backend` as supplementary group. Do not add production `cgroup.kill` writes or relax `ProtectControlGroups` until a separately authorized reaper primitive and its ownership boundary are proven.
- Official systemd delegation documentation says the unit subtree below `Delegate=yes` is managed by the delegated process, while systemd manages the unit cgroup itself; official docs also define KillUnit and KillMode semantics. These references motivate, but do not yet prove, the hypothesis about why the delegated child stayed populated.
- Next run **#243** validates the diagnostic output only. A separate adversarial runtime probe must establish whether systemd StopUnit/KillMode reaches processes in `DelegateSubgroup=init` before any production kill-path change.


## Actions #243 — delegated leaf diagnostic incomplete; cleanup still blocked

- Actions run [#243](https://github.com/karyaberkah2025/aSelf/actions/runs/45990245075), commit `420e548222837be00d6ed5675033bae5fb93279c`: static security gates **PASS**; lifecycle and focused tests completed; TCB runtime deployment/recovery probe **FAIL/BLOCKED**.
- The production failure persisted: `JobRemoved=done`, unit `ActiveState=failed`, `SubState=failed`, `Result=timeout`, root cgroup `populated=1`, `pids_current=3`, root `cgroup.procs` empty, enrolled path still present. `termination_verified=false`, `cgroup_removed=false`.
- The delegated leaf diagnostic returned `FileNotFoundError: pids.current` and discarded all leaf observations due to an all-or-nothing read. This is a diagnostic implementation defect: controller files are not guaranteed to be available for every controller at the delegated leaf. It is not evidence the leaf is empty.
- Corrective change: read `cgroup.events`, `cgroup.procs`, and `pids.current` independently; preserve whichever values are available and record unavailable/malformed files under `file_errors`. Best-effort PID state/starttime remains diagnostic-only. No partial leaf data can satisfy cleanup.
- Added regression where `pids.current` is absent while `cgroup.procs` and `cgroup.events` remain readable. The next validation run is expected to be **#244**.


## Actions #244 — process states identified; root-cause investigation advances

- Actions run [#244](https://github.com/karyaberkah2025/aSelf/actions/runs/45990639691), commit `db679946b921eba4895ca71009e8f540ab70a119`: static security gates **PASS**; lifecycle/focused tests reached the real TCB runtime probe; production finalization **FAIL/BLOCKED**.
- New leaf evidence: `cgroup.events populated=1`; leaf `cgroup.procs` reported three direct PIDs `3476, 3478, 3479`; leaf `pids.current` is not exposed (`FileNotFoundError`), while run-root `pids.current=3`. Best-effort `/proc/<pid>/stat` readback reported all three in state `S` (interruptible sleep), with parent chain 3475→3476→3478→3479. This is diagnostic-only, not proof of cleanup.
- Post-stop state remains `ActiveState=failed`, `SubState=failed`, `Result=timeout`; StopUnit JobRemoved was `done`; worker pidfd/cleanup remains unverified.
- Source inspection of systemd v255 `unit_kill_context()` confirms `KillMode=control-group` uses `cg_kill_recursive()` on the unit cgroup (v255 `src/core/unit.c`, approximately lines 4901–4910); `cg_kill_recursive()` enumerates descendant subgroups (v255 `src/basic/cgroup-util.c`, approximately lines 426–481). Therefore we must not conclude merely that delegated children are outside systemd's kill path.
- Next diagnostic records exact run-unit `systemctl show`, `systemctl status`, and `journalctl -u` before any extra signal. It then performs one explicitly labelled **CI-root-only** `systemctl kill --kill-whom=all --signal=SIGKILL` diagnostic against the exact validated run-unit name, recording cgroup state before/after. This does not count as TCB cleanup success and is not wired into production.
- Expected next workflow: **#245**. Production termination/recovery remains NOT SECURITY ACCEPTED until the TCB itself proves worker pidfd exit, recursively empty pinned cgroup, path absence/removal, and durable WAL closure.


## Pre-#245 static review correction — exact run-unit matcher

- The new root-only diagnostic in commit `812d5c12161a74325dca585755b71e80505d66eb` contains an over-escaped raw regular-expression suffix for `.service`. That would skip the exact-unit journal/kill branch even for valid single-use run-unit names.
- Corrected the matcher to the unambiguous character-class form `[.]service` and added a positive/negative regression for the exact 24-hex run-unit grammar.
- This correction does not change authority, does not widen the unit prefix, and does not introduce a production kill path. #245 remains a separate immutable run of the prior SHA; the next workflow is expected to be **#246**.
