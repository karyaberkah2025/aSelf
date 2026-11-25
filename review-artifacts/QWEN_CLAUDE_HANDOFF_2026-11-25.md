# FRONTIER — Qwen / Claude Adversarial Handoff

Review target: karyaberkah2025/aSelf, branch integration/source-reconciliation-2026-11-23, HEAD 633e04156b83e605b536489ccdad5230fbcd01a2.

## Review objective

Perform an adversarial source review of the current anchored Stop/WAL path and the selectively ported security components. Do not approve based on commit messages, design prose or historical branch tests. Read the exact source at the target commit. Tests added after the 468/35 security-branch snapshot have NOT been run.

## Source commits to inspect

- 8d4599487a3a7f6ad4728c9cfb2f1f654650c756 — first RUN_START_INTENT enforcement, StopRecoveryCoordinator initialization, OOM cleanup gating, UnitPin exception close.
- 55e02c080c23c11174d74116db9f4537dc0ef1a7 — preserve anchored pre-stop OOM provenance during retry/startup recovery; validate Unit-GC identity.
- f49491dce7bcd9e7aa81f6b1278ed3417a6921ed — EBADF/ESTALE from pinned cgroup proof FDs becomes UNKNOWN, not DEAD.
- 9ab17dd91c140fc4e3f129420f5505cdeaa076d9 — persist START_JOB_DONE between RUN_START_INTENT and STOP_INTENT; validate exact sender/job/unit/result.
- 755d46e766c844c4a955e9ed324188f90353597a — final observation requires StartUnit evidence and the complete six-event direct cleanup WAL.
- bf624fba0c75b3855488fac8e9bd21607fadd88c — per-message SCM_CREDENTIALS validation in the root WAL anchor broker; rejects passed connected socket FDs from a different process.
- de1799230ce5cc5eff0118f6140ebaf1dd75fb46, 68f1f9afed6a9cdba1300743d75d50a65fa0815d, ff100f4261e27d0d681d03e3b139272cd4209e1f, e359910609aaaa962b153e59dcc7aa86e2616f89, 70077c99fcc812497e94fe1d4c54348418ad4caf — guarded probes, static gates, FD/clone3 hardening, tests and review artifacts ported from security branch.

## Required adversarial questions

1. WAL transitions: is RUN_START_INTENT -> START_JOB_DONE -> STOP_INTENT strictly enforced on append and replay? Can any crash window or malformed event bypass the expected order?
2. Start job proof: are sender, job path, unit name and result bound to the pinned systemd owner? What happens when StartUnit reply or JobRemoved is lost, or systemd restarts between start and stop?
3. Stop replay: does a retry always reuse the original STOP_INTENT.oom_kill_count_before rather than a later counter read? Are bool, negative, absent and changed counters rejected correctly?
4. Unit-GC: can NoSuchUnit, absent cgroup path, root/parent inode, Stop job path, post-stop properties and cleanup counter be substituted or raced? Does timeout/AccessDenied/bus loss remain BLOCKED?
5. Descriptor semantics: does EBADF/ESTALE always remain UNKNOWN? Are any other local FD errors being misclassified as kernel cgroup death?
6. Anchor broker: does SO_PASSCRED cover the first packet race? Is exactly one SCM_CREDENTIALS required per message? Can SCM_RIGHTS, duplicate credentials, a passed socket, or a process fork bypass the check? Does the fork regression test actually exercise the accepted-connection SO_PEERCRED mismatch?
7. Threat boundary: distinguish TCB-UID compromise from root compromise and whole-host snapshot rollback. Do not call the file-backed root broker TPM-grade anti-rollback.
8. Branch reconciliation: compare security/sandbox-hardening-2026-11-25 (e09f23ec...) with integration HEAD. Identify controller/UnitPin/run-envelope semantics that must be merged, not copied wholesale.
9. Missing paths: failed enrollment after StartUnit still compensates with direct UnitPin stop outside durable STOP WAL; start timeout/lost reply remains RUN_START_INTENT-only and quarantined. Propose a fail-closed recovery state machine without killing ambiguous units.
10. Tests: identify exact node-ID additions/removals, missing negative controls, mutation tests, and all tests that must be executed before qualification.

## Evidence and restrictions

- Current integration HEAD has not been tested after the recent source changes. Do not describe the security branch's 468 passed / 35 skipped / 503 node IDs as results for this branch.
- Static checks, pytest, Jeepney D-Bus tests, disposable Ubuntu 24.04/systemd255 probes, RT2-02 and RT-75 negative-control reruns remain NOT_RUN for this current source tree.
- No GitHub Actions may be run. Owner authorization is required for every future workflow/runtime execution.
- No changes to main, branch protection, legacy endoweers repository, deployment or paid services.

Return findings as CONFIRMED / DISPROVED / INFERRED / NEEDS_EVIDENCE, with exact path+line and a concrete counterexample/test proposal. Avoid introducing a replacement architecture unless the existing design is demonstrably unsound.
