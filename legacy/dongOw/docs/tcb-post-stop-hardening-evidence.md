# TCB post-stop lifecycle hardening — evidence status

## Scope

This branch adds two fail-closed building blocks and their regression tests:

- `sandbox/tcb_post_stop.py`: pure classifier for direct post-stop verification versus verified systemd garbage collection.
- `sandbox/safe_probe_dir.py`: private probe-directory helper using pinned directory/file descriptors, single-component child names, no-follow opens, inode identity checks, and conservative cleanup.
- `tests/test_tcb_classifier.py` and `tests/test_safe_probe_dir.py`: unit and adversarial regression coverage.

These modules are **not yet wired into the production TCB supervisor or the live lifecycle harness**. A green unit-test run is not evidence that the runtime enforcement path is active.

## Local test evidence

The Claude-supplied seven-test suite was reproduced. An adversarial test then demonstrated that its original `SafeProbeDir.add_file("../escaped", ...)` wrote outside the probe directory. The classifier also accepted an internally inconsistent direct-verification observation where the cgroup FD was dead and the path absent.

The hardened implementation rejects path traversal and absolute child paths, holds file FDs open to prevent inode reuse during cleanup checks, and requires direct verification to observe an empty pinned FD plus the same cgroup inode. GC verification requires the FD to be dead and the path absent.

Local sandbox result after hardening: **14 tests passed**, including the 23,328-observation classifier enumeration and new path traversal, replacement-file, symlink, and directory-swap tests. This is local unit evidence only; it is not a GitHub Actions result or a live systemd result.

## Live systemd/cgroup evidence — Run #49

Run: https://github.com/endoweers-dotcom/dongOw/actions/runs/45100918947

The GitHub-hosted runner is a real systemd 255.4 host with a system bus and writable cgroup v2 mount. The live probe ran 34 unit tests successfully and validated the JUnit report before executing the live checks.

| Probe | Result | Evidence |
|---|---|---|
| LT1 — Ref then StopUnit | PASS | Unit stayed loaded, InvocationID remained identical, ActiveState became inactive; cgroup control FDs detached and path disappeared |
| LT2 — StopUnit without Ref | PASS | GetUnit returned NoSuchUnit; cgroup path disappeared; pinned control FDs returned ENODEV |
| LT3 — raw ABA | FAIL / vulnerability reproduced | systemd accepted same unit name after GC; InvocationID changed; cgroup inode changed 6942 → 7004; classifier returned BLOCKED_IDENTITY_REUSED |
| LT3_LEASE — lease/WAL prototype | PASS / MODEL_ONLY | WAL record verified after reopen; duplicate unit reservation rejected; worker UID 1001 received EACCES reading the journal; classifier returned TERMINATED_VERIFIED_GC |
| LT4 — TCB daemon recovery | BLOCKED | No authoritative TCB daemon/service implementation exists in this repository |
| LT5 — current backend worker | FAIL | worker UID 1001 could call GetUnit; Ref and StopUnit were denied by polkit |
| LT5_CONFINED — systemd service isolation prototype | PASS / MODEL_ONLY | systemd-run service with NoNewPrivileges, empty capability sets, PrivateNetwork, PrivateTmp, ProtectSystem=strict, ProtectControlGroups and InaccessiblePaths could not connect to the system bus |
| LT6 — cgroup inode reuse | PASS | 10,000 create/delete cycles; 10,000 unique inode values on this runner/kernel |

Live JSON SHA-256: `33de3ecaba8d30e8154cd6c6627e3fd9f72a8e1d2a5e63fb839bcaf677bbc40e`.
Artifact ZIP digest: `sha256:f3de24506463a71fde7376421e8f8c8d0441848dec495088b4ccdde2e0c122ab`.

## Enforcement boundary

The lease/WAL module is implemented and tested as a prototype, but the production TCB runtime does not yet call it before StopUnit. Likewise, the systemd confinement profile is proven in an ephemeral transient unit but is not yet the execution path used by SandboxExecutionBackend. Therefore LT3_LEASE and LT5_CONFINED are prototype evidence, not production ENFORCED status.

LT3 raw ABA and LT5 current-backend failures remain intentionally visible. LT4 cannot be completed until a real TCB daemon and its restart/recovery path exist. No production policy or frozen main baseline was changed.

## I1–I10 and Run #575

The handoff text defines I8 as single-use unit naming and I9 as pre-stop WAL sealing, but does not supply the full I1–I10 requirement definitions. I8 and I9 now have tested prototypes but remain **MODEL_ONLY** until integrated into the trusted runtime and verified from independent raw evidence. I1–I7 and I10 cannot be mapped responsibly without their authoritative definitions.

Run #575's requirement to report all 10 VMs, select only by predeclared fingerprint, and require every qualified VM to pass remains outstanding. No VM results are claimed in this branch.
