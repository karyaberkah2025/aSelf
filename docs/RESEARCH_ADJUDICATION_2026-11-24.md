# FRONTIER — Research and Adversarial Finding Adjudication

Date: 24 November 2026  
Target: karyaberkah2025/aSelf, review branch integration/source-reconciliation-2026-11-23  
Evidence boundary: read-only historical source, local tests, GitHub commit verification and official kernel/systemd API documentation. No Actions or VM runtime.

## Review lineage

The 36-file candidate patch e928093d... was built against tree a0e4f08... / commit 9c99994..., not the review branch after review documents were committed. Q-905 is confirmed by git apply --check reproduction. The older 30-file patch predecessor is unavailable; Q-904 remains UNKNOWN. Do not claim the 36-file patch is its superset.

The first Qwen bytecode/AST snippet is wrong: module-wide binding aggregation lets a local assignment in g() hide an undefined global used in f(), and does not prove per-function definite assignment for LOAD_FAST. The supplemental symtable checker scopes module bindings correctly but is not an independent replacement for Pyflakes. Q-101 aggregate counts did not prove preservation of historic pytest node IDs; the 497-node manifest is a forward-looking baseline only.

## Confirmed / partially addressed findings

- Q-1002/C-02: committed UnitPin and JobRemoved helper pin the unique D-Bus owner, correlate sender/unit/job path/result, and reject malformed or non-done exact jobs.
- Q-1003: a strict capacity-32 queue buffers signals received before StopUnit reply reveals the job path. Overflow raises; it never silently evicts.
- Q-1006: the TCB client receives ancillary FDs with MSG_CMSG_CLOEXEC, requires exactly one descriptor, marks/checks it non-inheritable and closes all descriptors on rejected responses. Full launcher/worker/SCM_RIGHTS inventory remains open.
- Q-1001/C-01: not repaired. Active controller still starts through systemctl before durable START_INTENT and before Unit object pinning.
- Q-1008/Q-1009: startup recovery and rollback-safe journal remain incomplete. A hash chain alone cannot detect tail truncation without an external high-water anchor.
- Q-1010: main branch protection remains UNKNOWN; private API returned 403.

## Cgroup corrections against official kernel documentation

Linux kernel cgroup-v2 documentation specifies that zombie processes do not appear in cgroup.procs; cgroups containing only zombies are considered empty for removal; cgroup.kill handles concurrent forks and migrations within its subtree; cgroup.kill is available on non-root cgroups and unsupported for threaded cgroups.

Therefore Q-1004's claim that zombie-only cgroups necessarily remain populated is unsupported. Q-1005's userspace retry-loop recommendation for general fork races is also unsupported by the kernel contract. Threaded-cgroup behavior and target-kernel counter consistency still require Ubuntu 24.04 measurement.

Source: https://docs.kernel.org/admin-guide/cgroup-v2.html

## Systemd 255 API facts and remaining uncertainty

Official systemd 255 docs state LoadUnit can load an unloaded unit from disk, StartUnit returns an asynchronous job, and race-free start observation requires Subscribe/JobRemoved match before StartUnit plus exact matching on the returned job. JobRemoved results include done, canceled, timeout, failed, dependency and skipped. Unit objects expose Ref/Unref.

This supports a pre-start LoadUnit/Ref experiment; it does not prove InvocationID survives fast exit. See docs/SYSTEMD_RUNTIME_DESIGN_ADJUDICATION_2026-11-24.md.

Source: https://www.freedesktop.org/software/systemd/man/255/org.freedesktop.systemd1.html

## Test and environment status

- Related targeted local modules: 59 passed, 15 skipped.
- One full local candidate run completed 467 passed, 30 skipped with plugin autoload disabled; a later full rerun timed out.
- Local candidate collection manifest: 497 exact forward-baseline node IDs; historic continuity remains unknown.
- compileall and supplemental symtable checker passed locally.
- Pyflakes: BLOCKED; package unavailable.
- Jeepney 0.9.0 D-Bus integration: NOT_RUN (15 skips).
- Disposable Ubuntu 24.04/systemd255 probe: NOT_RUN.
- No GitHub workflow run was authorized or performed.

Phase 11.1 remains PARTIAL/BLOCKED. No full lifecycle qualification or production readiness is claimed.
