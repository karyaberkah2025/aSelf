# FRONTIER — Stop Recovery and WAL Verification

**Date:** 25 November 2026  
**Repository:** `karyaberkah2025/aSelf`  
**Branch:** `integration/source-reconciliation-2026-11-23`  
**Base:** `7942caecd2b00ea4be3c99fd12a17e3cbb1392d5`  
**Scope:** Stop recovery and WAL state-machine correctness only. No workflow was run.

## Source findings

1. `StopRecoveryCoordinator.execute()` read the WAL and called `_verify_wal_identity()` before the first `STOP_INTENT` existed. That verifier requires `STOP_INTENT`, while the existing helper `_journal_state(pre_properties)` was the method that creates it from the pinned pre-stop `NRestarts` snapshot. The call path therefore did not correctly initialize a fresh stop transaction.
2. The WAL transition table allowed `STOP_INTENT` as the first event, even though recovery requires an anchored `RUN_START_INTENT`. The verifier did not validate the first record's run ID, canonical unit name, start-intent digest, and controller nonce.
3. Direct cgroup-empty and Unit-GC cleanup paths could append `CLEANUP_VERIFIED` with a missing or invalid OOM counter. Recovery later requires a valid counter, so this could persist an unrecoverable cleanup record.
4. The coordinator constructed UnitPin internally but left it open when execution raised. Since no result returns the pin to the caller on an error, this could leak a D-Bus connection/reference.

## Changes in this commit

- Use `_journal_state(before)` to verify or create the first `STOP_INTENT` before StopUnit. Preserve whether a stop attempt existed *before* that call so the first attempt is not mislabeled as a retry.
- Require `RUN_START_INTENT` as the only valid first WAL event and validate its schema, run ID, canonical unit name, SHA-256 start-intent digest, and 64-hex controller nonce both on append and read-back verification.
- Refuse to persist direct or Unit-GC cleanup evidence unless the pinned OOM counter is an exact non-negative integer.
- Close internally created UnitPin resources on exceptional exits; successful direct cleanup still returns the live pin to the caller for its intended lifecycle.
- Add/adjust tests for initial intent ordering, invalid first event, malformed intent binding, missing OOM evidence, error-path pin closure, retry using a fresh pin, and parent inode fields in GC evidence.

## Evidence boundary

This commit is a source correction plus test changes. The tests were **not executed** in this environment because the current private branch is accessible through the GitHub connector but not mounted as a local working tree, and GitHub Actions execution is explicitly withheld by the Owner. No green test claim is made here. The tests must run locally or on an authorized runner before acceptance.

## Still OPEN / BLOCKED

- The repository includes `AnchorBroker`, `SocketMonotonicAnchor`, and a root-owned systemd service, wired into the TCB daemon. This is a separate process/UID and root-owned file store, but not a TPM/remote monotonic witness; root compromise or whole-host snapshot rollback can roll back both WAL and anchor. Runtime proof is NOT_RUN.
- Hash chaining and sequence checks cannot prevent rollback if both WAL and anchor are rolled back together. External high-water/anti-rollback semantics remain an integration requirement.
- Crash injection at every WAL fsync/CAS boundary, systemd owner restart, lost StopUnit reply, exact NoSuchUnit, Unit ABA, and real cgroup removal remain NOT_RUN.
- The active controller now wires UnitPin LoadUnit+Ref/StartUnit and StopRecoveryCoordinator/WAL. However failed-enrollment compensation after StartUnit still uses a direct UnitPin Stop path outside the durable STOP WAL, and startup quarantines unit-shaped cgroups without signed enrollment. These are open recovery paths; this commit does not claim lifecycle qualification.


## Follow-up source commits (25 November 2026)

- `55e02c080c23c11174d74116db9f4537dc0ef1a7`: preserve original OOM provenance from anchored STOP_INTENT during retry/startup recovery; verify full stop identity and parent inode in Unit-GC recovery. Tests NOT_RUN.
- `9f347cc7b2d28f0b843fbfd51c7fd6e3c50937d2` and `a8315ca42dac154f20cba45d9f32c632db601e65`: per-message UNIX socket credentials in the root WAL anchor broker prevent a different process from using a passed connected socket FD under the original SO_PEERCRED identity. Tests NOT_RUN.
- Anchor broker exists and is wired, but runtime and host/root rollback resistance remain NOT_RUN / out of scope of its current file-backed design.
