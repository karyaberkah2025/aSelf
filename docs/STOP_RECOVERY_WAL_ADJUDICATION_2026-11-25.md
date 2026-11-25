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

- `StopRecoveryJournal` defines a `MonotonicAnchor` protocol only. The repository still needs a production anchor implementation in an independent trust domain; the in-memory anchor in tests is not production evidence.
- Hash chaining and sequence checks cannot prevent rollback if both WAL and anchor are rolled back together. External high-water/anti-rollback semantics remain an integration requirement.
- Crash injection at every WAL fsync/CAS boundary, systemd owner restart, lost StopUnit reply, exact NoSuchUnit, Unit ABA, and real cgroup removal remain NOT_RUN.
- Full controller integration and startup recovery remain separate work; this commit does not claim lifecycle qualification.
