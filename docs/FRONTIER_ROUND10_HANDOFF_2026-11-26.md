# FRONTIER — Round 10 V-26 model handoff (2026-11-26)

Branch: `integration/v26-receipt-model-fault-injection-2026-11-26`

Base: `integration/actions-cleanup-regression-2026-11-25`

This round adds an isolated executable V-26 protocol model, not production daemon integration. V-26 remains OPEN.

## Files

- `sandbox/tcb_receipt_model.py` — deterministic reference state machine, receipt MAC, peer/request binding, cgroup identity evidence, injected crash boundaries.
- `tests/test_tcb_receipt_model.py` — crash/restart, replay, digest conflict, peer conflict, ambiguous effect, fsync failure, MAC tamper and evidence validation tests.
- `docs/FRONTIER_V26_RECEIPT_MODEL_2026-11-26.md` — protocol invariants, limits and benchmark translation.

## Reviewer questions

1. Is request identity canonicalization unambiguous and complete for every TCB operation?
2. Can an operation's systemd/cgroup side effect be discovered unambiguously after daemon restart?
3. Is NOT_APPLIED ever inferred from absence without authoritative evidence?
4. Does the cgroup evidence tuple suffice to re-open and verify the same cgroup directory safely?
5. Is the receipt sequence bound to the monotonic anchor and WAL chain in the production design?
6. Are finalize/abort races linearizable, and can one terminal transition win exactly once?
7. What happens if the daemon crashes between systemd job acceptance and InvocationID/cgroup observation?
8. Are key rotation and boot-ID changes handled without accepting stale receipts?

## Required independent adversarial work

Qwen/Claude should review the complete three files and return concrete counterexamples or patch proposals. Source links alone may not be accessible to private-repository reviewers; provide file text directly if they lack access.

## Required validation

```bash
python -m pytest -q tests/test_tcb_receipt_model.py
python -m pytest -q
```

A green model test suite is not V-26 production PASS. Live daemon/controller WAL and systemd fault injection is still required.
