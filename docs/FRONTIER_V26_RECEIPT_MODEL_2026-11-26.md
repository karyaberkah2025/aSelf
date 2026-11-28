# FRONTIER V-26 receipt recovery — executable protocol model (2026-11-26)

## Scope

This change adds a **reference model and fault-injection tests only**. It does not change the live TCB daemon/client protocol, WAL, systemd mutations, or cgroup-FD delivery. The production V-26 status therefore remains OPEN.

The model is intentionally separated from production until the protocol invariants and failure semantics have survived independent review.

## Protocol invariants under test

1. A 128-bit request ID is bound to canonical request digest, operation, and exact peer PID/UID/GID.
2. A reused request ID with a different digest, operation, or peer is rejected.
3. A durable INTENT precedes any side effect.
4. An external side effect is idempotently discoverable by request ID during recovery.
5. An ambiguous effect becomes BLOCKED; the model never retries it or fabricates VERIFIED.
6. A durable RESULT precedes response delivery. Reply loss replays the identical receipt.
7. Receipt MAC binds request identity, operation, authenticated peer PID/UID/GID, outcome, journal sequence, boot identity, and cgroup evidence.
8. Cgroup recovery evidence contains re-openable identity fields (boot ID, unit, InvocationID, device, inode, cgroup ID, cgroup2 filesystem magic, and run-derived systemd unit name), never a raw FD number.
9. Fsync failure poisons the journal model and prevents subsequent mutation.

## Fault injection points

- `after_intent_fsync`
- `after_effect`
- `after_result_fsync`
- `before_response`
- injected INTENT fsync failure

The test harness simulates daemon restart by replaying the durable event list while preserving the external effect store. This is a protocol-model experiment, not proof that the current production WAL/systemd controller can recover these states.

## Run

```bash
python -m pytest -q tests/test_tcb_receipt_model.py
python -m pytest -q
```

## Explicit limitations / next implementation gate

- Replace the in-memory journal with the production fsync-backed WAL and monotonic anchor.
- Specify atomic append, torn-write detection, sequence/hash-chain validation, key rotation, and boot-ID policy.
- Implement systemd reconciliation for each operation; `enroll` must re-open the cgroup directory by a trusted path and verify filesystem magic, device/inode, cgroup ID, unit InvocationID, and boot ID before sending a newly opened FD.
- A missing unit after durable INTENT is NOT_APPLIED only if absence is proven against the authoritative systemd/cgroup state; otherwise it is UNCERTAIN.
- Inject process death and I/O faults against the actual daemon/controller in a disposable target-kernel VM.
- Do not mark V-26 complete until live TCB integration, mutation tests, crash matrix, and target-kernel evidence pass.

## Benchmark lessons translated into tests

- OpenAI Codex: establish filesystem/namespace restrictions before applying the final worker seccomp policy; isolate network namespace and route permitted traffic through a supervisor-controlled proxy rather than exposing host networking.
- Anthropic: filesystem and network isolation must be evaluated together; prompt-injection scenarios are attack generators, not proof of boundary enforcement.
- Google Cloud Run: read-only root, no inherited parent environment/secrets/metadata credentials, and default-deny egress are explicit sandbox properties worth converting into FRONTIER preflight assertions.

References:
- https://openai.com/index/inside-the-codex-sandbox/
- https://www.anthropic.com/research/claude-code-sandboxing
- https://www.anthropic.com/research/how-we-contain-claude
- https://docs.cloud.google.com/run/docs/securing/security
- https://docs.cloud.google.com/run/docs/reference/sandbox-cli
