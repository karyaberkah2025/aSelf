# Research and Engineering Evidence Status

**Snapshot:** 23 November 2026  
**Registry status:** reconstruction candidate, not owner-ratified.

## Executive position

FRONTIER has substantial bounded synthesis research, a significant Linux sandbox/TCB engineering prototype, component-level tests, and real cgroup-v2 kernel resource-enforcement evidence. It is **not integrated end-to-end, not security-accepted, not production-ready, and not yet a complete Provably Correct Development OS**.

## Research Core

| Track | Status | Evidence boundary |
|---|---|---|
| E1 | Historical baseline | Reported task results; original benchmark not standardized |
| E2 | Historical DP redesign | Original canonical source/harness missing; later E4 disproved earlier completeness claim |
| E3 | DSL capability finding | Pad was predeclared; reported 80/80 is historical |
| E4 | Corrective audit | Brute-force classes P 70 vs DP 7, Q 34 vs 3, R 25 vs 2; no budget hit |
| E5 | Partial formalization | Reconstructed executable model, not canonical engine |
| E6 | PARTIAL_SUCCESS | Finite differential checks and OPEN-1 witness; not machine-checked proof |

## Security/runtime evidence

- CPU throttling, PID denial, and memory cgroup OOM kill were observed through kernel counters on Ubuntu 24.04/cgroup v2 (historical run 44774024980).
- APT package provenance and FD-pinned execution/path replacement checks were exercised (historical run 44776620697).
- RT2-02 sibling-cgroup migration false-clean reproduced (run 44784974364).
- RT-75 process-group escape false-clean reproduced (dongOw run 44999220852).
- RT-90 TCB post-StopUnit InvocationID validation failed (run 45091386168).
- Later TCB PR prototype: 34 unit tests passed; live probes 5 PASS, 2 FAIL, 1 BLOCKED (run 45100918947).
- CI-JUNIT-001: owner-provided GitHub Actions result reported 27 verifier regression tests passed. This is verifier regression evidence, not strict lifecycle acceptance.
- Candidate strict-lifecycle baseline commit `8e05037b04dc96827fdf19ad36a89e59760a4ef4` had a green Ubuntu 24.04 workflow run 44767430137. This is a candidate CI result, not proof of every production security property.

## Evidence not to overstate

- E6 finite checks are not machine-checked proofs.
- Candidate M1 Gate 2F tests are not live integration; Gate 2R source/spec/tests remain missing.
- M2 production key custody/revocation/rotation/replay is not established.
- M3 is unknown; M4 is mock-only with adversarial failures.
- The 64 architecture/evidence acceptance tests in the recovered corpus are SPECIFIED_NOT_EXECUTED / NOT_RUN.
- Strict end-to-end Linux lifecycle acceptance remains open.
- Novelty is not established; prior art includes PBE, finite DSL synthesis, and observational-equivalence pruning.

## Current high-priority blockers

1. Complete process-tree termination and false-clean oracle correctness.
2. TCB systemd unit identity and post-stop verification.
3. Durable lease/WAL integration and crash/restart recovery.
4. Remove worker access to privileged systemd control operations.
5. One reconciled integration baseline with exact source lineage.
6. Strict Linux end-to-end run on a suitable isolated VM with cgroup v2, namespaces, Bubblewrap, seccomp, and AppArmor.
7. Reconnect trusted execution/evidence to the original Option B research and product lanes.

## Source of truth

This document is a reconstruction summary. The original run artifacts, source commits, logs, and recovered Library documents remain authoritative for their respective evidence. Historical identifiers and SHAs are pointers, not proof that their contents have been imported into this repository.