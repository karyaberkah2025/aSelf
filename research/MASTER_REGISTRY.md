# FRONTIER Master Research & Engineering Registry

**Version:** 0.1.0 reconstruction candidate  
**Snapshot:** 23 November 2026  
**Status:** NOT OWNER-RATIFIED

This registry indexes recovered identifiers and evidence. It does not replace source code, original specifications, raw logs, or owner decisions.

## Status vocabulary

- SPECIFIED: written design exists; implementation is not implied.
- CANDIDATE: source/patch exists; live integration or acceptance may be missing.
- TESTED_NOT_INTEGRATED: tests ran on isolated/reconstructed candidate.
- NOT_RUN / BLOCKED / SKIPPED: never PASS.
- OWNER_RECALLED_UNVERIFIED: identifier recalled without recovered definition.

## Recovered families

| Family | Scope | Current position |
|---|---|---|
| E1–E6 | Synthesis, DSL semantics, completeness, reachability, impossibility | Bounded research; E4 corrected prior false completeness claim; E6 partial success |
| A2/A2.1 | Canonical identity, hashing, semantic/source manifests | Candidate artifacts; independent closure not established |
| X-01…X-03 | Runtime/version and source/test identity gates | Specified; not passed in 17 Nov snapshot |
| P0-01…P0-06 | Transaction, witness/BFT, journal, agent containment, revocation, receiver | P0-01/P0-02 specified; P0-03…06 open; none implementation-closed |
| Gate 2D/2E/2F | M1 Git/source binding | Candidate history; Gate 2F reconstructed tests, live integration unverified |
| Gate 2G–2R | Grant binding, authorization, snapshot role separation | Broad scope recovered; individual gates incomplete |
| Gate 2J/2K/2P | Owner-recalled gate identifiers | Definitions not recovered |
| Gate 2R | Descriptor-relative SealedSourceGrant, openat/O_NOFOLLOW | Canonical source/spec/tests missing |
| Gate 2X | M4 snapshot/lease mock harnesses | Round12 passed 5/9, failed 4/9 adversarial expectations |
| T-01/T-02/T-03 | cgroup v2 test fixes | Candidate test pass reported; real enforcement not established |
| AC-01…AC-24 | Acceptance criteria | Original register not recovered |
| M1–M4 | Security modules | M1 candidate; M2 interface/test doubles; M3 unknown; M4 mock-only |
| SR-10…SR-85 | Security requirements | Full register missing; SR-81/82 harnesses recovered |
| F-series | Findings | F-001 established; full register missing |
| RT-90/33/31 | TCB lifecycle/systemd | Partial context; RT-90 blocked on systemd evidence |
| R3/R4 | Architecture review | R4 draft accepted as review input; architecture closure not approved |
| R / RX | Possible families | R1/R2 and RX definitions not established |

## Research Core E1–E6

| ID | Subject | Result and limitation |
|---|---|---|
| E1 | Beam search | Historical 60/60 invoice-code report; benchmark not standardized |
| E2 | Cross-example offset DP | Historical 60/60 and ~92x report; canonical source/harness missing; completeness later disproved |
| E3 | DSL capability gap | Predeclared Pad enabled reported 80/80; not autonomous operator invention |
| E4 | Completeness audit | Brute force vs DP classes: P 70/7, Q 34/3, R 25/2; budget not hit |
| E5 | Bounded formalization | Reconstructed model; not canonical engine or machine-checked source proof |
| E6 | Synchronized reachability | PARTIAL_SUCCESS; finite checks and OPEN-1 witness, not machine-checked proof |

E6 reported 5,194 VWB/DFS target pairs with zero mismatch, 291,919 J/K transport programs with zero mismatches, and 4,423 K-prime witness programs with zero mismatches. These checks are bounded to a reconstructed model.

## P0 architecture workstreams

| ID | Workstream | Status |
|---|---|---|
| P0-01 | Durable Transaction | TP-01 specified; engine/deployment profile missing |
| P0-02 | Witness & BFT Semantics | WS-01 specified; implementation gates open |
| P0-03 | Journal Semantic Validation | Open |
| P0-04 | Multi-Agent Containment | Open |
| P0-05 | Distributed Revocation | Open |
| P0-06 | External Receiver Contract | Open |

## Gate and module lineage

- Gate 2D/2E/2F: source binding, manifests, drift, Git configuration hardening. Gate 2F candidate is not live-integrated.
- Gate 2R: descriptor-relative grant/filesystem contract; do not merge conceptually with Gate 2F.
- Gate 2X: snapshot/lease mock family; separate from Gate 2P.
- M1: Gate 2F candidate; Gate 2R definition drift open.
- M2: signer/verifier interface and test HMAC doubles only; production key custody/revocation/rotation/replay unproven.
- M3: authoritative definition/API missing.
- M4: mocked harnesses; Round12 has four adversarial failures.
- F-001: Bubblewrap help truncation false negative; preflight fix reported, strict lifecycle remains blocked.

## Security findings to preserve

- RT2-02 sibling-cgroup migration false-clean reproduced (run 44784974364).
- RT-75 process-group escape false-clean reproduced (dongOw run 44999220852). Run 44995964002 is not valid proof; raw metrics conflict with its label.
- RT-74 process-group oracle unsound in both directions.
- RT-90 post-StopUnit InvocationID validation failed (run 45091386168); do not weaken fail-closed check.
- TCB prototype: 34 unit tests passed; live probes 5 PASS, 2 FAIL, 1 BLOCKED (run 45100918947).

## Unresolved identifiers and discrepancies

- AC-01…AC-24: original definitions missing; reserve IDs without inventing criteria.
- Gate 2P, 2J, 2K: definitions missing.
- T0: unresolved; do not conflate with cgroup T-02.
- P2 severity is not Gate 2P; Gate 2X is separate.
- R3/R4 review does not establish a standalone R1/R2 series.
- Corpus reports 24 TP/WS tests in one change summary but current TP/WS test inventory has 27 (12 TP + 15 WS). Preserve discrepancy.
- Recovered P0 corpus lists 64 acceptance-test specifications, all SPECIFIED_NOT_EXECUTED / NOT_RUN (37 baseline + 12 TP + 15 WS).

## Source inventory

The 23 Nov master registry identified 22 source records. Key recovered items include:
- FRONTIER project continuity 17 Nov;
- E6 audit/research report;
- project master brief;
- Phase B alignment/reconciliation and B0 update;
- R3/R4 reconciliation decision;
- cgroup v2 patch review;
- P0 specification package;
- engineering evidence corpus v0.1.2 and README;
- TP-01 and WS-01 specifications;
- GPT internal review and Qwen adversarial mandate;
- A2.1 identity source and tests;
- 20 Nov continuity and GPT/Qwen handoff;
- two Qwen patch-text artifacts (patch proposals, not integration proof);
- one RT snapshot that is memory-only, not a recovered source file.

Recorded SHA-256 values and exact locators are preserved in the source master registry in the ChatGPT Library. These are recovered Library artifact hashes, not proof of equality with live GitHub files.

## Next recovery sequence

1. Recover AC-01…AC-24 original definitions.
2. Recover Gate 2P/2J/2K and T0.
3. Restore full SR-10…SR-85, SAM and F-series.
4. Resolve Gate 2F vs Gate 2R and recover M3.
5. Add exact RT source/branch/run evidence and resolve R-family lineage.
6. Freeze the identifier map; trace every edge as SOURCE_PROVEN or HYPOTHESIS.

**Registry discipline:** preserve what was done, preserve what failed, and continue only where evidence leaves a real open question.