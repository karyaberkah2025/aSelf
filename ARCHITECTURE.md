# FRONTIER Architecture Baseline

**Architecture status:** reconstructed target architecture; not owner-ratified in full and not yet mapped to an integrated codebase.

## 1. Product definition

FRONTIER targets a **Software Development OS / Provably Correct Development OS (Option B)**. The intended system connects declared specifications and contracts to synthesis, controlled execution, independent verification, and durable evidence. Code generation alone is insufficient: the system must make the boundaries of correctness, completeness, authority, and evidence explicit.

## 2. Product lanes

### Lane R — Research & Core Engine
- DSL and synthesis semantics.
- Search algorithms and bounded completeness.
- Formal models, invariants, impossibility results, and proof/certificate formats.
- Independent evaluator/verifier.
- Canonical identity and semantic/source manifests.
- Evidence grading, provenance, and research registry.

### Lane P — Software Development OS
- Project/workspace lifecycle.
- Specification and contract registry.
- Content-addressed artifact store.
- Synthesis and candidate management workspace.
- Verification center and evidence viewer.
- Engineering workflow, review, approvals, and release records.

### Cross-cutting runtime/security
- Trusted control plane and untrusted execution plane.
- OS/VM isolation, worker containment, cgroup resource control, namespace and syscall policy.
- Source sealing, authorization, trusted binary provenance, TCB, leases, revocation, recovery, and audit.
- Shared by Lane R and Lane P; not a third product lane.

## 3. Logical layers

1. **Specification layer:** immutable/versioned contracts, assumptions, domains, acceptance criteria, and explicit unknowns.
2. **Identity/provenance layer:** canonical serialization, content hashes, source identity, tool identity, environment identity, and lineage.
3. **Research/synthesis layer:** candidate generation with explicit search bounds and semantics.
4. **Execution layer:** isolated, capability-limited execution of untrusted artifacts.
5. **Verification layer:** independent oracle/evaluator, test evidence, proof checking, and counterexample handling.
6. **Evidence layer:** append-only event/evidence records, artifact references, status semantics, and owner decisions.
7. **Product workflow layer:** workspace, collaboration, review, approvals, and delivery.

This is a target decomposition. Actual module boundaries must be reconciled against recovered source and import graphs before implementation.

## 4. Trust boundaries

- Agents, model outputs, generated code, plugins, worker processes, and user-provided payloads are untrusted.
- Control-plane authority must not be inherited by workers.
- Execution-plane compromise must not grant repository, signing, policy, or systemd authority.
- An observed process exit is not proof of complete process-tree termination.
- A successful unit test is not proof of kernel enforcement or end-to-end security.
- An evidence record is not independent if its verifier trusts the same mutable source that produced it.

## 5. Core architectural invariants

- Least privilege and explicit capability grants.
- Bounded authority and minimized blast radius.
- Control plane / execution plane separation.
- Fail closed on missing prerequisites, ambiguous identity, invalid evidence, or incomplete cleanup.
- Preserve forensic artifacts when termination is not positively verified.
- Bind claims to exact source, tool, suite, environment, and semantics identities.
- Distinguish candidate, integrated, tested, independently verified, and owner-accepted states.
- Prefer mature, simple components over bespoke infrastructure without a measured need.

## 6. Integration rule

No recovered source file is considered integrated merely because it exists in a ZIP, Library artifact, branch, PR, or candidate patch. Before promotion: inspect the exact source, map imports/call sites, compare API contracts, preserve provenance, run the relevant available tests, obtain adversarial review, and record the exact commit/evidence.