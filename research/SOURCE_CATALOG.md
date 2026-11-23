# FRONTIER Source and Evidence Catalog

**Snapshot:** 23 November 2026  
**Purpose:** tell GPT and Qwen what source/evidence artifacts already exist, so nobody asks the owner to resend known material or treats a recovered archive as live source.

| Artifact | What it contains | Evidence class | Important limitation |
|---|---|---|---|
| `FRONTIER_MASTER_PROGRESS_RECAP_2026-11-23.md` | Consolidated project history, branch/commit/run references, E1–E6, sandbox/TCB, RT/AEDA | Recovered Library record | Summary; original source/logs remain authoritative |
| `FRONTIER_MASTER_RESEARCH_ENGINEERING_REGISTRY_v0.1.0.md/.json` | 79 IDs incl. placeholders, 22 source records, 14 architecture rules, 30 findings, 64 test specs | Reconstruction candidate | Not owner-ratified; one source record memory-only |
| `FRONTIER_ASELF_INVENTORY_FINDINGS_2026-11-20.md` | 65-file FP02 snapshot inventory and missing-module analysis | Recovered archive inspection | Not exact latest live GitHub checkout |
| `FRONTIER_PROGRESS_LOG_2026-11-20_LIVE_RECON_JUNIT_GUARD.md` | Earlier live main HEAD and 19-file inventory report, CI/JUnit continuity | Historical live inspection record | Revision differs from 65-file snapshot |
| `FRONTIER_PROGRESS_LOG_2026-11-20_F001.md` | F-001 preflight status and Phase B approval | Progress record | Does not itself prove current source integration |
| `FRONTIER_PHASE_B_KICKOFF_2026-11-20.md` | Owner-approved future Supervisor Durable Admission Registry workstream, B0–B5 plan | Owner decision recorded in handoff | B0 source reconciliation was blocked; B1/B2 not ratified |
| `FRONTIER_GPT_QWEN_MASTER_HANDOFF_2026-11-20_v2.md` | Team roles, architecture, evidence and Qwen tasks | Recovered handoff | Historical state; reconcile against later recap |
| `FRONTIER_CONTINUITY_2026-11-20.md` | Architecture principles, data provenance, Qwen confidentiality caution | Continuity record | Product terms must be rechecked before source sharing |
| `FRONTIER_aSELF_exact_source_recovery.txt` | Recovered source text including workflow and source modules | Recovered source artifact | Must verify path/commit/hash against live HEAD before import |
| `FRONTIER_dongOw_additive_reconstruction.patch` | Large additive reconstruction proposal for protected baseline | Patch proposal | Not proof of application or acceptance; do not apply blindly |
| `FRONTIER_CGROUP_V2_PATCH_REVIEW_2026-11-18.md` | cgroup cleanup and runtime patch review | Review record | Scope is historical candidate source |
| `FRONTIER_E6_AUDIT_AND_RESEARCH_REPORT.md` | E6 model, invariants, finite validations and limitations | Research report | Reconstructed model, not machine-checked proof or canonical source |
| `PROJECT_MASTER_BRIEF.md` | Option B/product thesis and project scope | Project brief | Reconcile older terminology against current architecture |
| `FRONTIER_PROGRESS_LOG_2026-11-20_F001.md` | Bubblewrap help truncation false negative and strict blockers | Progress record | Strict lifecycle remained blocked; no worker payload execution |

## Retrieval rule

The items above are already present in the project Library. Before requesting anything from the owner, GPT/Qwen must search the Library and current repository first. Request only exact missing live source or access that cannot be recovered from these records.

## Source confidentiality

The source recovery text, unpublished threat models, and raw experiments may contain proprietary material. Do not forward complete source dumps to hosted consumer Qwen until owner confirms applicable data terms and controls. Use the public-to-the-collaboration documentation and non-sensitive metadata first.
