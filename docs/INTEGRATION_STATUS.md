# Source Reconciliation Integration Status

**As of:** 24 November 2026  
**Repository:** karyaberkah2025/aSelf (private)  
**Branch:** integration/source-reconciliation-2026-11-23  
**Current branch HEAD:** bdb02a12589da90d9abbf9a6f24bd2939c897cc3  
**Current tree:** 1b14b8bca2b299b24cd8a7afb7a1fbd155d20c47  
**main HEAD:** f1ee0fa975531f7044e6805f8c71c95ff5b88f8a (unchanged)  
**Phase 11.1:** PARTIAL / BLOCKED

## Source identity and repository lineage

The new aSelf repository and historical endoweers-dotcom/aSELF- are separate private repositories. Read-only access to the old aSELF- was restored through its separate linked GitHub connection:

- old aSELF-/main: 766edf769e2184e4764667fe20d0a9751478b8d7;
- old aSELF-/engineering/rt90-aeda-kill-closure-2026-11-22: 46d70f2ecd70ca17333926235b58449089773fdc;
- RT90 TCB controller blob: 066041f76a301c39811a8274e7c7be3f220cce59.

No write was made to old aSELF- or dongOw. The source archive used for the local candidate matches Git tree a0e4f08c8b51c5d1967f660abc7fe658e3a2f522 at new-repo commit 9c99994. The original 36-file patch e928093d... predates the review docs and is not applicable to later base without rebase; Q-905 is confirmed. The older 30-file patch remains unavailable, so no superset claim is made.

## Engineering changes committed

1. 2cb4837758485c705219ffd81f0d93ca4e12e690 — TCB client verifies exactly one SCM_RIGHTS descriptor, requests MSG_CMSG_CLOEXEC, sets/checks non-inheritable state, and closes all received FDs on rejected responses.
2. 44d8acb7fb1ee08ca8eec9d817f442f762952494 — stdlib JobRemoved contract; bounded signal queue; unique systemd D-Bus owner and exact unit/job/result correlation in UnitPin.
3. bdb02a12589da90d9abbf9a6f24bd2939c897cc3 — test fakes synchronized with strict UnitPin API and tests visible under dependency absence.

These commits address limited concerns only. They do not integrate RT90's controller into the active RT89 controller and do not close C-01 or prove systemd runtime behavior.

## Local validation evidence and limits

| Check | Result | Qualification |
|---|---|---|
| Targeted related modules | 59 passed, 15 skipped | PASS_WITH_LIMITS; D-Bus NOT_RUN |
| compileall | Passed on local candidate | PASS |
| Full local candidate run | 467 passed, 30 skipped once; later rerun timed out | PASS_WITH_LIMITS; timeout retained |
| Exact pytest node manifest | 497 current node IDs frozen in local candidate | Forward baseline only; historic continuity UNKNOWN |
| Supplemental symtable scanner | Passed on local candidate | Supplemental only |
| Pyflakes 4.1.0 | Missing; exit 2 | BLOCKED |
| Jeepney 0.9.0 / D-Bus | 15 cases skipped individually | NOT_RUN |
| systemd255/Ubuntu24.04 disposable VM | Not available in current host | NOT_RUN |
| GitHub Actions | Not run | Owner authorization pending |

The full-suite run and 497-node manifest were produced from a richer local candidate tree that is not identical to the current committed branch tree. They are local engineering evidence, not remote-commit certification.

## Critical integration blockers

1. C-01 / Q-1001 — active controller still executes systemctl start before durable start intent, before creating/pinning a Unit object, and before StartUnit JobRemoved correlation. RT90 source confirms the post-start construction order. Resolve fast-exit and crash-before-enrollment windows first.
2. Q-201/Q-203 — explicit absence must remain distinct from timeout, AccessDenied and bus loss. Active controller still fails hard on missing/changed InvocationID before end-to-end three-state reconciliation. Unit-name ABA and systemd owner restart remain open.
3. Q-1008/Q-1009 — ambiguous/foreign units must be quarantined, never auto-killed or adopted. Recovery needs pre-start intent, controller nonce, signed identity and pinned cgroup identity. A hash chain cannot detect a deleted tail without an independent high-water anchor.
4. RT2-02 / RT-75 — preserve as distinct attack controls and rerun on reconciled code in a disposable qualified lab. Kernel docs state cgroup.kill handles concurrent forks/migration but is unsupported for threaded cgroups; do not replace it with a speculative userspace loop.
5. C-05 — deterministic interleaved parent-path/symlink swap test remains missing.
6. Q-1006 — client response FD receipt is hardened, but a full descriptor allowlist across C launcher, worker, daemon, Unix sockets and SCM_RIGHTS transfer still needs inventory and runtime test.
7. Polkit/supply chain — wrong UID/account/verb/unit precedence and real hash-locked Jeepney installation/import validation remain open.
8. Qualified runtime — systemd255 fast-exit, daemon restart, timeout/access denied, zombie-only cgroup counters, systemd restart, NameOwnerChanged, ABA, polkit and distinct migration/escape controls still require a disposable Ubuntu24.04 VM.

## Governance and readiness

- main was not modified. Branch protection remains UNKNOWN; private API access for branch protection/rulesets returned 403.
- Old aSELF- and dongOw remain read-only.
- No GitHub Actions, merge, deployment or workflow files were added or run.
- No full qualification or production-readiness claim is made.

**Disposition:** limited concern-level code commits landed; Phase 11.1 remains PARTIAL / BLOCKED. The code is not yet ready for overall systemd255/lifecycle qualification.
