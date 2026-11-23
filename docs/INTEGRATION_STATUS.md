# Source Reconciliation Integration Status

Status: `SOURCE_IMPORTED / NOT_YET_VALIDATED`

The integration branch contains a curated source import from the pinned aSELF RT89 candidate, additive RT90-only files, and a quarantined dongOw historical snapshot.

This is a source consolidation milestone only. It is not proof of successful integration, runtime containment, TCB correctness, or release readiness.

## Rules for this branch

- Keep `main` unchanged.
- Do not import or enable GitHub Actions workflows without a separate owner decision.
- Keep RT90 changed core files separate from the RT89 candidate until the known post-StopUnit failure is adjudicated.
- Keep legacy dongOw modules under `legacy/dongOw/`; do not add them to active imports without an explicit migration decision.
- Every imported module must be checked for imports, runtime dependencies, path assumptions, and API compatibility.
- Test outcomes must be reported as PASS, FAIL, BLOCKED, NOT_RUN, or SKIPPED; never infer PASS from source presence.

## Immediate blockers

- No full destination-vs-source tree comparison has yet been recorded.
- No dependency lock/packaging baseline has yet been established.
- No test suite has been executed against this imported tree.
- RT90's post-StopUnit validation issue remains unresolved.
- No final source baseline has been owner-ratified.
