# Engineering and Contribution Rules

## Roles

- **Owner:** final decision-maker and acceptance authority.
- **GPT:** engineering lead; owns source reconciliation, implementation, test execution where authorized, debugging, integration, and evidence adjudication.
- **Qwen:** independent adversarial reviewer; challenges exact source and evidence and proposes concrete fixes. Qwen is not the integration authority.
- Other reviewers count only when their actual review output is received.

## Required engineering loop

`inspect exact source → map APIs/imports → implement minimal change → run scoped tests → Qwen adversarial review → adjudicate/fix → rerun → record evidence → owner acceptance`

## Non-negotiable practices

- Inspect the current repository and relevant continuity artifacts before asking the owner to resend anything.
- Do not infer missing source code from a filename, report, patch summary, or hash inventory.
- Do not merge branches blindly or overwrite the protected historical repositories.
- Keep changes small and traceable; preserve original source provenance and branch lineage.
- Tests must be rerun for each material change when an execution environment is authorized and available.
- If execution is unavailable, report NOT_RUN/BLOCKED; never manufacture test output.
- Separate unit, integration, Linux kernel runtime, independent verification, security acceptance, and product acceptance.
- Preserve negative findings, contradictions, and withdrawn hypotheses with explicit dispositions.

## GitHub cost and workflow rule

The owner explicitly requested no GitHub Actions for this repository setup phase. Therefore:
- Do not add workflow YAML files.
- Do not add push, pull_request, schedule, or workflow_dispatch triggers.
- Do not run, rerun, dispatch, or otherwise trigger Actions.
- Repository writes in this phase are ordinary Git content/commit operations only.
- Any future Actions use requires separate owner authorization and a fresh check of account plan, quota, budget caps, and expected minutes.

## Commit discipline

Use descriptive commit messages. Each commit should state its scope and avoid claiming validation that was not performed. Keep the default branch stable; later implementation work should use a clearly named integration branch once source reconciliation is complete and branch policy is agreed.

## Progress record format

Every material change should record:
- timestamp, repository, branch, and exact commit;
- changed paths and concise rationale;
- evidence class (OWNER_REPORTED, SOURCE_INSPECTED, TEST_EXECUTED, INDEPENDENTLY_VERIFIED, OWNER_ACCEPTED);
- environment and exact test command if executed;
- PASS / FAIL / SKIPPED / BLOCKED / NOT_RUN counts;
- artifact paths/URLs and hashes when available;
- residual risks and next action.