# FRONTIER cleanup regression Actions lane

**Repository:** `karyaberkah2025/aSelf`  
**Base source commit:** `52fa7a5582b85ad4242776bbb1f1f1470210c0fb`  
**Branch:** `integration/actions-cleanup-regression-2026-11-25`  
**Purpose:** execute the current cleanup regression tests and static gates on a disposable GitHub-hosted Ubuntu 24.04 runner.

## Scope

The workflow runs only on pushes to this dedicated branch. It does not run on pull requests, forks, tags, `main`, or other branches. Both jobs use GitHub-hosted runners, have finite timeouts, set `contents: read`, and check out the triggering commit with persisted credentials disabled. Third-party Actions are pinned to full commit SHAs. Python dependencies are hash-pinned and installed as wheels only.

The test job executes these cleanup cases explicitly before the full test suite:

- `test_cgroup_directory_pin_close_error_cannot_double_close_reused_fd`
- `test_close_run_attempts_parent_and_unitpin_after_root_pin_close_error`
- `test_close_run_retains_unitpin_when_connection_close_is_uncertain`
- `test_cgroup_proof_fd_close_errors_do_not_skip_other_fds_or_retry_stale_fd`
- `test_controller_close_attempts_all_fds_and_retains_uncertain_pending_pin`

The full suite is run without pytest CLI ignores. A bounded JUnit report and pytest logs are retained as a seven-day Actions artifact.

The TCB controller imports `cryptography` for key serialization, so its runtime wheel is separately pinned in `requirements-tcb-crypto.txt`. The cleanup controller tests import `SimpleNamespace` explicitly at test-module scope so both collection and independent static analysis see the same binding.

## Security boundary

This is a source/unit-regression lane, not a hostile-worker execution lab. It does not grant `sudo`, install self-hosted runners, expose repository secrets, modify repository settings, or claim cgroup/namespace/AppArmor enforcement. The standard hosted runner is treated as ephemeral CI, not as a production trust anchor. Strict lifecycle tests that lack kernel prerequisites must remain visibly skipped or blocked; skipped tests never count as passes.

No workflow is allowed to weaken sandbox gates to turn a result green. A green result here means only that the selected source tests and static checks passed on this runner and commit.

## Evidence classification

- Focused cleanup tests: must pass all five selected tests, otherwise the job fails.
- Full pytest: report passed/failed/skipped counts; skipped tests remain NOT_RUN.
- Static security job: compileall, the supplemental stdlib guard, and independent Pyflakes F821/F823 negative controls.
- Strict Linux sandbox/runtime acceptance: remains PARTIAL/BLOCKED until a dedicated disposable Ubuntu 24.04/systemd 255 environment supplies actual cgroup, namespace, Bubblewrap, process-termination, and cleanup evidence.

The workflow is intentionally branch-limited so the owner can inspect the run and artifacts before deciding whether to promote any part of this work.
