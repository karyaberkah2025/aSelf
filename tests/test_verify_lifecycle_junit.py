from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
VERIFIER = ROOT / "ci" / "verify_lifecycle_junit.py"
R1 = "test_cgroup_primitive_termination"
R2 = "test_full_sandbox_lifecycle_via_bubblewrap"
C1 = "test_lifecycle_primitive"
C2 = "test_lifecycle_full"


def _case(name: str, classname: str, outcome: str = "") -> str:
    child = f"<{outcome} message='x'/>" if outcome else ""
    return f"<testcase name='{name}' classname='{classname}'>{child}</testcase>"


def _junit(*cases: str, counts: tuple[int, int, int, int] | None = None) -> str:
    if counts is None:
        tests = len(cases)
        failures = sum("<failure " in case for case in cases)
        errors = sum("<error " in case for case in cases)
        skipped = sum("<skipped " in case for case in cases)
        counts = (tests, failures, errors, skipped)
    tests, failures, errors, skipped = counts
    return (
        "<testsuites><testsuite name='pytest' "
        f"tests='{tests}' failures='{failures}' errors='{errors}' skipped='{skipped}'>"
        + "".join(cases)
        + "</testsuite></testsuites>"
    )


def _run(tmp_path: Path, xml: str) -> subprocess.CompletedProcess[str]:
    report = tmp_path / "result.junit.xml"
    report.write_text(xml, encoding="utf-8")
    return subprocess.run(
        [sys.executable, str(VERIFIER), str(report)],
        capture_output=True,
        text=True,
        check=False,
        timeout=5,
    )


def _valid_cases() -> tuple[str, ...]:
    return (
        _case(R1, C1),
        _case(R2, C2),
        _case("test_cpu_quota_causes_observable_kernel_throttling", "tests.test_lifecycle_resource_enforcement"),
        _case("test_pids_max_denies_excess_process_creation", "tests.test_lifecycle_resource_enforcement"),
        _case("test_memory_max_triggers_cgroup_oom_kill_not_only_rlimit", "tests.test_lifecycle_resource_enforcement"),
        _case("test_cgroup_exec_preserves_exit_and_signal_semantics[raise SystemExit(37)-37]", "tests.test_lifecycle_exit_signal"),
        _case("test_cgroup_exec_preserves_exit_and_signal_semantics[import os, signal; os.kill(os.getpid(), signal.SIGTERM)--15]", "tests.test_lifecycle_exit_signal"),
        _case("test_cgroup_exec_preserves_exit_and_signal_semantics[import os, signal; os.kill(os.getpid(), signal.SIGKILL)--9]", "tests.test_lifecycle_exit_signal"),
        _case("test_execve_fd_survives_path_replacement_and_runs_original_inode", "tests.test_lifecycle_fd_pinning"),
        _case("test_fd_digest_mismatch_fails_closed_before_exec", "tests.test_lifecycle_fd_pinning"),
        _case("test_helper_rejects_implicit_path_execution_mode", "tests.test_lifecycle_fd_pinning"),
    )


def test_accepts_pytest_testsuites_shape(tmp_path: Path) -> None:
    result = _run(tmp_path, _junit(*_valid_cases()))
    assert result.returncode == 0, result.stderr
    assert "LIFECYCLE_ACCEPTANCE=PASS" in result.stdout


def test_accepts_single_testsuite_root(tmp_path: Path) -> None:
    cases = _valid_cases()
    xml = (
        f"<testsuite name='pytest' tests='{len(cases)}' failures='0' errors='0' skipped='0'>"
        f"{''.join(cases)}</testsuite>"
    )
    result = _run(tmp_path, xml)
    assert result.returncode == 0, result.stderr


@pytest.mark.parametrize("outcome", ["failure", "error", "skipped"])
def test_rejects_nonpassing_required_case(tmp_path: Path, outcome: str) -> None:
    cases = list(_valid_cases())
    cases[0] = _case(R1, C1, outcome)
    result = _run(tmp_path, _junit(*cases))
    assert result.returncode == 1, result.stderr
    assert "LIFECYCLE_ACCEPTANCE=FAIL" in result.stderr


def test_rejects_skipped_round5_resource_enforcement_case(tmp_path: Path) -> None:
    cases = list(_valid_cases())
    name = "test_memory_max_triggers_cgroup_oom_kill_not_only_rlimit"
    cases[4] = _case(name, "tests.test_lifecycle_resource_enforcement", "skipped")
    result = _run(tmp_path, _junit(*cases))
    assert result.returncode == 1
    assert "LIFECYCLE_ACCEPTANCE=FAIL" in result.stderr
    assert name in result.stderr


@pytest.mark.parametrize(
    "first,second",
    [
        (_case(R1, C1, "failure"), _case(R1, C1)),
        (_case(R1, C1), _case(R1, C1, "failure")),
        (_case(R1, C1), _case(R1, C1)),
        (_case(R1, C1, "skipped"), _case(R1, C1)),
    ],
    ids=["fail-then-pass", "pass-then-fail", "duplicate-pass", "skip-then-pass"],
)
def test_rejects_duplicate_required_testcases(tmp_path: Path, first: str, second: str) -> None:
    other = _case(R2, C2)
    count = 3
    failures = sum("<failure " in case for case in (first, second, other))
    skipped = sum("<skipped " in case for case in (first, second, other))
    result = _run(tmp_path, _junit(first, second, other, counts=(count, failures, 0, skipped)))
    assert result.returncode == 1
    assert "LIFECYCLE_ACCEPTANCE=FAIL" in result.stderr


def test_rejects_missing_required_case(tmp_path: Path) -> None:
    result = _run(tmp_path, _junit(_case(R1, C1)))
    assert result.returncode == 1
    assert R2 in result.stderr


def test_rejects_fail_then_pass_false_acceptance_from_old_verifier(tmp_path: Path) -> None:
    first = _case(R1, C1, "failure")
    second = _case(R1, C1)
    third = _case(R2, C2)
    xml = _junit(first, second, third, counts=(3, 1, 0, 0))
    result = _run(tmp_path, xml)
    assert result.returncode == 1


def test_rejects_wrong_xml_root(tmp_path: Path) -> None:
    cases = _valid_cases()
    xml = f"<not-junit>{''.join(cases)}</not-junit>"
    result = _run(tmp_path, xml)
    assert result.returncode == 2
    assert "JUNIT_INVALID" in result.stderr


def test_rejects_testcases_outside_testsuite(tmp_path: Path) -> None:
    cases = _valid_cases()
    result = _run(tmp_path, f"<testsuites>{''.join(cases)}</testsuites>")
    assert result.returncode == 2
    assert "JUNIT_INVALID" in result.stderr


@pytest.mark.parametrize("container", ["properties", "system-out"])
def test_rejects_testcase_nested_outside_direct_suite_children(tmp_path: Path, container: str) -> None:
    cases = _valid_cases()
    xml = (
        f"<testsuites><testsuite tests='{len(cases)}' failures='0' errors='0' skipped='0'>"
        f"<{container}>{cases[0]}</{container}>{''.join(cases[1:])}</testsuite></testsuites>"
    )
    result = _run(tmp_path, xml)
    assert result.returncode == 2
    assert "JUNIT_INVALID" in result.stderr


def test_rejects_wrong_classname_even_when_name_matches(tmp_path: Path) -> None:
    cases = list(_valid_cases())
    cases[0] = _case(R1, "attacker.test_lifecycle_primitive")
    result = _run(tmp_path, _junit(*cases))
    assert result.returncode == 1
    assert "INVALID_CLASSNAME" in result.stderr


def test_rejects_inconsistent_suite_counters(tmp_path: Path) -> None:
    cases = _valid_cases()
    result = _run(tmp_path, _junit(*cases, counts=(len(cases), 1, 0, 0)))
    assert result.returncode == 2
    assert "count mismatch" in result.stderr


def test_rejects_missing_suite_counters(tmp_path: Path) -> None:
    cases = _valid_cases()
    xml = f"<testsuites><testsuite>{''.join(cases)}</testsuite></testsuites>"
    result = _run(tmp_path, xml)
    assert result.returncode == 2
    assert "missing required" in result.stderr


def test_rejects_contradictory_outcome_nodes(tmp_path: Path) -> None:
    cases = list(_valid_cases())
    cases[0] = f"<testcase name='{R1}' classname='{C1}'><failure/><skipped/></testcase>"
    result = _run(tmp_path, _junit(*cases))
    assert result.returncode == 2
    assert "contradictory" in result.stderr


def test_rejects_malformed_xml(tmp_path: Path) -> None:
    result = _run(tmp_path, "<testsuites><testsuite>")
    assert result.returncode == 2
    assert "JUNIT_INVALID" in result.stderr


def test_rejects_unexpected_wellformed_testcases(tmp_path: Path) -> None:
    cases = _valid_cases()
    other = _case("test_other", "test_other_module")
    result = _run(tmp_path, _junit(other, *cases))
    assert result.returncode == 1
    assert "unexpected=['test_other']" in result.stderr


def test_rejects_nested_failure_hidden_in_system_out(tmp_path: Path) -> None:
    cases = list(_valid_cases())
    cases[0] = f"<testcase name='{R1}' classname='{C1}'><system-out><failure/></system-out></testcase>"
    result = _run(tmp_path, _junit(*cases))
    assert result.returncode == 2
    assert "must contain text only" in result.stderr


def test_rejects_inconsistent_aggregate_testsuites_counters(tmp_path: Path) -> None:
    cases = _valid_cases()
    xml = _junit(*cases).replace("<testsuites>", "<testsuites tests='99'>")
    result = _run(tmp_path, xml)
    assert result.returncode == 2
    assert "testsuites 'tests' count mismatch" in result.stderr


@pytest.mark.parametrize(
    "xml",
    [
        # A default namespace qualifies every descendant element.
        """<testsuites xmlns='urn:example:junit'>
          <testsuite name='pytest' tests='2' failures='0' errors='0' skipped='0'>
            <testcase name='test_cgroup_primitive_termination' classname='test_lifecycle_primitive'/>
            <testcase name='test_full_sandbox_lifecycle_via_bubblewrap' classname='test_lifecycle_full'/>
          </testsuite>
        </testsuites>""",
        # A foreign namespace on the root must not be accepted by local-name stripping.
        """<evil:testsuites xmlns:evil='urn:attacker:namespace'>
          <testsuite name='pytest' tests='2' failures='0' errors='0' skipped='0'>
            <testcase name='test_cgroup_primitive_termination' classname='test_lifecycle_primitive'/>
            <testcase name='test_full_sandbox_lifecycle_via_bubblewrap' classname='test_lifecycle_full'/>
          </testsuite>
        </evil:testsuites>""",
        # A namespaced outcome marker must not be silently reinterpreted as absent.
        """<testsuites>
          <testsuite name='pytest' tests='2' failures='1' errors='0' skipped='0'>
            <testcase name='test_cgroup_primitive_termination' classname='test_lifecycle_primitive'>
              <evil:failure xmlns:evil='urn:attacker:namespace'>FAILED</evil:failure>
            </testcase>
            <testcase name='test_full_sandbox_lifecycle_via_bubblewrap' classname='test_lifecycle_full'/>
          </testsuite>
        </testsuites>""",
    ],
    ids=["default-namespace", "foreign-root-namespace", "namespaced-outcome"],
)
def test_rejects_namespaced_junit_until_namespace_is_in_contract(tmp_path: Path, xml: str) -> None:
    result = _run(tmp_path, xml)
    assert result.returncode == 2
    assert "JUNIT_INVALID" in result.stderr


def test_accepts_unamespaced_pytest_junit_with_comments_and_processing_instructions(tmp_path: Path) -> None:
    cases = _valid_cases()
    xml = (
        "<?xml version='1.0'?><?frontier test='comment-pi'?>"
        "<testsuites><!-- root comment -->"
        f"<testsuite name='pytest' tests='{len(cases)}' failures='0' errors='0' skipped='0'>"
        f"<!-- suite comment -->{''.join(cases)}</testsuite></testsuites>"
    )
    result = _run(tmp_path, xml)
    assert result.returncode == 0, result.stderr
    assert "LIFECYCLE_ACCEPTANCE=PASS" in result.stdout
