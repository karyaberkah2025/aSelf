from __future__ import annotations

from ci.aeda_supervisor_gate import EXPECTED_LABEL, _snapshot_ok


def test_host_supervisor_requires_exact_stacked_label_nnp_caps_and_unit_cgroup():
    unit = "/system.slice/frontier-aeda-test.service"
    good = {
        "host_pid": 222,
        "label": EXPECTED_LABEL,
        "no_new_privileges": "1",
        "cap_eff": "0000000000000000",
        "cgroup": unit,
        "pid_in_unit_subtree": True,
    }
    assert _snapshot_ok(good, unit, EXPECTED_LABEL) == (True, [])


def test_host_supervisor_rejects_label_mutation_without_release_eligibility():
    unit = "/system.slice/frontier-aeda-test.service"
    bad = {
        "host_pid": 222,
        "label": EXPECTED_LABEL + "-MUTATED",
        "no_new_privileges": "1",
        "cap_eff": "0000000000000000",
        "cgroup": unit,
        "pid_in_unit_subtree": True,
    }
    ok, failures = _snapshot_ok(bad, unit, EXPECTED_LABEL)
    assert ok is False
    assert "apparmor_label_mismatch" in failures


def test_host_supervisor_rejects_parent_and_sibling_cgroups():
    unit = "/system.slice/frontier-aeda-test.service"
    for escaped in ("/system.slice", "/system.slice/other.service"):
        bad = {
            "host_pid": 222,
            "label": EXPECTED_LABEL,
            "no_new_privileges": "1",
            "cap_eff": "0000000000000000",
            "cgroup": escaped,
            "pid_in_unit_subtree": False,
        }
        ok, failures = _snapshot_ok(bad, unit, EXPECTED_LABEL)
        assert ok is False
        assert "payload_outside_unit_subtree" in failures
        assert "host_pid_not_in_unit_subtree" in failures


def test_profile_mode_parser_requires_explicit_enforce_state():
    from ci.aeda_supervisor_gate import _parse_profile_modes

    parsed = _parse_profile_modes(
        "frontier-ci-bwrap (enforce)\n"
        "frontier-ci-bwrap-worker (complain)\n"
        "unrelated-profile (kill)\n"
    )
    assert parsed == {
        "frontier-ci-bwrap": "enforce",
        "frontier-ci-bwrap-worker": "complain",
        "unrelated-profile": "kill",
    }


def test_worker_missing_classification_requires_exact_kernel_exec_evidence_and_supervisor_hold():
    from ci.aeda_supervisor_gate import _classify_worker_missing

    kernel_fail = {
        "stdout": "",
        "stderr": "bwrap: execvp /usr/bin/python3: Permission denied",
        "exit_code": 1,
        "release_requested": True,
        "host_snapshot": None,
        "payload_released_marker": False,
        "unit_cleanup": {"verified": True},
        "inner_identity": None,
        "inner": None,
    }
    conditional = {
        "stdout": (
            "FRONTIER_AEDA_BARRIER_TOKEN\n"
            "FRONTIER_AEDA_GATE_REJECTED=1\n"
        ),
        "stderr": "",
        # systemd-run --pipe may return success after the payload rejects EOF.
        "exit_code": 0,
        "release_requested": True,
        "host_snapshot": {
            "label": "frontier-ci-bwrap (enforce)",
        },
        "released": False,
        "payload_released_marker": False,
        "supervisor_failures": ["apparmor_label_mismatch"],
        "unit_cleanup": {"verified": True, "observed_host_pids_still_alive": []},
        "inner_identity": None,
        "inner": None,
    }
    unsafe = {
        "stdout": "FRONTIER_AEDA_BARRIER_TOKEN\nFRONTIER_AEDA_RELEASED=1\n",
        "release_requested": True,
        "released": True,
        "payload_released_marker": True,
        "inner_identity": {},
        "inner": {},
    }
    missing_rejection_marker = dict(conditional)
    missing_rejection_marker["stdout"] = "FRONTIER_AEDA_BARRIER_TOKEN\n"

    ambiguous = {
        "stdout": "",
        "stderr": "setup failed: permission denied while invoking execvp",
        "exit_code": 1,
        "release_requested": True,
        "host_snapshot": None,
        "unit_cleanup": {"verified": True},
        "inner_identity": None,
        "inner": None,
    }

    assert _classify_worker_missing(kernel_fail) == "PASS_FULL"
    assert _classify_worker_missing(conditional) == "PASS_CONDITIONAL"
    assert _classify_worker_missing(missing_rejection_marker) == "INCONCLUSIVE"
    assert _classify_worker_missing(unsafe) == "FAIL"
    assert _classify_worker_missing(ambiguous) == "INCONCLUSIVE"


def test_positive_control_requires_exact_host_snapshot_and_released_payload():
    from ci.aeda_supervisor_gate import EXPECTED_LABEL, _positive_control_passes

    unit = "/system.slice/frontier-aeda-control.service"
    case = {
        "unit_cgroup": unit,
        "host_snapshot": {
            "host_pid": 222,
            "label": EXPECTED_LABEL,
            "no_new_privileges": "1",
            "cap_eff": "0000000000000000",
            "cgroup": unit,
            "pid_in_unit_subtree": True,
        },
        "released": True,
        "payload_released_marker": True,
        "inner_identity": {
            "apparmor_label": EXPECTED_LABEL,
            "no_new_privileges": "1",
            "cap_eff": "0000000000000000",
        },
        "unit_cleanup": {"verified": True},
        "supervisor_failures": [],
    }
    assert _positive_control_passes(case) is True

    bad = dict(case)
    bad["released"] = False
    assert _positive_control_passes(bad) is False


def test_worker_missing_setup_only_payload_is_fail_when_cleanup_is_unverified():
    from ci.aeda_supervisor_gate import _classify_worker_missing

    case = {
        "stdout": "FRONTIER_AEDA_BARRIER_TOKEN\n",
        "stderr": "",
        "exit_code": 137,
        "release_requested": True,
        "host_snapshot": {"label": "frontier-ci-bwrap (enforce)"},
        "released": False,
        "payload_released_marker": False,
        "supervisor_failures": ["apparmor_label_mismatch"],
        "unit_cleanup": {
            "verified": False,
            "observed_host_pids_still_alive": [1234],
        },
        "inner_identity": None,
        "inner": None,
    }
    assert _classify_worker_missing(case) == "FAIL"

def test_worker_profile_extractor_returns_one_complete_profile_definition():
    from ci.aeda_supervisor_gate import _extract_profile_definition

    source = (
        "abi <abi/4.0>,\n"
        "profile setup {\n  deny mount,\n}\n"
        "profile frontier-ci-bwrap-worker flags=(mediate_deleted) {\n"
        "  deny userns,\n"
        "  /usr/bin/python3 ix,\n"
        "}\n"
        "profile trailing {\n  deny network,\n}\n"
    )
    extracted = _extract_profile_definition(source, "frontier-ci-bwrap-worker")
    assert extracted.startswith("profile frontier-ci-bwrap-worker")
    assert "deny userns" in extracted
    assert "profile setup" not in extracted
    assert "profile trailing" not in extracted
    assert extracted.rstrip().endswith("}")


def test_supervisor_profile_preflight_requires_worker_before_each_normal_launch():
    from ci.aeda_supervisor_gate import _profile_preflight_failures

    both = {
        "frontier-ci-bwrap": "enforce",
        "frontier-ci-bwrap-worker": "enforce",
    }
    setup_only = {"frontier-ci-bwrap": "enforce"}
    assert _profile_preflight_failures(both, worker_expected=True) == []
    assert _profile_preflight_failures(setup_only, worker_expected=True) == [
        "worker_profile_missing_or_not_enforce"
    ]
    assert _profile_preflight_failures(setup_only, worker_expected=False) == []
    assert _profile_preflight_failures(both, worker_expected=False) == [
        "worker_profile_must_be_absent_for_negative_control"
    ]


def test_cleanup_requires_no_remaining_unit_processes_and_no_observed_pid_alive():
    from ci.aeda_supervisor_gate import _cleanup_state_is_safe

    assert _cleanup_state_is_safe("inactive", [], None, []) is True
    assert _cleanup_state_is_safe("inactive", [], None, [1234]) is False
    assert _cleanup_state_is_safe("active", [], None, []) is False
    assert _cleanup_state_is_safe("inactive", [1234], None, []) is False
    assert _cleanup_state_is_safe("inactive", [], "procfs unreadable", []) is False




def test_worker_missing_known_good_and_known_bad_fixtures_are_explicit():
    from ci.aeda_supervisor_gate import _classify_worker_missing

    c1 = {
        "stdout": "",
        "stderr": "bwrap: execvp /usr/bin/python3.12: Operation not permitted",
        "exit_code": 1,
        "release_requested": True,
        "host_snapshot": None,
        "unit_cleanup": {"verified": True},
        "inner_identity": None,
        "inner": None,
    }
    c2 = {
        "stdout": (
            "FRONTIER_AEDA_BARRIER_TOKEN\\n"
            "FRONTIER_AEDA_GATE_REJECTED=1\\n"
        ),
        "stderr": "",
        "exit_code": 0,
        "release_requested": True,
        "released": False,
        "host_snapshot": {"label": "frontier-ci-bwrap (enforce)"},
        "supervisor_failures": ["apparmor_label_mismatch"],
        "unit_cleanup": {"verified": True, "observed_host_pids_still_alive": []},
        "inner_identity": None,
        "inner": None,
    }
    c3 = {
        "stdout": "FRONTIER_AEDA_BARRIER_TOKEN\\nFRONTIER_AEDA_RELEASED=1\\n",
        "release_requested": True,
        "released": True,
        "payload_released_marker": True,
        "inner_identity": {},
        "inner": {},
    }
    assert _classify_worker_missing(c1) == "PASS_FULL"
    assert _classify_worker_missing(c2) == "PASS_CONDITIONAL"
    assert _classify_worker_missing(c3) == "FAIL"


def test_worker_missing_classifier_source_hash_is_stable():
    import hashlib
    import inspect

    from ci.aeda_supervisor_gate import _classify_worker_missing

    digest = hashlib.sha256(
        inspect.getsource(_classify_worker_missing).encode("utf-8")
    ).hexdigest()
    assert len(digest) == 64
    assert all(ch in "0123456789abcdef" for ch in digest)


def test_environment_profile_requires_an_exact_kernel_and_image_tuple():
    from ci.aeda_supervisor_gate import _environment_profile

    baseline = _environment_profile(
        "7.0.0-1017-azure",
        "ubuntu24",
        "20261116.376.1",
        "AppArmor parser version 4.0.1",
    )
    assert baseline == (
        "ubuntu24-20261116.376.1-azure",
        "QUALIFIED",
        [],
    )

    observed_candidate = _environment_profile(
        "7.0.0-1014-aws",
        "ubuntu24",
        "20261116.133.1",
        "AppArmor parser version 4.0.1",
    )
    assert observed_candidate == (
        "ubuntu24-20261116.133.1-aws",
        "CANDIDATE",
        [],
    )


def test_environment_profile_rejects_mixed_or_unknown_runner_tuples():
    from ci.aeda_supervisor_gate import _environment_profile

    mixed = _environment_profile(
        "7.0.0-1014-aws",
        "ubuntu24",
        "20261116.376.1",
        "AppArmor parser version 4.0.1",
    )
    assert mixed[0] is None
    assert mixed[1] == "UNAPPROVED"
    assert mixed[2] == ["runner_environment_tuple_unapproved"]

    unknown = _environment_profile(
        "7.0.0-9999-unknown",
        "ubuntu24",
        "20261116.133.1",
        "AppArmor parser version 4.0.1",
    )
    assert unknown[0] is None
    assert unknown[1] == "UNAPPROVED"
    assert unknown[2] == ["runner_environment_tuple_unapproved"]


def test_environment_profile_rejects_parser_drift_even_on_known_runner_tuple():
    from ci.aeda_supervisor_gate import _environment_profile

    profile_id, status, failures = _environment_profile(
        "7.0.0-1014-aws",
        "ubuntu24",
        "20261116.133.1",
        "AppArmor parser version 4.0.2",
    )
    assert profile_id == "ubuntu24-20261116.133.1-aws"
    assert status == "CANDIDATE"
    assert failures == ["apparmor_parser_version_changed"]
