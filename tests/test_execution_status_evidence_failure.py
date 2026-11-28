from __future__ import annotations

import pytest

from sandbox.supervisor_ipc import _validate_containment
from verification.independent_report_verifier import _check_containment


def _valid_containment():
    return {
        "termination_verified": True,
        "cgroup_removed": True,
        "cleanup_error": None,
        "orphan_cgroup_path": None,
        "resource_usage_error": None,
        "workspace_cleanup_error": None,
    }


def test_supervisor_report_contract_accepts_evidence_failure_after_verified_cleanup():
    args = _valid_containment()
    args["execution_status"] = "ISOLATION_EVIDENCE_FAILED"

    result = _validate_containment(**args)

    assert result["termination_verified"] is True
    assert result["cgroup_removed"] is True


def test_independent_verifier_accepts_evidence_failure_after_verified_cleanup():
    _check_containment(
        _valid_containment(),
        "ISOLATION_EVIDENCE_FAILED",
    )


@pytest.mark.parametrize("status", ["UNKNOWN", "VERIFIED", ""])
def test_supervisor_report_contract_rejects_unknown_execution_statuses(status):
    args = _valid_containment()
    args["execution_status"] = status

    with pytest.raises(ValueError, match="unsupported execution status"):
        _validate_containment(**args)


@pytest.mark.parametrize("status", ["UNKNOWN", "VERIFIED", ""])
def test_independent_verifier_rejects_unknown_execution_statuses(status):
    with pytest.raises(ValueError, match="execution.status is invalid"):
        _check_containment(_valid_containment(), status)
