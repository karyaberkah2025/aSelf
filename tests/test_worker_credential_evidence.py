from __future__ import annotations

import pytest

from sandbox.execution_backend import LinuxOSEvidenceCollector


def _status(**overrides):
    value = {
        "Groups": "",
        "CapInh": "0000000000000000",
        "CapPrm": "0000000000000000",
        "CapEff": "0000000000000000",
        "CapBnd": "0000000000000000",
        "CapAmb": "0000000000000000",
    }
    value.update(overrides)
    return value


def test_worker_credential_boundary_accepts_empty_groups_and_zero_capability_sets():
    evidence = LinuxOSEvidenceCollector._credential_boundary(_status())

    assert evidence["supplementary_groups_valid"] is True
    assert evidence["supplementary_groups"] == []
    assert evidence["no_supplementary_groups"] is True
    assert evidence["capability_sets_valid"] is True
    assert evidence["all_capabilities_dropped"] is True


@pytest.mark.parametrize("groups", ["1001", "1001 27", "0"])
def test_worker_credential_boundary_rejects_inherited_supplementary_groups(groups):
    evidence = LinuxOSEvidenceCollector._credential_boundary(_status(Groups=groups))

    assert evidence["supplementary_groups_valid"] is True
    assert evidence["supplementary_groups"] != []
    assert evidence["no_supplementary_groups"] is False


@pytest.mark.parametrize("groups", [None, "root", "10 nope"])
def test_worker_credential_boundary_rejects_missing_or_malformed_group_evidence(groups):
    status = _status()
    if groups is None:
        status.pop("Groups")
    else:
        status["Groups"] = groups

    evidence = LinuxOSEvidenceCollector._credential_boundary(status)

    assert evidence["supplementary_groups_valid"] is False
    assert evidence["no_supplementary_groups"] is False
    assert evidence["supplementary_groups"] is None


@pytest.mark.parametrize("field", LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS)
def test_worker_credential_boundary_requires_every_capability_set_to_be_zero(field):
    evidence = LinuxOSEvidenceCollector._credential_boundary(_status(**{field: "1"}))

    assert evidence["capability_sets_valid"] is True
    assert evidence["capability_sets"][field] == 1
    assert evidence["all_capabilities_dropped"] is False


@pytest.mark.parametrize("field", LinuxOSEvidenceCollector.CAPABILITY_STATUS_FIELDS)
def test_worker_credential_boundary_rejects_missing_or_malformed_capability_evidence(field):
    for value in (None, "not-hex", ""):
        status = _status()
        if value is None:
            status.pop(field)
        else:
            status[field] = value

        evidence = LinuxOSEvidenceCollector._credential_boundary(status)

        assert evidence["capability_sets_valid"] is False
        assert evidence["capability_sets"][field] is None
        assert evidence["all_capabilities_dropped"] is False
