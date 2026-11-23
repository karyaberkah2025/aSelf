from __future__ import annotations

import pytest

from ci.systemd_run_envelope_probe import (
    build_expected_subgroup_membership,
    parse_unified_cgroup,
)


def test_procfs_membership_uses_systemd_control_group_not_mount_path():
    control_group = "/system.slice/frontier-run-abc.service"
    expected = build_expected_subgroup_membership(control_group, "init")
    observed = parse_unified_cgroup(
        "12:cpu:/system.slice/frontier-run-abc.service/init\n"
        "0::/system.slice/frontier-run-abc.service/init\n"
    )
    assert expected == "/system.slice/frontier-run-abc.service/init"
    assert observed == expected
    assert observed != "/sys/fs/cgroup/system.slice/frontier-run-abc.service/init"


def test_procfs_membership_parser_rejects_missing_or_duplicate_unified_rows():
    with pytest.raises(ValueError, match="expected one unified"):
        parse_unified_cgroup("1:cpu:/system.slice/foo\n")
    with pytest.raises(ValueError, match="expected one unified"):
        parse_unified_cgroup("0::/system.slice/foo\n0::/system.slice/bar\n")


@pytest.mark.parametrize(
    "value",
    [
        "system.slice/foo.service",
        "/system.slice/../outside",
        "/system.slice/./unit",
        "/system.slice//unit",
    ],
)
def test_procfs_membership_parser_rejects_noncanonical_paths(value):
    with pytest.raises(ValueError):
        parse_unified_cgroup(f"0::{value}\n")


def test_expected_subgroup_builder_rejects_noncanonical_systemd_paths():
    with pytest.raises(ValueError, match="invalid systemd ControlGroup"):
        build_expected_subgroup_membership("/system.slice/../outside", "init")
    with pytest.raises(ValueError, match="invalid systemd ControlGroup"):
        build_expected_subgroup_membership("system.slice/foo", "init")
    with pytest.raises(ValueError, match="invalid delegated subgroup"):
        build_expected_subgroup_membership("/system.slice/foo.service", "../init")
