"""Tests for systemd delegated cgroup selection and activation."""
import os
from pathlib import Path

import pytest

from ci.gha_delegated_lifecycle import (
    _assert_unprivileged_runner_identity,
    enable_required_controllers,
    resolve_systemd_delegate_parent,
    main,
)


def _fake_parent(tmp_path: Path) -> tuple[Path, Path]:
    root = tmp_path / "sys" / "fs" / "cgroup"
    parent = root / "system.slice" / "frontier-test.service"
    init = parent / "init"
    init.mkdir(parents=True)
    (parent / "cgroup.procs").write_text("", encoding="ascii")
    (parent / "cgroup.controllers").write_text(
        "cpu memory pids io\n", encoding="ascii"
    )
    (parent / "cgroup.subtree_control").write_text("", encoding="ascii")
    return root, parent


def test_resolve_systemd_delegate_parent_from_init_subgroup(tmp_path):
    root, parent = _fake_parent(tmp_path)

    observed = resolve_systemd_delegate_parent(
        "0::/system.slice/frontier-test.service/init\n",
        root,
    )

    assert observed == parent


@pytest.mark.parametrize(
    "proc_cgroup",
    [
        "0::/system.slice/frontier-test.service\n",
        "0::/user.slice/user-1000.slice/init\n",
        "2:cpu:/system.slice/frontier-test.service/init\n",
        "0::/system.slice/other.service/worker\n",
    ],
)
def test_resolve_rejects_wrong_cgroup_layout(tmp_path, proc_cgroup):
    root, _parent = _fake_parent(tmp_path)

    with pytest.raises(ValueError):
        resolve_systemd_delegate_parent(proc_cgroup, root)


def test_enable_controllers_uses_delegated_empty_parent(tmp_path):
    _root, parent = _fake_parent(tmp_path)

    evidence = enable_required_controllers(parent)

    assert evidence["enabled_controllers"] == ["cpu", "memory", "pids"]
    assert (parent / "cgroup.subtree_control").read_text(encoding="ascii") == (
        "+cpu +memory +pids"
    )


def test_enable_controllers_rejects_populated_service_root(tmp_path):
    _root, parent = _fake_parent(tmp_path)
    (parent / "cgroup.procs").write_text("1234\n", encoding="ascii")

    with pytest.raises(RuntimeError, match="not empty"):
        enable_required_controllers(parent)


def test_enable_controllers_rejects_missing_controller(tmp_path):
    _root, parent = _fake_parent(tmp_path)
    (parent / "cgroup.controllers").write_text("cpu pids\n", encoding="ascii")

    with pytest.raises(RuntimeError, match="lacks required controllers"):
        enable_required_controllers(parent)


def test_runner_identity_accepts_only_expected_unprivileged_uid_gid(monkeypatch):
    monkeypatch.setenv("FRONTIER_EXPECTED_UID", "1001")
    monkeypatch.setenv("FRONTIER_EXPECTED_GID", "1002")
    monkeypatch.setattr(os, "getuid", lambda: 1001)
    monkeypatch.setattr(os, "geteuid", lambda: 1001)
    monkeypatch.setattr(os, "getgid", lambda: 1002)
    monkeypatch.setattr(os, "getegid", lambda: 1002)

    observed = _assert_unprivileged_runner_identity()

    assert observed["uid"] == 1001
    assert observed["gid"] == 1002


@pytest.mark.parametrize(
    "uid,euid,gid,egid,expected",
    [
        (0, 0, 0, 0, "must not execute as root"),
        (1001, 0, 1002, 1002, "must not execute as root"),
        (1001, 1001, 1002, 1003, "real/effective identity mismatch"),
        (1003, 1003, 1002, 1002, "differ from the invoking GitHub runner"),
    ],
)
def test_runner_identity_rejects_privileged_or_mismatched_identity(
    monkeypatch, uid, euid, gid, egid, expected
):
    monkeypatch.setenv("FRONTIER_EXPECTED_UID", "1001")
    monkeypatch.setenv("FRONTIER_EXPECTED_GID", "1002")
    monkeypatch.setattr(os, "getuid", lambda: uid)
    monkeypatch.setattr(os, "geteuid", lambda: euid)
    monkeypatch.setattr(os, "getgid", lambda: gid)
    monkeypatch.setattr(os, "getegid", lambda: egid)

    with pytest.raises(PermissionError, match=expected):
        _assert_unprivileged_runner_identity()


@pytest.mark.parametrize("report", [
    {},
    {"strict_ready": False},
    {"strict_ready": "true"},
    {"strict_ready": 1},
    None,
    [],
])
def test_strict_lifecycle_requires_explicit_boolean_ready(report):
    from ci.gha_delegated_lifecycle import _strict_preflight_ready

    assert _strict_preflight_ready(report) is False


def test_strict_lifecycle_accepts_only_explicit_true():
    from ci.gha_delegated_lifecycle import _strict_preflight_ready

    assert _strict_preflight_ready({"strict_ready": True}) is True


def test_main_refuses_non_github_context_before_creating_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr("ci.gha_delegated_lifecycle.REPO_ROOT", tmp_path)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    monkeypatch.delenv("GITHUB_SHA", raising=False)

    assert main() == 2
    assert not (tmp_path / "evidence").exists()
