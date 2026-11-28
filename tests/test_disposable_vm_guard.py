from __future__ import annotations

import pytest

from ci.disposable_vm_guard import require_disposable_systemd_vm
from ci.systemd_delegated_migration_probe import validate_probe_cgroup_membership, validate_probe_paths


def test_disposable_vm_guard_requires_both_operator_confirmations(monkeypatch):
    monkeypatch.delenv("FRONTIER_DISPOSABLE_SYSTEMD_VM", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    with pytest.raises(RuntimeError, match="--confirm-disposable-vm"):
        require_disposable_systemd_vm(confirmed=False)


def test_disposable_vm_guard_forbids_github_actions(monkeypatch):
    monkeypatch.setenv("FRONTIER_DISPOSABLE_SYSTEMD_VM", "YES")
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    with pytest.raises(RuntimeError, match="forbidden inside GitHub Actions"):
        require_disposable_systemd_vm(confirmed=True)


def test_migration_probe_accepts_only_its_randomized_systemd_unit_scope():
    self_cgroup, root, parent = validate_probe_cgroup_membership(
        "/system.slice/frontier-run-" + "a" * 24 + ".service/init"
    )
    assert self_cgroup.as_posix().endswith("/init")
    assert root.as_posix() == "/sys/fs/cgroup/system.slice/frontier-run-" + "a" * 24 + ".service"
    assert parent.as_posix() == "/sys/fs/cgroup/system.slice"


@pytest.mark.parametrize(
    "membership",
    [
        "/system.slice/sshd.service",
        "/user.slice/frontier-run-" + "a" * 24 + ".service/init",
        "/system.slice/frontier-run-" + "a" * 24 + ".service/worker",
        "/system.slice/../outside",
        "system.slice/frontier-run-" + "a" * 24 + ".service/init",
    ],
)
def test_migration_probe_rejects_non_disposable_or_noncanonical_cgroup_scope(membership):
    with pytest.raises(RuntimeError):
        validate_probe_cgroup_membership(membership)


def test_migration_probe_marker_paths_are_confined_to_randomized_tmp_namespace(tmp_path):
    from pathlib import Path
    token = "a" * 24
    marker = Path("/tmp") / f"frontier-envelope-probe-{token}.json"
    gate = Path("/tmp") / f"frontier-envelope-probe-{token}.gate"
    validate_probe_paths(marker, gate)
    with pytest.raises(RuntimeError):
        validate_probe_paths(tmp_path / marker.name, None)
    with pytest.raises(RuntimeError):
        validate_probe_paths(marker, Path("/tmp/other.gate"))
