from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandbox.execution_backend import _kill_backend_owned_tcb_leaf, SandboxUnavailable


def _fake_run(tmp_path: Path, *, events="populated 0\n", procs="", pids="0\n"):
    leaf = tmp_path / "system.slice" / "system-frontierruntime.slice" / ("frontier-run@run-" + "a" * 24 + ".service") / "init"
    leaf.mkdir(parents=True)
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.events").write_text(events, encoding="ascii")
    (leaf / "cgroup.procs").write_text(procs, encoding="ascii")
    (leaf / "pids.current").write_text(pids, encoding="ascii")
    (leaf / "cgroup.kill").write_text("", encoding="ascii")
    os.chown(leaf / "cgroup.kill", os.getuid(), os.getgid())
    # Make the regular-file test double readable so the write can be asserted.
    # Production cgroupfs permissions are tested separately by the runtime probe.
    os.chmod(leaf / "cgroup.kill", 0o600)
    tcb_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    backend_fd = os.dup(tcb_fd)
    os.set_inheritable(backend_fd, False)
    identity = SimpleNamespace(
        control_group="/system.slice/system-frontierruntime.slice/frontier-run@run-" + "a" * 24 + ".service",
        validate=lambda: None,
    )
    run = SimpleNamespace(identity=identity, leaf_fd=tcb_fd, leaf_path=leaf)
    return run, tcb_fd, backend_fd, leaf


def test_backend_kill_uses_only_matching_leaf_fd_and_verifies_empty_state(tmp_path):
    run, tcb_fd, backend_fd, leaf = _fake_run(tmp_path)
    try:
        result = _kill_backend_owned_tcb_leaf(run, backend_fd)
        assert result["status"] == "KILL_REQUESTED_AND_EMPTY_VERIFIED"
        assert result["write_bytes"] == 1
        assert result["evidence"]["populated"] == 0
        assert (leaf / "cgroup.kill").read_text(encoding="ascii") == "1"
    finally:
        os.close(backend_fd)
        os.close(tcb_fd)


def test_backend_kill_fails_closed_when_empty_state_is_not_observed(tmp_path):
    run, tcb_fd, backend_fd, _leaf = _fake_run(
        tmp_path, events="populated 1\n", procs="1234\n", pids="1\n"
    )
    try:
        with pytest.raises(TimeoutError, match="empty-state proof"):
            _kill_backend_owned_tcb_leaf(run, backend_fd, timeout_seconds=0.02)
    finally:
        os.close(backend_fd)
        os.close(tcb_fd)


def test_backend_kill_rejects_fd_for_a_different_directory(tmp_path):
    run, tcb_fd, backend_fd, _leaf = _fake_run(tmp_path / "first")
    other = tmp_path / "other"
    other.mkdir()
    wrong_fd = os.open(other, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        with pytest.raises(SandboxUnavailable, match="no longer names"):
            _kill_backend_owned_tcb_leaf(run, wrong_fd)
    finally:
        os.close(wrong_fd)
        os.close(backend_fd)
        os.close(tcb_fd)
