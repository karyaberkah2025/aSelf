from __future__ import annotations

import os
from pathlib import Path

import pytest

from sandbox.execution_backend import SandboxExecutionBackend, SandboxUnavailable


class _EvidenceCollector:
    def __init__(self):
        self.calls = []

    def collect(self, pid, cgroup_leaf, limits, run_id):
        self.calls.append((pid, cgroup_leaf, limits, run_id))
        return {"collection_status": "OBSERVATIONS_COMPLETE"}


def _backend():
    backend = SandboxExecutionBackend.__new__(SandboxExecutionBackend)
    backend.limits = object()
    backend.evidence_collector = _EvidenceCollector()
    return backend


def test_backend_pins_worker_and_collects_by_procfs_pid(monkeypatch, tmp_path):
    backend = _backend()
    pidfd = os.open(tmp_path / "worker-pidfd", os.O_CREAT | os.O_RDWR, 0o600)
    identity = {
        "pid": 301,
        "procfs_pid": 4321,
        "status_pid": 300,
        "identity_verified": True,
    }
    monkeypatch.setattr(
        "sandbox.execution_backend.open_worker_pidfd",
        lambda status_pid, cgroup_leaf: (pidfd, identity),
    )
    backend._pidfd_is_readable = lambda _fd: False
    cgroup_leaf = tmp_path / "run-cgroup"

    opened_fd, opened_identity = backend._open_worker_identity(300, cgroup_leaf)
    evidence = backend._collect_worker_os_evidence(
        opened_fd, opened_identity, cgroup_leaf, "run-test"
    )

    assert opened_fd == pidfd
    assert opened_identity is identity
    assert backend.evidence_collector.calls == [
        (4321, cgroup_leaf, backend.limits, "run-test")
    ]
    assert evidence["worker_process_identity"] == identity
    assert evidence["collection_status"] == "OBSERVATIONS_COMPLETE"
    os.close(pidfd)


def test_backend_rejects_worker_that_exits_before_evidence_collection(monkeypatch, tmp_path):
    backend = _backend()
    pidfd = os.open(tmp_path / "worker-pidfd", os.O_CREAT | os.O_RDWR, 0o600)
    monkeypatch.setattr(
        "sandbox.execution_backend.open_worker_pidfd",
        lambda _status_pid, _cgroup_leaf: (pidfd, {"procfs_pid": 4321}),
    )
    backend._pidfd_is_readable = lambda _fd: True

    with pytest.raises(SandboxUnavailable, match="exited before"):
        backend._open_worker_identity(300, tmp_path / "run-cgroup")
    with pytest.raises(OSError):
        os.fstat(pidfd)


def test_backend_rejects_worker_that_exits_during_evidence_collection(tmp_path):
    backend = _backend()
    pidfd = os.open(tmp_path / "worker-pidfd", os.O_CREAT | os.O_RDWR, 0o600)
    backend._pidfd_is_readable = lambda _fd: True

    with pytest.raises(SandboxUnavailable, match="exited during"):
        backend._collect_worker_os_evidence(
            pidfd,
            {"procfs_pid": 4321, "identity_verified": True},
            tmp_path / "run-cgroup",
            "run-test",
        )
    assert backend.evidence_collector.calls == [
        (4321, tmp_path / "run-cgroup", backend.limits, "run-test")
    ]
    os.close(pidfd)


class _TcbRun:
    def __init__(self):
        self.closed = False

    def close(self):
        self.closed = True


class _TcbClient:
    def finalize(self, _run):
        return {
            "observation": {
                "populated": False,
                "cgroup_root_removed": True,
                "process_enumeration_complete": True,
                "process_set_empty": True,
                "resource_policy_verified": True,
                "confinement_policy_preserved": True,
                "enrollment_record_verified": True,
                "cgroup_root_identity_verified": True,
                "subtree_removal_evidence_verified": True,
                "observer_authoritative": True,
                "dac_containment_verified": True,
            },
            "verdict": {"status": "VERIFIED", "code": "RUN_ENVELOPE_CLOSED"},
        }


@pytest.mark.parametrize(("worker_readable", "expected"), [(False, False), (True, True)])
def test_cleanup_requires_actual_worker_pidfd_exit(
    tmp_path, worker_readable, expected
):
    backend = SandboxExecutionBackend.__new__(SandboxExecutionBackend)
    backend.require_external_tcb = True
    backend.tcb_client = _TcbClient()
    launcher_fd = os.open(tmp_path / "launcher-pidfd", os.O_CREAT | os.O_RDWR, 0o600)
    worker_fd = os.open(tmp_path / "worker-pidfd", os.O_CREAT | os.O_RDWR, 0o600)
    backend._pidfd_is_readable = lambda fd: (
        True if fd == launcher_fd else worker_readable
    )
    tcb_run = _TcbRun()

    try:
        result = backend._cleanup_run(
            None, None, None, None, None, None,
            tcb_run=tcb_run,
            process_pidfd=launcher_fd,
            worker_pidfd=worker_fd,
        )
        assert result["worker_pidfd_readable"] is worker_readable
        assert result["termination_verified"] is expected
        assert tcb_run.closed is True
        if not worker_readable:
            assert "actual worker pidfd remains live" in result["cleanup_error"]
        with pytest.raises(OSError):
            os.fstat(worker_fd)
    finally:
        os.close(launcher_fd)
