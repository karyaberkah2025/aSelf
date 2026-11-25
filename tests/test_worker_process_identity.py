from __future__ import annotations

import os
from pathlib import Path

import pytest

from sandbox.worker_process_identity import WorkerIdentityError, open_worker_pidfd


def _write_process(proc: Path, pid: int, *, nspid: str = "4321 1", cgroup: str = "/frontier/run-1", start: str = "12345") -> None:
    process = proc / str(pid)
    process.mkdir(parents=True)
    # /proc/<pid>/stat: after the comm field, index 19 is field 22 (starttime).
    fields = ["S"] + ["0"] * 18 + [start]
    (process / "stat").write_text(f"{pid} (frontier-worker) " + " ".join(fields), encoding="ascii")
    (process / "status").write_text(f"Name:\tpython3\nNSpid:\t{nspid}\n", encoding="ascii")
    (process / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")


def _fixture(tmp_path: Path, *, nspid: str = "4321 1", cgroup: str = "/frontier/run-1"):
    proc = tmp_path / "proc"
    cgroup_root = tmp_path / "sys" / "fs" / "cgroup"
    leaf = cgroup_root / "frontier" / "run-1"
    leaf.mkdir(parents=True)
    _write_process(proc, 4321, nspid=nspid, cgroup=cgroup)
    fd = os.open(tmp_path / "pidfd-placeholder", os.O_CREAT | os.O_RDWR, 0o600)
    return proc, cgroup_root, leaf, fd


def test_worker_pidfd_binds_to_exact_pid_namespace_and_cgroup(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)
    opened = []

    def fake_pidfd_open(pid, flags):
        opened.append((pid, flags))
        return fd

    try:
        result_fd, identity = open_worker_pidfd(
            4321, leaf, proc_root=proc, cgroup_root=cgroup_root, pidfd_open=fake_pidfd_open
        )
        assert result_fd == fd
        assert opened == [(4321, 0)]
        assert identity == {
            "pid": 4321,
            "start_time": "12345",
            "nspid": [4321, 1],
            "cgroup_path": "/frontier/run-1",
            "identity_source": "bubblewrap_child_pid+procfs+pidfd",
            "identity_verified": True,
        }
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    ("nspid", "cgroup", "message"),
    [
        ("4321", "/frontier/run-1", "nested PID namespace"),
        ("4321 7", "/frontier/run-1", "PID 1"),
        ("4321 1", "/frontier/other-run", "exact run cgroup"),
    ],
)
def test_worker_pidfd_rejects_wrong_namespace_or_cgroup(tmp_path, nspid, cgroup, message):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path, nspid=nspid, cgroup=cgroup)
    try:
        with pytest.raises(WorkerIdentityError, match=message):
            open_worker_pidfd(
                4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=lambda _pid, _flags: fd,
            )
    finally:
        os.close(fd)


def test_worker_pidfd_rejects_pid_reuse_during_open(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)

    def racing_pidfd_open(pid, flags):
        stat_path = proc / str(pid) / "stat"
        text = stat_path.read_text(encoding="ascii")
        stat_path.write_text(text.rsplit(" ", 1)[0] + " 99999", encoding="ascii")
        return fd

    with pytest.raises(WorkerIdentityError, match="identity changed"):
        open_worker_pidfd(
            4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=racing_pidfd_open,
        )
    os.close(fd)
