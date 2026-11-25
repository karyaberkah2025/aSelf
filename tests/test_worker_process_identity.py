from __future__ import annotations

import os
from pathlib import Path

import pytest

from sandbox.worker_process_identity import WorkerIdentityError, open_worker_pidfd


def _write_process(
    proc: Path,
    pid: int,
    *,
    parent: int,
    nspid: str,
    cgroup: str = "/frontier/run-1",
    start: str = "12345",
    comm: str = "frontier-worker",
    namespace_file: Path,
) -> None:
    process = proc / str(pid)
    (process / "ns").mkdir(parents=True)
    fields = ["S", str(parent)] + ["0"] * 18 + [start]
    (process / "stat").write_text(
        f"{pid} ({comm}) " + " ".join(fields),
        encoding="ascii",
    )
    (process / "status").write_text(
        f"Name:\tpython3\nNSpid:\t{nspid}\n",
        encoding="ascii",
    )
    (process / "cgroup").write_text(f"0::{cgroup}\n", encoding="ascii")
    (process / "ns" / "pid").hardlink_to(namespace_file)


def _fixture(tmp_path: Path, *, worker_nspid: str = "4321 2", worker_cgroup: str = "/frontier/run-1"):
    proc = tmp_path / "proc"
    cgroup_root = tmp_path / "sys" / "fs" / "cgroup"
    leaf = cgroup_root / "frontier" / "run-1"
    leaf.mkdir(parents=True)
    namespace = tmp_path / "pidns"
    namespace.write_text("namespace identity", encoding="ascii")
    _write_process(
        proc, 4000, parent=100, nspid="4000 1",
        cgroup="/frontier/run-1", start="11111",
        comm="bwrap-init", namespace_file=namespace,
    )
    _write_process(
        proc, 4321, parent=4000, nspid=worker_nspid,
        cgroup=worker_cgroup, start="12345",
        comm="a) (S 0 0 0", namespace_file=namespace,
    )
    fd = os.open(tmp_path / "pidfd-placeholder", os.O_CREAT | os.O_RDWR, 0o600)
    return proc, cgroup_root, leaf, fd


def test_worker_pidfd_accepts_bwrap_command_pid_2_not_namespace_init(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(worker_nspid="4321 2")
    try:
        result_fd, identity = open_worker_pidfd(
            4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=lambda pid, flags: fd,
            pidfd_target=lambda _fd: 4321,
        )
        assert result_fd == fd
        assert identity["pid"] == 4321
        assert identity["parent_pid"] == 4000
        assert identity["nspid"] == [4321, 2]
        assert identity["start_time"] == "12345"
        assert identity["identity_verified"] is True
    finally:
        os.close(fd)


def test_worker_pidfd_does_not_assume_fixed_inner_pid_number(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(worker_nspid="4321 3")
    try:
        _result_fd, identity = open_worker_pidfd(
            4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=lambda pid, flags: fd,
            pidfd_target=lambda _fd: 4321,
        )
        assert identity["nspid"] == [4321, 3]
    finally:
        os.close(fd)


def test_worker_pidfd_rejects_namespace_init_as_command_pid(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(worker_nspid="4321 1")
    try:
        with pytest.raises(WorkerIdentityError, match="init/reaper"):
            open_worker_pidfd(
                4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=lambda pid, flags: fd,
                pidfd_target=lambda _fd: 4321,
            )
    finally:
        os.close(fd)


def test_worker_pidfd_rejects_wrong_run_cgroup(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(worker_cgroup="/frontier/other-run")
    try:
        with pytest.raises(WorkerIdentityError, match="exact run cgroup"):
            open_worker_pidfd(
                4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=lambda pid, flags: fd,
                pidfd_target=lambda _fd: 4321,
            )
    finally:
        os.close(fd)


def test_worker_pidfd_rejects_parent_in_another_pid_namespace(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture()
    parent_ns = proc / "4000" / "ns" / "pid"
    replacement = tmp_path / "different-pidns"
    replacement.write_text("different namespace", encoding="ascii")
    parent_ns.unlink()
    parent_ns.hardlink_to(replacement)
    try:
        with pytest.raises(WorkerIdentityError, match="parent is not in"):
            open_worker_pidfd(
                4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=lambda pid, flags: fd,
                pidfd_target=lambda _fd: 4321,
            )
    finally:
        os.close(fd)


def test_worker_pidfd_rejects_pidfd_for_different_process(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture()
    try:
        with pytest.raises(WorkerIdentityError, match="does not identify"):
            open_worker_pidfd(
                4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
                pidfd_open=lambda pid, flags: fd,
                pidfd_target=lambda _fd: 4000,
            )
    finally:
        os.close(fd)


def test_worker_pidfd_rejects_pid_reuse_during_open(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture()

    def racing_pidfd_open(pid, flags):
        stat_path = proc / str(pid) / "stat"
        raw = stat_path.read_text(encoding="ascii")
        stat_path.write_text(raw.rsplit(" ", 1)[0] + " 99999", encoding="ascii")
        return fd

    with pytest.raises(WorkerIdentityError, match="identity changed"):
        open_worker_pidfd(
            4321, leaf, proc_root=proc, cgroup_root=cgroup_root,
            pidfd_open=racing_pidfd_open,
            pidfd_target=lambda _fd: 4321,
        )
    os.close(fd)
