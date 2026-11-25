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
    cgroup: str,
    namespace_file: Path,
    start: str = "12345",
    comm: str = "frontier-worker",
) -> None:
    process = proc / str(pid)
    (process / "ns").mkdir(parents=True)
    (process / "task" / str(pid)).mkdir(parents=True)
    fields = ["S", str(parent)] + ["0"] * 17 + [start]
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
    (process / "task" / str(pid) / "children").write_text("", encoding="ascii")


def _fixture(
    tmp_path: Path,
    *,
    worker_nspid: str = "4321 2",
    worker_cgroup: str = "/frontier/run-1",
):
    proc = tmp_path / "proc"
    cgroup_root = tmp_path / "sys" / "fs" / "cgroup"
    leaf = cgroup_root / "frontier" / "run-1"
    leaf.mkdir(parents=True)
    namespace = tmp_path / "pidns-worker"
    namespace.write_text("worker namespace", encoding="ascii")
    outer_namespace = tmp_path / "pidns-outer"
    outer_namespace.write_text("outer namespace", encoding="ascii")

    _write_process(
        proc, 100, parent=1, nspid="100", cgroup="/frontier/run-1",
        namespace_file=outer_namespace, start="10000", comm="bwrap-monitor",
    )
    _write_process(
        proc, 4000, parent=100, nspid="4000 1", cgroup="/frontier/run-1",
        namespace_file=namespace, start="11111", comm="bwrap-init",
    )
    _write_process(
        proc, 4321, parent=4000, nspid=worker_nspid, cgroup=worker_cgroup,
        namespace_file=namespace, start="12345", comm="a) (S 0 0 0",
    )
    (proc / "4000" / "task" / "4000" / "children").write_text("4321\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("100\n4000\n4321\n", encoding="ascii")
    fd = os.open(tmp_path / "pidfd-placeholder", os.O_CREAT | os.O_RDWR, 0o600)
    return proc, cgroup_root, leaf, fd


def _open(proc, cgroup_root, leaf, fd, status_pid=4000, target_pid=4321):
    return open_worker_pidfd(
        status_pid,
        leaf,
        proc_root=proc,
        cgroup_root=cgroup_root,
        pidfd_open=lambda pid, flags: fd,
        pidfd_target=lambda _fd: target_pid,
    )


def test_resolves_bwrap_status_init_to_unique_direct_worker_child(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path, worker_nspid="4321 2")
    try:
        result_fd, identity = _open(proc, cgroup_root, leaf, fd)
        assert result_fd == fd
        assert identity["status_pid"] == 4000
        assert identity["status_pid_role"] == "pid_namespace_init"
        assert identity["pid"] == 4321
        assert identity["parent_pid"] == 4000
        assert identity["nspid"] == [4321, 2]
        assert identity["start_time"] == "12345"
        assert identity["identity_verified"] is True
    finally:
        os.close(fd)


def test_accepts_status_pid_when_it_is_already_the_worker(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path, worker_nspid="4321 3")
    try:
        _result_fd, identity = _open(
            proc, cgroup_root, leaf, fd, status_pid=4321, target_pid=4321
        )
        assert identity["status_pid_role"] == "application_worker"
        assert identity["pid"] == 4321
        assert identity["nspid"] == [4321, 3]
    finally:
        os.close(fd)


def test_does_not_assume_a_fixed_inner_worker_pid(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path, worker_nspid="4321 7")
    try:
        _result_fd, identity = _open(proc, cgroup_root, leaf, fd)
        assert identity["nspid"] == [4321, 7]
    finally:
        os.close(fd)


def test_rejects_ambiguous_multiple_direct_children(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)
    namespace = proc / "4321" / "ns" / "pid"
    _write_process(
        proc, 4322, parent=4000, nspid="4322 3", cgroup="/frontier/run-1",
        namespace_file=namespace, start="12346",
    )
    (proc / "4000" / "task" / "4000" / "children").write_text("4321 4322\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("100\n4000\n4321\n4322\n", encoding="ascii")
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            _open(proc, cgroup_root, leaf, fd)
    finally:
        os.close(fd)


def test_rejects_worker_outside_exact_run_cgroup(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path, worker_cgroup="/frontier/other-run")
    (leaf / "cgroup.procs").write_text("100\n4000\n", encoding="ascii")
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            _open(proc, cgroup_root, leaf, fd)
    finally:
        os.close(fd)


def test_rejects_worker_in_another_pid_namespace(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)
    other_namespace = tmp_path / "pidns-other"
    other_namespace.write_text("other namespace", encoding="ascii")
    worker_ns = proc / "4321" / "ns" / "pid"
    worker_ns.unlink()
    worker_ns.hardlink_to(other_namespace)
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            _open(proc, cgroup_root, leaf, fd)
    finally:
        os.close(fd)


def test_rejects_worker_missing_from_cgroup_procs(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)
    (leaf / "cgroup.procs").write_text("100\n4000\n", encoding="ascii")
    try:
        with pytest.raises(WorkerIdentityError, match="exactly one direct application child"):
            _open(proc, cgroup_root, leaf, fd)
    finally:
        os.close(fd)


def test_rejects_pidfd_for_different_process(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)
    # The resolver owns and closes the descriptor after rejecting its target.
    with pytest.raises(WorkerIdentityError, match="does not identify"):
        _open(proc, cgroup_root, leaf, fd, target_pid=4000)


def test_rejects_pid_reuse_during_open(tmp_path):
    proc, cgroup_root, leaf, fd = _fixture(tmp_path)

    def racing_pidfd_open(pid, flags):
        stat_path = proc / str(pid) / "stat"
        raw = stat_path.read_text(encoding="ascii")
        stat_path.write_text(raw.rsplit(" ", 1)[0] + " 99999", encoding="ascii")
        return fd

    # The resolver closes the pidfd when the post-open identity snapshot changes.
    with pytest.raises(WorkerIdentityError, match="identity changed"):
        open_worker_pidfd(
            4000,
            leaf,
            proc_root=proc,
            cgroup_root=cgroup_root,
            pidfd_open=racing_pidfd_open,
            pidfd_target=lambda _fd: 4321,
        )
