from __future__ import annotations

import os
from dataclasses import replace
from pathlib import Path

import pytest

from sandbox.execution_backend import SandboxUnavailable, _open_verified_tcb_cgroup_target
from sandbox.run_envelope import RunEnvelopeIdentity, build_enrollment_record_digest
from sandbox.systemd_tcb_client import RemoteTcbRun


def _make_remote_run(tmp_path: Path) -> tuple[RemoteTcbRun, Path, Path]:
    run_id = "run-" + "a" * 24
    unit_name = f"frontier-run@{run_id}.service"
    parent = tmp_path / "sys" / "fs" / "cgroup" / "system.slice"
    root = parent / unit_name
    leaf = root / "init"
    leaf.mkdir(parents=True)
    procs = leaf / "cgroup.procs"
    procs.write_text("", encoding="ascii")
    os.chmod(procs, 0o644)
    # The backend source and the enrolled run target are sibling cgroups.
    # Their common ancestor must expose a writable cgroup.procs for migration.
    common_procs = parent / "cgroup.procs"
    common_procs.write_text("", encoding="ascii")
    os.chmod(common_procs, 0o644)
    source_cgroup = parent / "frontier-backend.service" / "init"
    source_cgroup.mkdir(parents=True)
    (source_cgroup / "cgroup.procs").write_text("", encoding="ascii")
    root_stat = root.stat()
    parent_stat = parent.stat()
    provisional = RunEnvelopeIdentity(
        run_id=run_id,
        unit_name=unit_name,
        invocation_id="b" * 32,
        control_group=f"/system.slice/{unit_name}",
        cgroup_dev=root_stat.st_dev,
        cgroup_ino=root_stat.st_ino,
        delegated_parent="/system.slice",
        parent_dev=parent_stat.st_dev,
        parent_ino=parent_stat.st_ino,
        cgroup_type="domain",
        policy_digest="c" * 64,
        payload_digest="d" * 64,
        backend_pid=os.getpid(),
        backend_uid=max(os.getuid(), 1),
        backend_gid=max(os.getgid(), 1),
        backend_start_time="123",
        backend_boot_id="11111111-2222-3333-4444-555555555555",
        enrollment_record_digest="0" * 64,
    )
    identity = replace(
        provisional,
        enrollment_record_digest=build_enrollment_record_digest(provisional),
    )
    pin_fd = os.open(
        leaf,
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
    )
    worker_id = 65534 if os.getuid() != 65534 else 65533
    run = RemoteTcbRun(
        identity=identity,
        enrollment_signature={},
        leaf_fd=pin_fd,
        leaf_path=leaf,
        public_key_fingerprint="e" * 64,
        worker_uid=worker_id,
        worker_gid=worker_id,
    )
    return run, leaf, source_cgroup


def test_backend_reopens_tcb_pinned_leaf_and_checks_all_inode_anchors(tmp_path):
    run, leaf, source_cgroup = _make_remote_run(tmp_path)
    try:
        reopened_fd = _open_verified_tcb_cgroup_target(run, source_cgroup_path=source_cgroup)
        try:
            reopened = os.fstat(reopened_fd)
            pinned = os.fstat(run.leaf_fd)
            assert (reopened.st_dev, reopened.st_ino) == (pinned.st_dev, pinned.st_ino)
        finally:
            os.close(reopened_fd)
    finally:
        run.close()


def test_backend_rejects_leaf_path_replacement_after_tcb_pin(tmp_path):
    run, leaf, source_cgroup = _make_remote_run(tmp_path)
    try:
        old_leaf = leaf.with_name("init-pinned")
        leaf.rename(old_leaf)
        leaf.mkdir()
        procs = leaf / "cgroup.procs"
        procs.write_text("", encoding="ascii")
        os.chmod(procs, 0o644)
        with pytest.raises(SandboxUnavailable, match="TCB-pinned directory"):
            _open_verified_tcb_cgroup_target(run, source_cgroup_path=source_cgroup)
    finally:
        run.close()


def test_backend_rejects_non_writable_target_cgroup_procs(tmp_path):
    run, leaf, source_cgroup = _make_remote_run(tmp_path)
    try:
        os.chmod(leaf / "cgroup.procs", 0o444)
        with pytest.raises(SandboxUnavailable, match="not writable only by the trusted backend"):
            _open_verified_tcb_cgroup_target(run, source_cgroup_path=source_cgroup)
    finally:
        run.close()


def test_backend_rejects_symlink_in_cgroup_leaf_path(tmp_path):
    run, leaf, source_cgroup = _make_remote_run(tmp_path)
    try:
        old_leaf = leaf.with_name("init-real")
        leaf.rename(old_leaf)
        leaf.symlink_to(old_leaf, target_is_directory=True)
        with pytest.raises(SandboxUnavailable):
            _open_verified_tcb_cgroup_target(run, source_cgroup_path=source_cgroup)
    finally:
        run.close()

def test_backend_rejects_missing_common_ancestor_cgroup_migration_authority(tmp_path, monkeypatch):
    run, leaf, source_cgroup = _make_remote_run(tmp_path)
    common_ancestor = leaf.parent.parent
    real_open = os.open

    def deny_common_ancestor_write(path, flags, *args, **kwargs):
        dir_fd = kwargs.get("dir_fd")
        if path == "cgroup.procs" and dir_fd is not None:
            try:
                opened_path = Path(os.readlink(f"/proc/self/fd/{dir_fd}"))
            except OSError:
                opened_path = None
            if opened_path == common_ancestor and flags & os.O_WRONLY:
                raise PermissionError(13, "Permission denied", path)
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny_common_ancestor_write)
    try:
        with pytest.raises(SandboxUnavailable, match="common-ancestor cgroup.procs"):
            _open_verified_tcb_cgroup_target(run, source_cgroup_path=source_cgroup)
    finally:
        run.close()
