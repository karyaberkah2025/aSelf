"""Adversarial tests proving that execution is bound to a verified open FD."""
from __future__ import annotations

import hashlib
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from sandbox.execution_backend import CgroupV2Manager, SandboxExecutionBackend, SandboxLimits
from sandbox.seccomp_policy import build_worker_filter_fd


def _manager() -> CgroupV2Manager:
    parent = os.environ.get("FRONTIER_CGROUP_PARENT")
    if not parent:
        pytest.skip("FRONTIER_CGROUP_PARENT is not set")
    manager = CgroupV2Manager(parent)
    check = manager.inspect()
    assert check.status == "PASS", check.detail
    return manager


def _trusted_exec_descriptors() -> tuple[int, str, int, int, str, int]:
    try:
        worker_seccomp_fd, worker_seccomp_digest, _rules = build_worker_filter_fd()
    except Exception as exc:
        pytest.skip(f"worker seccomp BPF cannot be built on this host: {exc}")
    worker_seccomp_size = os.fstat(worker_seccomp_fd).st_size
    try:
        bootstrap_fd, bootstrap_digest, bootstrap_size = (
            SandboxExecutionBackend._open_verified_root_owned_file(
                Path("/usr/libexec/frontier/worker_bootstrap.py"),
                label="trusted worker bootstrap for FD pinning regression",
            )
        )
    except Exception as exc:
        os.close(worker_seccomp_fd)
        pytest.skip(f"root-owned trusted worker bootstrap is not installed: {exc}")
    return (
        worker_seccomp_fd, worker_seccomp_digest, worker_seccomp_size,
        bootstrap_fd, bootstrap_digest, bootstrap_size,
    )


def _kill_remove(manager: CgroupV2Manager, leaf: Path) -> None:
    pin = manager.directory_pin(leaf)
    if pin is None:
        raise RuntimeError(f"retained cgroup directory pin is missing: {leaf}")
    if not manager.kill_all(
        leaf, timeout=3.0, expected_parent=manager.parent, directory_pin=pin
    ):
        raise RuntimeError(f"cgroup.kill did not verify populated=0: {leaf}")
    manager.remove(leaf)
    manager.release_pin(leaf)


def _run_fd_helper(
    manager: CgroupV2Manager,
    leaf: Path,
    fd: int,
    digest: str,
    dev: int,
    ino: int,
    argv0: str,
    worker_seccomp_fd: int,
    worker_seccomp_digest: str,
    worker_seccomp_size: int,
    bootstrap_fd: int,
    bootstrap_digest: str,
    bootstrap_size: int,
) -> subprocess.Popen[bytes]:
    limits = SandboxLimits()
    helper = Path(__file__).resolve().parents[1] / "sandbox" / "cgroup_exec.py"
    command = [
        sys.executable, "-I", str(helper), str(leaf), "--",
        str(limits.cpu_time_seconds), str(limits.memory_max_bytes),
        str(limits.file_size_max_bytes),
        "--exec-fd", str(fd), digest, str(dev), str(ino),
        "--worker-seccomp-fd", str(worker_seccomp_fd),
        worker_seccomp_digest, str(worker_seccomp_size),
        "--worker-bootstrap-fd", str(bootstrap_fd),
        bootstrap_digest, str(bootstrap_size), argv0,
    ]
    return subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        pass_fds=(fd, worker_seccomp_fd, bootstrap_fd),
        start_new_session=True,
    )


def _finish(manager: CgroupV2Manager, leaf: Path, proc: subprocess.Popen[bytes]) -> None:
    _kill_remove(manager, leaf)
    if proc.poll() is None:
        try:
            proc.wait(timeout=3.0)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)


def test_execve_fd_survives_path_replacement_and_runs_original_inode(tmp_path: Path):
    manager = _manager()
    true_path = Path(shutil.which("true") or "/usr/bin/true").resolve(strict=True)
    false_path = Path(shutil.which("false") or "/usr/bin/false").resolve(strict=True)
    pinned_path = tmp_path / "pinned-executable"
    replacement_path = tmp_path / "replacement-executable"
    shutil.copyfile(true_path, pinned_path)
    shutil.copyfile(false_path, replacement_path)
    pinned_path.chmod(0o755)
    replacement_path.chmod(0o755)

    fd = os.open(pinned_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    worker_seccomp_fd, worker_seccomp_digest, worker_seccomp_size, bootstrap_fd, bootstrap_digest, bootstrap_size = _trusted_exec_descriptors()
    st = os.fstat(fd)
    digest = hashlib.sha256(os.pread(fd, st.st_size, 0)).hexdigest()
    os.replace(replacement_path, pinned_path)

    limits = SandboxLimits()
    leaf = manager.create("r5-fd-" + os.urandom(6).hex(), limits)
    proc: subprocess.Popen[bytes] | None = None
    try:
        assert os.execve in getattr(os, "supports_fd", set())
        proc = _run_fd_helper(manager, leaf, fd, digest, st.st_dev, st.st_ino, str(pinned_path), worker_seccomp_fd, worker_seccomp_digest, worker_seccomp_size, bootstrap_fd, bootstrap_digest, bootstrap_size)
        os.close(fd)
        stdout, stderr = proc.communicate(timeout=8.0)
        assert proc.returncode == 0, (
            "FD-bound exec should run original /usr/bin/true even though pathname "
            f"now names /usr/bin/false; got {proc.returncode}; "
            f"stdout={stdout!r}; stderr={stderr.decode('utf-8', 'replace')!r}"
        )
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        for descriptor in (worker_seccomp_fd, bootstrap_fd):
            try:
                os.close(descriptor)
            except OSError:
                pass
        if proc is not None:
            _finish(manager, leaf, proc)
        else:
            _kill_remove(manager, leaf)


def test_fd_digest_mismatch_fails_closed_before_exec(tmp_path: Path):
    manager = _manager()
    true_path = Path(shutil.which("true") or "/usr/bin/true").resolve(strict=True)
    fd = os.open(true_path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    worker_seccomp_fd, worker_seccomp_digest, worker_seccomp_size, bootstrap_fd, bootstrap_digest, bootstrap_size = _trusted_exec_descriptors()
    st = os.fstat(fd)
    actual_digest = hashlib.sha256(os.pread(fd, st.st_size, 0)).hexdigest()
    digest = "0" * 64 if actual_digest != "0" * 64 else "1" * 64
    limits = SandboxLimits()
    leaf = manager.create("r5-fd-deny-" + os.urandom(6).hex(), limits)
    proc: subprocess.Popen[bytes] | None = None
    try:
        proc = _run_fd_helper(manager, leaf, fd, digest, st.st_dev, st.st_ino, str(true_path), worker_seccomp_fd, worker_seccomp_digest, worker_seccomp_size, bootstrap_fd, bootstrap_digest, bootstrap_size)
        os.close(fd)
        _stdout, stderr = proc.communicate(timeout=8.0)
        assert proc.returncode == 125, proc.returncode
        assert b"SHA-256 differs" in stderr, stderr.decode("utf-8", "replace")
    finally:
        for descriptor in (fd, worker_seccomp_fd, bootstrap_fd):
            try:
                os.close(descriptor)
            except OSError:
                pass
        if proc is not None:
            _finish(manager, leaf, proc)
        else:
            _kill_remove(manager, leaf)


def test_helper_rejects_implicit_path_execution_mode(tmp_path: Path):
    """Missing FD mode must not silently activate the legacy pathname path."""
    helper = Path(__file__).resolve().parents[1] / "sandbox" / "cgroup_exec.py"
    missing_cgroup = tmp_path / "must-not-be-touched"
    completed = subprocess.run(
        [
            sys.executable, "-I", str(helper), str(missing_cgroup), "--",
            "1", str(64 * 1024 * 1024), str(1024 * 1024),
            "/usr/bin/true",
        ],
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        check=False,
        timeout=5.0,
    )
    assert completed.returncode == 125
    assert b"execution mode must be --exec-fd or --fixed-canary" in completed.stderr
    assert not missing_cgroup.exists()
