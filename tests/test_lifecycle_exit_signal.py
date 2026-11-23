"""Real cgroup_exec exit-status and signal propagation tests."""
from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

from sandbox.execution_backend import CgroupV2Manager, SandboxLimits


def _manager() -> CgroupV2Manager:
    parent = os.environ.get("FRONTIER_CGROUP_PARENT")
    if not parent:
        pytest.skip("FRONTIER_CGROUP_PARENT is not set")
    manager = CgroupV2Manager(parent)
    check = manager.inspect()
    assert check.status == "PASS", check.detail
    return manager


@pytest.mark.parametrize(
    ("code", "expected_returncode"),
    [
        ("raise SystemExit(37)", 37),
        ("import os, signal; os.kill(os.getpid(), signal.SIGTERM)", -signal.SIGTERM),
        ("import os, signal; os.kill(os.getpid(), signal.SIGKILL)", -signal.SIGKILL),
    ],
)
def test_cgroup_exec_preserves_exit_and_signal_semantics(code: str, expected_returncode: int):
    manager = _manager()
    limits = SandboxLimits()
    leaf = manager.create("r5-exit-" + os.urandom(6).hex(), limits)
    helper = Path(__file__).resolve().parents[1] / "sandbox" / "cgroup_exec.py"
    command = [
        sys.executable, "-I", str(helper), str(leaf), "--",
        str(limits.cpu_time_seconds), str(limits.memory_max_bytes),
        str(limits.file_size_max_bytes),
        "--fixed-canary", sys.executable, "-I", "-S", "-c", code,
    ]
    proc = subprocess.Popen(
        command,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        close_fds=True,
        start_new_session=True,
    )
    try:
        _stdout, stderr = proc.communicate(timeout=8.0)
        assert proc.returncode == expected_returncode, (
            f"expected {expected_returncode}, got {proc.returncode}; "
            f"stderr={stderr.decode('utf-8', 'replace')}"
        )
    finally:
        if proc.poll() is None:
            manager.kill_all(leaf, timeout=3.0)
            try:
                proc.wait(timeout=3.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        events = (leaf / "cgroup.events").read_text(encoding="ascii")
        if "populated 1" in events.splitlines():
            assert manager.kill_all(leaf, timeout=3.0), f"unverified orphan cgroup: {leaf}"
        manager.remove(leaf)
