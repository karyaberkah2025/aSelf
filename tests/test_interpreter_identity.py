from __future__ import annotations

import hashlib
import os
import sys
import subprocess
from pathlib import Path

import pytest

from sandbox.cgroup_exec import (
    _running_interpreter_identity,
    _verify_running_interpreter,
)


def test_runtime_interpreter_identity_is_measured_inside_the_current_process():
    observed = _running_interpreter_identity()
    assert observed["sys_version"] == sys.version
    assert observed["sys_executable"] == sys.executable
    assert observed["proc_self_exe"] == os.readlink("/proc/self/exe")
    assert observed["st_dev"] > 0
    assert observed["st_ino"] > 0
    assert len(observed["sha256"]) == 64
    assert observed["uname"]["release"]


def test_runtime_interpreter_pin_accepts_exact_running_inode():
    observed = _running_interpreter_identity()
    verified = _verify_running_interpreter(
        observed["sha256"], observed["st_dev"], observed["st_ino"]
    )
    assert verified == observed


def test_runtime_interpreter_pin_blocks_harness_unit_interpreter_mismatch():
    observed = _running_interpreter_identity()
    wrong_digest = hashlib.sha256(b"deliberately different interpreter").hexdigest()
    with pytest.raises(RuntimeError, match="RT-88 interpreter identity mismatch"):
        _verify_running_interpreter(
            wrong_digest, observed["st_dev"], observed["st_ino"]
        )


def test_cgroup_helper_blocks_before_cgroup_setup_when_runtime_interpreter_differs():
    helper = Path(__file__).resolve().parents[1] / "sandbox" / "cgroup_exec.py"
    wrong_digest = "0" * 64
    args = [
        sys.executable, "-I", "-S", str(helper), "/does-not-exist", "--",
        "1", "1", "1",
        "--runtime-interpreter-pin", wrong_digest, "0", "0",
        "--exec-fd", "10", wrong_digest, "0", "0",
        "--worker-seccomp-fd", "11", wrong_digest, "1",
        "--worker-bootstrap-fd", "12", wrong_digest, "1",
        "/usr/bin/true",
    ]
    result = subprocess.run(
        args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8", errors="replace",
        check=False, timeout=5.0,
    )
    assert result.returncode == 125
    assert "RT-88 interpreter identity mismatch" in result.stderr
    assert "cgroup pre-exec failed" in result.stderr


def test_runtime_interpreter_pin_rejects_inode_mismatch():
    observed = _running_interpreter_identity()
    with pytest.raises(RuntimeError, match="RT-88 interpreter identity mismatch"):
        _verify_running_interpreter(
            observed["sha256"], observed["st_dev"] + 1, observed["st_ino"]
        )
