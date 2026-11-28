from __future__ import annotations

import os
import stat

from sandbox.execution_backend import SandboxExecutionBackend


def test_workspace_file_mode_is_exact_even_under_restrictive_umask(tmp_path):
    target = tmp_path / "worker.py"
    previous_umask = os.umask(0o077)
    try:
        SandboxExecutionBackend._write_file(target, b"print('frontier')\n")
    finally:
        os.umask(previous_umask)

    assert stat.S_IMODE(target.stat().st_mode) == 0o444
    assert target.read_bytes() == b"print('frontier')\n"
