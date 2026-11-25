from __future__ import annotations

import subprocess
import sys
from pathlib import Path


def test_dumpability_can_be_set_and_read_back_in_isolated_process():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.process_hardening import get_dumpable, set_dumpable
assert set_dumpable(0) == 0
assert get_dumpable() == 0
assert set_dumpable(1) == 1
assert get_dumpable() == 1
print("DUMPABILITY_READBACK=PASS")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DUMPABILITY_READBACK=PASS" in result.stdout
