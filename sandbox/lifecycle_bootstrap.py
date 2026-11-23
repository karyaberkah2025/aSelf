"""Trusted second-stage bootstrap for the fixed lifecycle canary only.

The command is fixed in source. This module must never be used as an entrypoint
for user-supplied worker code because its seccomp profile permits process
creation and exec for the lifecycle test.
"""
from __future__ import annotations

import os
import sys
from pathlib import Path

WORKSPACE = Path(__file__).resolve().parent
sys.path.insert(0, str(WORKSPACE))
from seccomp_policy import install_lifecycle_canary_lockdown  # noqa: E402


def main() -> int:
    install_lifecycle_canary_lockdown()
    harness = WORKSPACE / "lifecycle_harness.py"
    if not harness.is_file():
        raise RuntimeError(f"fixed lifecycle harness is missing: {harness}")
    # exec, rather than subprocess.run, keeps the bootstrap PID as the harness
    # PID and avoids introducing an unnecessary command-selection interface.
    os.execv(sys.executable, [sys.executable, "-I", "-S", str(harness)])
    return 125


if __name__ == "__main__":
    raise SystemExit(main())
