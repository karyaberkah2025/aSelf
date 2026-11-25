"""Pin and validate the actual Bubblewrap worker process identity.

The pidfd returned by clone3 identifies the trusted launcher/helper. Bubblewrap
creates the sandbox worker later, so worker identity must be established from
its status PID and checked against procfs, the private PID namespace, and the
run's exact cgroup before supervisor evidence is trusted.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable


class WorkerIdentityError(RuntimeError):
    """The reported Bubblewrap child cannot be bound to a live worker process."""


def _read_identity(pid: int, proc_root: Path) -> dict[str, object]:
    process_dir = proc_root / str(pid)
    try:
        stat_text = (process_dir / "stat").read_text(encoding="ascii")
        close = stat_text.rfind(")")
        if close < 0:
            raise WorkerIdentityError("malformed /proc PID stat record")
        stat_fields = stat_text[close + 2 :].split()
        if len(stat_fields) <= 19:
            raise WorkerIdentityError("truncated /proc PID stat record")
        start_time = stat_fields[19]

        status_lines = (process_dir / "status").read_text(encoding="ascii").splitlines()
        nspid_line = next(
            (line for line in status_lines if line.startswith("NSpid:")), None
        )
        if nspid_line is None:
            raise WorkerIdentityError("kernel did not expose NSpid for worker")
        nspid = tuple(int(item, 10) for item in nspid_line.split()[1:])
        if len(nspid) < 2 or any(item <= 0 for item in nspid):
            raise WorkerIdentityError("worker is not in a distinct nested PID namespace")
        if nspid[0] != pid or nspid[-1] != 1:
            raise WorkerIdentityError("Bubblewrap child is not PID 1 in its private PID namespace")

        cgroup_lines = (process_dir / "cgroup").read_text(encoding="ascii").splitlines()
        unified = [line[3:] for line in cgroup_lines if line.startswith("0::")]
        if len(unified) != 1 or not unified[0].startswith("/"):
            raise WorkerIdentityError("worker does not have one unambiguous cgroup-v2 identity")
        return {
            "pid": pid,
            "start_time": start_time,
            "nspid": list(nspid),
            "cgroup_path": unified[0],
        }
    except WorkerIdentityError:
        raise
    except (OSError, UnicodeError, ValueError, StopIteration) as exc:
        raise WorkerIdentityError(
            f"cannot read authoritative worker identity for pid {pid}: {type(exc).__name__}"
        ) from exc


def open_worker_pidfd(
    pid: int,
    cgroup_leaf: str | os.PathLike[str],
    *,
    proc_root: str | os.PathLike[str] = "/proc",
    cgroup_root: str | os.PathLike[str] = "/sys/fs/cgroup",
    pidfd_open: Callable[[int, int], int] | None = None,
) -> tuple[int, dict[str, object]]:
    """Open a pidfd only after binding the reported PID to the exact run cgroup.

    A before/after start-time and namespace check detects PID reuse across
    pidfd_open(). Any uncertainty closes the descriptor and fails closed.
    """
    if type(pid) is not int or pid <= 1:
        raise WorkerIdentityError("Bubblewrap child PID must be an exact integer greater than 1")
    proc = Path(proc_root)
    cgroup_root_path = Path(cgroup_root)
    leaf = Path(cgroup_leaf)
    try:
        relative = leaf.relative_to(cgroup_root_path)
    except ValueError as exc:
        raise WorkerIdentityError("run cgroup leaf is outside the unified cgroup root") from exc
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise WorkerIdentityError("run cgroup leaf path is not a strict descendant")
    expected_cgroup = "/" + relative.as_posix()

    before = _read_identity(pid, proc)
    if before["cgroup_path"] != expected_cgroup:
        raise WorkerIdentityError("Bubblewrap child is not enrolled in the exact run cgroup")
    opener = pidfd_open or getattr(os, "pidfd_open", None)
    if opener is None:
        raise WorkerIdentityError("kernel pidfd_open support is required for worker identity")
    try:
        fd = opener(pid, 0)
    except OSError as exc:
        raise WorkerIdentityError(f"cannot open worker pidfd: errno={exc.errno}") from exc
    try:
        after = _read_identity(pid, proc)
        if after != before:
            raise WorkerIdentityError("worker PID identity changed while opening pidfd")
        return fd, {
            **before,
            "identity_source": "bubblewrap_child_pid+procfs+pidfd",
            "identity_verified": True,
        }
    except Exception:
        os.close(fd)
        raise
