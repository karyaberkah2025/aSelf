"""Pin the actual Bubblewrap child process, not its launcher or PID-namespace reaper.

Bubblewrap's --json-status-fd child-pid identifies the command process in the
PID namespace from which Bubblewrap was invoked. With Bubblewrap's normal
reaper enabled, that command is not PID 1. Do not hard-code NSpid[-1] == 1
(or == 2): bind the status PID to the exact run cgroup, its PID namespace,
its same-namespace parent, procfs start-time, and a kernel pidfd instead.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable


class WorkerIdentityError(RuntimeError):
    """Bubblewrap's reported command PID cannot be pinned as the live worker."""


def _read_stat(pid: int, proc_root: Path) -> tuple[int, str]:
    try:
        raw = (proc_root / str(pid) / "stat").read_text(encoding="ascii")
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read worker stat for pid {pid}: {type(exc).__name__}"
        ) from exc
    # comm is parenthesized but may itself contain ')' and whitespace.
    close = raw.rfind(")")
    if close < 0 or not raw.startswith(f"{pid} ("):
        raise WorkerIdentityError("malformed /proc PID stat record")
    fields = raw[close + 2 :].split()
    # Fields after comm begin at field 3 (state); ppid is field 4 and
    # starttime is field 22, hence indexes 1 and 19 in this suffix.
    if len(fields) <= 19:
        raise WorkerIdentityError("truncated /proc PID stat record")
    try:
        parent_pid = int(fields[1], 10)
    except ValueError as exc:
        raise WorkerIdentityError("invalid parent PID in /proc stat record") from exc
    if parent_pid <= 0:
        raise WorkerIdentityError("worker has no valid parent process")
    return parent_pid, fields[19]


def _read_cgroup(pid: int, proc_root: Path) -> str:
    try:
        lines = (proc_root / str(pid) / "cgroup").read_text(
            encoding="ascii"
        ).splitlines()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read cgroup identity for pid {pid}: {type(exc).__name__}"
        ) from exc
    unified = [line[3:] for line in lines if line.startswith("0::")]
    if len(unified) != 1 or not unified[0].startswith("/"):
        raise WorkerIdentityError("process has no unambiguous cgroup-v2 identity")
    return unified[0]


def _read_nspid(pid: int, proc_root: Path) -> tuple[int, ...]:
    try:
        lines = (proc_root / str(pid) / "status").read_text(
            encoding="ascii"
        ).splitlines()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read process status for pid {pid}: {type(exc).__name__}"
        ) from exc
    matches = [line for line in lines if line.startswith("NSpid:")]
    if len(matches) != 1:
        raise WorkerIdentityError("kernel did not expose one unambiguous NSpid row")
    try:
        values = tuple(int(item, 10) for item in matches[0].split()[1:])
    except ValueError as exc:
        raise WorkerIdentityError("malformed NSpid row") from exc
    if len(values) < 2 or values[0] != pid or any(value <= 0 for value in values):
        raise WorkerIdentityError("process is not visible in a distinct nested PID namespace")
    return values


def _pid_namespace_identity(pid: int, proc_root: Path) -> tuple[int, int]:
    try:
        st = os.stat(proc_root / str(pid) / "ns" / "pid")
    except OSError as exc:
        raise WorkerIdentityError(
            f"cannot pin PID namespace for pid {pid}: {type(exc).__name__}"
        ) from exc
    return st.st_dev, st.st_ino


def _read_process_identity(pid: int, proc_root: Path, expected_cgroup: str) -> dict[str, object]:
    parent_pid, start_time = _read_stat(pid, proc_root)
    cgroup_path = _read_cgroup(pid, proc_root)
    if cgroup_path != expected_cgroup:
        raise WorkerIdentityError("Bubblewrap child is not enrolled in the exact run cgroup")
    nspid = _read_nspid(pid, proc_root)
    # PID 1 is the namespace reaper, not the command reported by bwrap.
    # Only distinguish init from a command process; do not assume a fixed
    # numeric PID for the command because namespace topology is runtime-specific.
    if nspid[-1] == 1:
        raise WorkerIdentityError("Bubblewrap status PID resolves to the PID-namespace init/reaper")
    namespace_identity = _pid_namespace_identity(pid, proc_root)

    parent_cgroup = _read_cgroup(parent_pid, proc_root)
    if parent_cgroup != expected_cgroup:
        raise WorkerIdentityError("worker's parent is outside the exact run cgroup")
    parent_namespace = _pid_namespace_identity(parent_pid, proc_root)
    if parent_namespace != namespace_identity:
        raise WorkerIdentityError("worker parent is not in the worker's PID namespace")
    parent_pid_parent, parent_start_time = _read_stat(parent_pid, proc_root)
    if parent_pid_parent <= 0 or not parent_start_time:
        raise WorkerIdentityError("worker PID-namespace parent identity is incomplete")

    return {
        "pid": pid,
        "parent_pid": parent_pid,
        "start_time": start_time,
        "nspid": list(nspid),
        "cgroup_path": cgroup_path,
        "pid_namespace_dev": namespace_identity[0],
        "pid_namespace_ino": namespace_identity[1],
        "parent_start_time": parent_start_time,
    }


def _pidfd_target(pidfd: int, proc_root: Path) -> int:
    try:
        lines = (proc_root / "self" / "fdinfo" / str(pidfd)).read_text(
            encoding="ascii"
        ).splitlines()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError("cannot read kernel pidfd fdinfo") from exc
    matches = [line for line in lines if line.startswith("Pid:")]
    if len(matches) != 1:
        raise WorkerIdentityError("descriptor is not an identifiable kernel pidfd")
    try:
        return int(matches[0].split()[1], 10)
    except (IndexError, ValueError) as exc:
        raise WorkerIdentityError("kernel pidfd target is malformed or exited") from exc


def open_worker_pidfd(
    pid: int,
    cgroup_leaf: str | os.PathLike[str],
    *,
    proc_root: str | os.PathLike[str] = "/proc",
    cgroup_root: str | os.PathLike[str] = "/sys/fs/cgroup",
    pidfd_open: Callable[[int, int], int] | None = None,
    pidfd_target: Callable[[int], int] | None = None,
) -> tuple[int, dict[str, object]]:
    """Pin Bubblewrap's reported command process and reject ambiguous identity.

    The caller must pass the integer from the trusted, hash-pinned Bubblewrap
    --json-status-fd record. The pidfd is opened before the second identity
    snapshot; a changed PID, cgroup, parent, or PID namespace is DENY.
    """
    if type(pid) is not int or pid <= 1:
        raise WorkerIdentityError("Bubblewrap child PID must be an exact integer greater than 1")
    proc = Path(proc_root)
    root = Path(cgroup_root)
    leaf = Path(cgroup_leaf)
    try:
        relative = leaf.relative_to(root)
    except ValueError as exc:
        raise WorkerIdentityError("run cgroup leaf is outside the unified cgroup root") from exc
    if not relative.parts or any(part in ("", ".", "..") for part in relative.parts):
        raise WorkerIdentityError("run cgroup leaf path is not a strict descendant")
    expected_cgroup = "/" + relative.as_posix()

    before = _read_process_identity(pid, proc, expected_cgroup)
    opener = pidfd_open or getattr(os, "pidfd_open", None)
    if opener is None:
        raise WorkerIdentityError("kernel pidfd_open support is required")
    try:
        fd = opener(pid, 0)
    except OSError as exc:
        raise WorkerIdentityError(f"cannot open worker pidfd: errno={exc.errno}") from exc
    if type(fd) is not int or fd < 0:
        raise WorkerIdentityError("kernel pidfd_open returned an invalid descriptor")
    try:
        target_reader = pidfd_target or (lambda value: _pidfd_target(value, proc))
        if target_reader(fd) != pid:
            raise WorkerIdentityError("kernel pidfd does not identify the Bubblewrap status PID")
        after = _read_process_identity(pid, proc, expected_cgroup)
        if after != before:
            raise WorkerIdentityError("worker PID, parent, cgroup, or namespace identity changed")
        return fd, {
            **before,
            "identity_source": "trusted_bwrap_status+procfs+pidfd",
            "identity_verified": True,
        }
    except Exception:
        os.close(fd)
        raise
