"""Resolve Bubblewrap's status PID to the actual application worker and pin it.

Bubblewrap's --json-status-fd child-pid may identify its PID-namespace init
(reaper), not the application command. Resolve the process tree by PID
namespace inode and parent relationship; never assume a fixed NSpid value.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Callable


class WorkerIdentityError(RuntimeError):
    """Bubblewrap's status PID cannot be bound to one live application worker."""


def _read_stat(pid: int, proc_root: Path) -> dict[str, object]:
    try:
        raw = (proc_root / str(pid) / "stat").read_text(encoding="ascii")
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read /proc stat for pid {pid}: {type(exc).__name__}"
        ) from exc
    # comm is parenthesized but may itself contain ')' and whitespace.
    close = raw.rfind(")")
    if close < 0 or not raw.startswith(f"{pid} ("):
        raise WorkerIdentityError("malformed /proc PID stat record")
    fields = raw[close + 2 :].split()
    # Suffix begins at field 3 (state); ppid is field 4, starttime is field 22.
    if len(fields) <= 19:
        raise WorkerIdentityError("truncated /proc PID stat record")
    state = fields[0]
    if state in {"Z", "X", "x"}:
        raise WorkerIdentityError(f"process {pid} is not live (state={state})")
    try:
        parent_pid = int(fields[1], 10)
    except ValueError as exc:
        raise WorkerIdentityError("invalid parent PID in /proc stat record") from exc
    start_time = fields[19]
    if parent_pid <= 0 or not start_time.isascii() or not start_time.isdecimal():
        raise WorkerIdentityError("incomplete parent/start-time identity in /proc stat")
    return {
        "pid": pid,
        "parent_pid": parent_pid,
        "start_time": start_time,
        "state": state,
    }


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


def _read_nspid(pid: int, proc_root: Path, *, require_nested: bool) -> tuple[int, ...]:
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
    if (
        not values
        or values[0] != pid
        or any(value <= 0 for value in values)
        or (require_nested and len(values) < 2)
    ):
        raise WorkerIdentityError("process is not verifiably visible in the expected PID namespace")
    return values


def _pid_namespace_identity(pid: int, proc_root: Path) -> tuple[int, int]:
    try:
        st = os.stat(proc_root / str(pid) / "ns" / "pid")
    except OSError as exc:
        raise WorkerIdentityError(
            f"cannot pin PID namespace for pid {pid}: {type(exc).__name__}"
        ) from exc
    return st.st_dev, st.st_ino


def _snapshot(
    pid: int,
    proc_root: Path,
    expected_cgroup: str,
    *,
    require_nested: bool,
) -> dict[str, object]:
    result = _read_stat(pid, proc_root)
    cgroup_path = _read_cgroup(pid, proc_root)
    if cgroup_path != expected_cgroup:
        raise WorkerIdentityError(f"process {pid} is outside the exact run cgroup")
    nspid = _read_nspid(pid, proc_root, require_nested=require_nested)
    namespace = _pid_namespace_identity(pid, proc_root)
    return {
        **result,
        "nspid": list(nspid),
        "cgroup_path": cgroup_path,
        "pid_namespace_dev": namespace[0],
        "pid_namespace_ino": namespace[1],
        "_pid_namespace": namespace,
    }


def _read_children(pid: int, proc_root: Path) -> tuple[int, ...]:
    path = proc_root / str(pid) / "task" / str(pid) / "children"
    try:
        raw = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError) as exc:
        raise WorkerIdentityError(
            f"cannot read direct children of Bubblewrap init pid {pid}: {type(exc).__name__}"
        ) from exc
    if not raw:
        return ()
    try:
        children = tuple(int(value, 10) for value in raw.split())
    except ValueError as exc:
        raise WorkerIdentityError("malformed /proc task children list") from exc
    if any(value <= 1 for value in children) or len(set(children)) != len(children):
        raise WorkerIdentityError("invalid or duplicate PID in /proc task children list")
    return children


def _read_cgroup_procs(
    leaf: Path, *, status_pid: int, proc_root: Path
) -> set[int]:
    try:
        raw = (leaf / "cgroup.procs").read_text(encoding="ascii")
        values = {int(line, 10) for line in raw.splitlines() if line.strip()}
    except (OSError, UnicodeError, ValueError) as exc:
        raise WorkerIdentityError(
            f"cannot read authoritative run cgroup.procs at {leaf}: {type(exc).__name__}"
        ) from exc
    if not values or any(value <= 1 for value in values):
        try:
            proc_cgroup = (proc_root / str(status_pid) / "cgroup").read_text(
                encoding="ascii"
            ).strip()
        except (OSError, UnicodeError) as exc:
            proc_cgroup = f"<unreadable:{type(exc).__name__}>"
        try:
            events = (leaf / "cgroup.events").read_text(encoding="ascii").strip()
        except (OSError, UnicodeError) as exc:
            events = f"<unreadable:{type(exc).__name__}>"
        raise WorkerIdentityError(
            "run cgroup.procs is empty or malformed "
            f"path={str(leaf)!r} raw={raw!r} status_pid={status_pid} "
            f"proc_cgroup={proc_cgroup!r} cgroup_events={events!r}"
        )
    return values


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
    bwrap_status_pid: int,
    cgroup_leaf: str | os.PathLike[str],
    *,
    proc_root: str | os.PathLike[str] = "/proc",
    cgroup_root: str | os.PathLike[str] = "/sys/fs/cgroup",
    pidfd_open: Callable[[int, int], int] | None = None,
    pidfd_target: Callable[[int], int] | None = None,
) -> tuple[int, dict[str, object]]:
    """Resolve status PID to the app worker, then pin it with a kernel pidfd.

    If the status PID's parent is in the same PID namespace, status PID is the
    worker and its parent is the namespace init. Otherwise status PID is the
    init/reaper and the worker must be its unique direct child in the same
    namespace and exact run cgroup. This uses namespace inode topology, not a
    hard-coded NSpid[-1] value.
    """
    if type(bwrap_status_pid) is not int or bwrap_status_pid <= 1:
        raise WorkerIdentityError("Bubblewrap status PID must be an exact integer greater than 1")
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

    status_identity = _snapshot(
        bwrap_status_pid, proc, expected_cgroup, require_nested=True
    )
    cgroup_procs_before = _read_cgroup_procs(
        leaf, status_pid=bwrap_status_pid, proc_root=proc
    )
    if bwrap_status_pid not in cgroup_procs_before:
        raise WorkerIdentityError("Bubblewrap status PID is absent from run cgroup.procs")
    status_parent_pid = int(status_identity["parent_pid"])
    status_parent = _snapshot(
        status_parent_pid, proc, expected_cgroup, require_nested=False
    )

    status_namespace = status_identity["_pid_namespace"]
    parent_namespace = status_parent["_pid_namespace"]
    if parent_namespace == status_namespace:
        # Bubblewrap status already names the application command process.
        worker_pid = bwrap_status_pid
        init_pid = status_parent_pid
        init_identity = status_parent
        status_role = "application_worker"
    else:
        # Bubblewrap status names the PID-namespace init/reaper. Resolve its
        # unique direct child instead of mistakenly attesting the reaper.
        init_pid = bwrap_status_pid
        init_identity = status_identity
        status_role = "pid_namespace_init"
        candidates: list[dict[str, object]] = []
        for child_pid in _read_children(init_pid, proc):
            try:
                child = _snapshot(
                    child_pid, proc, expected_cgroup, require_nested=True
                )
            except WorkerIdentityError:
                continue
            if (
                child["parent_pid"] == init_pid
                and child["_pid_namespace"] == status_namespace
                and child_pid in cgroup_procs_before
            ):
                candidates.append(child)
        if len(candidates) != 1:
            raise WorkerIdentityError(
                "Bubblewrap init must have exactly one direct application child "
                f"in the run cgroup; found {len(candidates)}"
            )
        worker_pid = int(candidates[0]["pid"])

    worker_before = _snapshot(
        worker_pid, proc, expected_cgroup, require_nested=True
    )
    if worker_before["parent_pid"] != init_pid:
        raise WorkerIdentityError("application worker is not a direct child of PID-namespace init")
    if worker_before["_pid_namespace"] != init_identity["_pid_namespace"]:
        raise WorkerIdentityError("application worker and PID-namespace init have different namespace inodes")
    if worker_pid not in cgroup_procs_before or init_pid not in cgroup_procs_before:
        raise WorkerIdentityError("worker or PID-namespace init is absent from run cgroup.procs")

    init_parent = _snapshot(
        int(init_identity["parent_pid"]),
        proc,
        expected_cgroup,
        require_nested=False,
    )
    if init_parent["_pid_namespace"] == worker_before["_pid_namespace"]:
        raise WorkerIdentityError("PID-namespace init parent is not outside the worker PID namespace")

    opener = pidfd_open or getattr(os, "pidfd_open", None)
    if opener is None:
        raise WorkerIdentityError("kernel pidfd_open support is required")
    try:
        fd = opener(worker_pid, 0)
    except OSError as exc:
        raise WorkerIdentityError(f"cannot open actual worker pidfd: errno={exc.errno}") from exc
    if type(fd) is not int or fd < 0:
        raise WorkerIdentityError("kernel pidfd_open returned an invalid descriptor")
    try:
        target_reader = pidfd_target or (lambda value: _pidfd_target(value, proc))
        if target_reader(fd) != worker_pid:
            raise WorkerIdentityError("kernel pidfd does not identify the resolved application worker")
        worker_after = _snapshot(
            worker_pid, proc, expected_cgroup, require_nested=True
        )
        init_after = _snapshot(
            init_pid, proc, expected_cgroup, require_nested=True
        )
        init_parent_after = _snapshot(
            int(init_identity["parent_pid"]),
            proc,
            expected_cgroup,
            require_nested=False,
        )
        cgroup_procs_after = _read_cgroup_procs(
            leaf, status_pid=bwrap_status_pid, proc_root=proc
        )
        if (
            worker_after != worker_before
            or init_after != init_identity
            or init_parent_after != init_parent
            or worker_pid not in cgroup_procs_after
            or init_pid not in cgroup_procs_after
        ):
            raise WorkerIdentityError("worker, init, cgroup, or PID namespace identity changed")
        return fd, {
            "status_pid": bwrap_status_pid,
            "status_pid_role": status_role,
            "pid": worker_pid,
            "parent_pid": init_pid,
            "start_time": worker_after["start_time"],
            "nspid": worker_after["nspid"],
            "cgroup_path": worker_after["cgroup_path"],
            "pid_namespace_dev": worker_after["pid_namespace_dev"],
            "pid_namespace_ino": worker_after["pid_namespace_ino"],
            "init_start_time": init_after["start_time"],
            "identity_source": "trusted_bwrap_status+proc_tree+namespace_inode+cgroup.procs+pidfd",
            "identity_verified": True,
        }
    except Exception:
        os.close(fd)
        raise
