#!/usr/bin/env python3
"""Prepare one delegated systemd run cgroup for the TCB-owned lifecycle.

This helper is invoked as a root ExecStartPost command from the unit's
.control subgroup. It enables the controllers required by the TCB, creates
the backend-owned worker leaf, and returns the unit-root cgroup.kill file to
systemd PID 1 ownership so KillMode=control-group remains authoritative.
"""
from __future__ import annotations

import json
import os
import re
import stat
import sys
from pathlib import PurePosixPath

_REQUIRED_CONTROLLERS = frozenset({"cpu", "memory", "pids"})
_SLICE_RE = re.compile(r"system-frontier(?:[0-9a-f]{10}|runtime)[.]slice", re.ASCII)
_UNIT_RE = re.compile(
    r"frontier-run@run-[0-9a-f]{24}[.]service", re.ASCII
)
_CONTROL_ROOT = "/sys/fs/cgroup"


def _unified_cgroup_path(raw: str) -> str:
    lines = raw.splitlines()
    if len(lines) != 1:
        raise RuntimeError("process must use only the unified cgroup hierarchy")
    fields = lines[0].split(":", 2)
    if len(fields) != 3 or fields[0] != "0" or fields[1] != "":
        raise RuntimeError("process must have exactly one unified cgroup membership")
    path = fields[2]
    if (
        not path.startswith("/")
        or path.endswith("/")
        or "//" in path
        or any(part in ("", ".", "..") for part in path.split("/")[1:])
    ):
        raise RuntimeError("process cgroup path is not canonical")
    parts = path.split("/")[1:]
    if (
        len(parts) != 4
        or parts[0] != "system.slice"
        or _SLICE_RE.fullmatch(parts[1]) is None
        or _UNIT_RE.fullmatch(parts[2]) is None
        or parts[3] != ".control"
    ):
        raise RuntimeError("ExecStartPost is not running in the expected run-unit .control subgroup")
    return "/" + "/".join(parts[:3])


def _read_at(directory_fd: int, name: str, *, limit: int = 65536) -> str:
    fd = os.open(
        name,
        os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=directory_fd,
    )
    try:
        chunks = []
        remaining = limit + 1
        while remaining:
            chunk = os.read(fd, min(4096, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        raw = b"".join(chunks)
        if len(raw) > limit:
            raise RuntimeError(f"{name} exceeds the bounded read limit")
        return raw.decode("ascii", "strict")
    finally:
        os.close(fd)


def _open_dir_at(directory_fd: int, name: str) -> int:
    if not name or "/" in name or name in (".", ".."):
        raise RuntimeError("cgroup path component is invalid")
    return os.open(
        name,
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
        dir_fd=directory_fd,
    )


def _stat_at(directory_fd: int, name: str) -> os.stat_result:
    return os.stat(name, dir_fd=directory_fd, follow_symlinks=False)


def _set_root_owned_kill(directory_fd: int) -> dict[str, int | str]:
    kill_st = _stat_at(directory_fd, "cgroup.kill")
    if not stat.S_ISREG(kill_st.st_mode):
        raise RuntimeError("cgroup.kill is not a regular cgroup control file")
    os.chown("cgroup.kill", 0, 0, dir_fd=directory_fd, follow_symlinks=False)
    os.chmod("cgroup.kill", 0o200, dir_fd=directory_fd, follow_symlinks=False)
    verified = _stat_at(directory_fd, "cgroup.kill")
    mode = stat.S_IMODE(verified.st_mode)
    if (
        not stat.S_ISREG(verified.st_mode)
        or verified.st_uid != 0
        or verified.st_gid != 0
        or mode != 0o200
    ):
        raise RuntimeError("systemd PID 1 cgroup.kill ownership/mode could not be established")
    return {
        "uid": verified.st_uid,
        "gid": verified.st_gid,
        "mode": oct(mode),
        "dev": verified.st_dev,
        "ino": verified.st_ino,
    }


def prepare_worker_cgroup(
    cgroup_root: str,
    current_cgroup_path: str,
    *,
    backend_uid: int,
    backend_gid: int,
) -> dict[str, object]:
    """Prepare a single worker leaf under the exact delegated run unit."""
    if os.geteuid() != 0:
        raise PermissionError("worker cgroup setup helper must run with effective UID 0")
    if (
        type(backend_uid) is not int
        or backend_uid <= 0
        or type(backend_gid) is not int
        or backend_gid <= 0
    ):
        raise ValueError("backend UID/GID must be positive exact integers")

    unit_root = _unified_cgroup_path(f"0::{current_cgroup_path}")
    components = PurePosixPath(unit_root).parts[1:]
    root_fd = os.open(
        cgroup_root,
        os.O_RDONLY
        | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NOFOLLOW", 0),
    )
    unit_fd = -1
    leaf_fd = -1
    try:
        unit_fd = os.dup(root_fd)
        for component in components:
            next_fd = _open_dir_at(unit_fd, component)
            os.close(unit_fd)
            unit_fd = next_fd

        unit_st = os.fstat(unit_fd)
        if not stat.S_ISDIR(unit_st.st_mode):
            raise RuntimeError("systemd run-unit cgroup root is not a directory")

        direct_processes = _read_at(unit_fd, "cgroup.procs").strip()
        if direct_processes:
            raise RuntimeError("run-unit cgroup root contains direct processes; refusing subtree setup")

        available = set(_read_at(unit_fd, "cgroup.controllers").split())
        if not _REQUIRED_CONTROLLERS.issubset(available):
            raise RuntimeError(
                "required cgroup controllers are unavailable: "
                + ", ".join(sorted(_REQUIRED_CONTROLLERS - available))
            )
        enabled = set(_read_at(unit_fd, "cgroup.subtree_control").split())
        missing = _REQUIRED_CONTROLLERS - enabled
        if missing:
            payload = " ".join("+" + name for name in sorted(missing)).encode("ascii")
            control_fd = os.open(
                "cgroup.subtree_control",
                os.O_WRONLY
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=unit_fd,
            )
            try:
                written = os.write(control_fd, payload)
                if written != len(payload):
                    raise RuntimeError("short write while enabling cgroup controllers")
            finally:
                os.close(control_fd)
        enabled_after = set(_read_at(unit_fd, "cgroup.subtree_control").split())
        if not _REQUIRED_CONTROLLERS.issubset(enabled_after):
            raise RuntimeError("cpu, memory, and pids controllers did not become active for worker children")

        os.mkdir("init", 0o750, dir_fd=unit_fd)
        leaf_fd = _open_dir_at(unit_fd, "init")
        os.fchown(leaf_fd, backend_uid, backend_gid)
        os.fchmod(leaf_fd, 0o750)

        os.chown("cgroup.procs", backend_uid, backend_gid, dir_fd=leaf_fd, follow_symlinks=False)
        os.chmod("cgroup.procs", 0o640, dir_fd=leaf_fd, follow_symlinks=False)
        procs_st = _stat_at(leaf_fd, "cgroup.procs")
        procs_mode = stat.S_IMODE(procs_st.st_mode)
        if (
            not stat.S_ISREG(procs_st.st_mode)
            or procs_st.st_uid != backend_uid
            or procs_st.st_gid != backend_gid
            or not (procs_mode & stat.S_IWUSR)
            or (procs_mode & (stat.S_IWGRP | stat.S_IWOTH))
        ):
            raise RuntimeError("worker leaf cgroup.procs is not backend-write-only")

        leaf_st = os.fstat(leaf_fd)
        if (
            leaf_st.st_uid != backend_uid
            or leaf_st.st_gid != backend_gid
            or stat.S_IMODE(leaf_st.st_mode) != 0o750
        ):
            raise RuntimeError("worker leaf DAC boundary could not be established")

        # PID 1 is the only cgroup.kill writer. The TCB requests StopUnit;
        # systemd kills the complete unit subtree using its root-owned control.
        root_kill = _set_root_owned_kill(unit_fd)
        leaf_kill = _set_root_owned_kill(leaf_fd)

        for required_file in ("cgroup.events", "cgroup.procs", "pids.current", "memory.events"):
            _stat_at(leaf_fd, required_file)
        if _read_at(leaf_fd, "cgroup.procs").strip():
            raise RuntimeError("new worker leaf is unexpectedly populated")
        pids_current = _read_at(leaf_fd, "pids.current").strip()
        if not pids_current.isdecimal() or int(pids_current, 10) != 0:
            raise RuntimeError("new worker leaf pids.current is not zero")

        return {
            "unit_root": unit_root,
            "worker_leaf": unit_root + "/init",
            "controllers_enabled": sorted(enabled_after),
            "unit_cgroup_kill": root_kill,
            "leaf_cgroup_kill": leaf_kill,
            "leaf_uid": leaf_st.st_uid,
            "leaf_gid": leaf_st.st_gid,
            "leaf_mode": oct(stat.S_IMODE(leaf_st.st_mode)),
            "leaf_cgroup_procs_uid": procs_st.st_uid,
            "leaf_cgroup_procs_gid": procs_st.st_gid,
            "leaf_cgroup_procs_mode": oct(procs_mode),
            "pids_current": 0,
        }
    finally:
        if leaf_fd >= 0:
            os.close(leaf_fd)
        if unit_fd >= 0:
            os.close(unit_fd)
        os.close(root_fd)


def main() -> int:
    try:
        with open("/proc/self/cgroup", "r", encoding="ascii") as stream:
            raw = stream.read()
        cgroup_path = _unified_cgroup_path(raw)
        import pwd

        backend = pwd.getpwnam("frontier-backend")
        evidence = prepare_worker_cgroup(
            _CONTROL_ROOT,
            cgroup_path,
            backend_uid=backend.pw_uid,
            backend_gid=backend.pw_gid,
        )
        print(json.dumps(evidence, sort_keys=True, separators=(",", ":")))
        return 0
    except Exception as exc:
        print(
            f"frontier worker cgroup setup failed: {type(exc).__name__}: {exc}",
            file=sys.stderr,
        )
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
