from __future__ import annotations

from dataclasses import dataclass
from enum import Enum


class Verdict(str, Enum):
    VERIFIED_DIRECT = "TERMINATED_VERIFIED_DIRECT"
    VERIFIED_GC = "TERMINATED_VERIFIED_GC"
    STILL_POPULATED = "FAIL_STILL_POPULATED"
    IDENTITY_REUSED = "BLOCKED_IDENTITY_REUSED"
    INCOMPLETE = "BLOCKED_INCOMPLETE"


@dataclass(frozen=True)
class Pre:
    unit: str | None
    invocation_id: str | None
    cgroup_path: str | None
    cgroup_ino: int | None
    n_restarts: int | None
    name_single_use: bool
    wal_sealed: bool


@dataclass(frozen=True)
class Post:
    job_result: str | None
    unit_loaded: bool | None
    active_state: str | None
    invocation_id: str | None
    n_restarts: int | None
    fd_state: str | None
    procs_empty: bool | None
    pids_current: int | None
    path_state: str | None
    fd_ino: int | None = None


def _valid_pre(pre: Pre) -> bool:
    return (
        isinstance(pre.unit, str) and bool(pre.unit)
        and isinstance(pre.invocation_id, str) and bool(pre.invocation_id)
        and isinstance(pre.cgroup_path, str) and pre.cgroup_path.startswith("/")
        and isinstance(pre.cgroup_ino, int) and not isinstance(pre.cgroup_ino, bool)
        and pre.cgroup_ino > 0
        and isinstance(pre.n_restarts, int) and not isinstance(pre.n_restarts, bool)
        and pre.n_restarts >= 0
        and pre.name_single_use is True
        and pre.wal_sealed is True
    )


def classify(pre: Pre, post: Post) -> Verdict:
    """Fail-closed classifier over authenticated systemd and cgroup observations."""
    V = Verdict
    if not _valid_pre(pre):
        return V.INCOMPLETE

    if post.path_state == "other_ino":
        return V.IDENTITY_REUSED

    if post.unit_loaded is True:
        if post.active_state in ("active", "activating", "reloading"):
            return V.IDENTITY_REUSED
        if post.invocation_id and post.invocation_id != pre.invocation_id:
            return V.IDENTITY_REUSED
        if isinstance(post.n_restarts, int) and not isinstance(post.n_restarts, bool) and post.n_restarts != pre.n_restarts:
            return V.IDENTITY_REUSED

    if post.fd_state == "populated":
        return V.STILL_POPULATED

    if post.job_result != "done":
        return V.INCOMPLETE

    fd_identity_ok = (
        isinstance(post.fd_ino, int)
        and not isinstance(post.fd_ino, bool)
        and post.fd_ino == pre.cgroup_ino
    )

    if post.unit_loaded is True:
        common_ok = (
            post.path_state in ("same_ino", "absent")
            and fd_identity_ok
            and post.active_state in ("inactive", "failed")
            and post.invocation_id == pre.invocation_id
            and isinstance(post.n_restarts, int)
            and not isinstance(post.n_restarts, bool)
            and post.n_restarts == pre.n_restarts
        )
        if not common_ok:
            return V.INCOMPLETE
        if (
            post.fd_state == "empty"
            and post.procs_empty is True
            and isinstance(post.pids_current, int)
            and not isinstance(post.pids_current, bool)
            and post.pids_current == 0
        ):
            return V.VERIFIED_DIRECT
        # A detached cgroup FD plus an absent path proves the kernel removed
        # the original empty cgroup while Unit.Ref() retained the unit identity.
        if post.fd_state == "detached" and post.path_state == "absent":
            return V.VERIFIED_DIRECT
        return V.INCOMPLETE

    if post.unit_loaded is False:
        if (
            post.fd_state == "detached"
            and post.path_state == "absent"
            and post.invocation_id is None
            and post.active_state is None
            and post.n_restarts is None
            and fd_identity_ok
        ):
            return V.VERIFIED_GC

    return V.INCOMPLETE
