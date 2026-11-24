"""TCB run-envelope identity and fail-closed finalization contract.

This module defines the boundary between the sandbox supervisor and an external
systemd/TCB controller. It deliberately contains no systemd client or privilege
escalation: a controller implementation must live outside the run unit.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Protocol


_RUN_ID_RE = re.compile(r"run-[0-9a-f]{24}", re.ASCII)
_INVOCATION_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


class CgroupDirectoryPin:
    """Hold an open cgroup directory reference to prevent inode reuse during a run.

    The external TCB must retain this object from enrollment through finalization.
    All child cgroup control files should be opened relative to this dirfd rather
    than re-resolving a mutable pathname.
    """

    def __init__(self, path: Path, fd: int, device: int, inode: int) -> None:
        self.path = path
        self.fd = fd
        self.device = device
        self.inode = inode
        self._closed = False

    @classmethod
    def open(
        cls,
        path: str | Path,
        *,
        expected_device: int | None = None,
        expected_inode: int | None = None,
    ) -> "CgroupDirectoryPin":
        target = Path(path)
        flags = (
            getattr(os, "O_PATH", os.O_RDONLY)
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(target, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISDIR(st.st_mode):
                raise ValueError("pinned cgroup path is not a directory")
            if expected_device is not None and st.st_dev != expected_device:
                raise ValueError("pinned cgroup device differs from expected identity")
            if expected_inode is not None and st.st_ino != expected_inode:
                raise ValueError("pinned cgroup inode differs from expected identity")
            return cls(target, fd, st.st_dev, st.st_ino)
        except Exception:
            os.close(fd)
            raise

    def matches_current_path(self) -> bool:
        if self._closed:
            return False
        try:
            pinned = os.fstat(self.fd)
            current = os.stat(self.path, follow_symlinks=False)
        except OSError:
            return False
        return (
            stat.S_ISDIR(pinned.st_mode)
            and stat.S_ISDIR(current.st_mode)
            and pinned.st_dev == self.device == current.st_dev
            and pinned.st_ino == self.inode == current.st_ino
        )

    def open_child(self, name: str, flags: int, mode: int = 0o600) -> int:
        if self._closed:
            raise RuntimeError("cgroup directory pin is closed")
        if (
            type(name) is not str
            or not name
            or name in (".", "..")
            or "/" in name
            or "\\\\" in name
        ):
            raise ValueError("cgroup child name must be one path component")
        return os.open(
            name,
            flags | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
            mode,
            dir_fd=self.fd,
        )

    def close(self) -> None:
        if not self._closed:
            os.close(self.fd)
            self._closed = True

    def __enter__(self) -> "CgroupDirectoryPin":
        if self._closed:
            raise RuntimeError("cgroup directory pin is closed")
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def _enrollment_payload(identity: "RunEnvelopeIdentity") -> dict[str, object]:
    return {
        "run_id": identity.run_id,
        "unit_name": identity.unit_name,
        "invocation_id": identity.invocation_id,
        "control_group": identity.control_group,
        "cgroup_dev": identity.cgroup_dev,
        "cgroup_ino": identity.cgroup_ino,
        "delegated_parent": identity.delegated_parent,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
        "cgroup_type": identity.cgroup_type,
        "policy_digest": identity.policy_digest,
        "payload_digest": identity.payload_digest,
        "backend_pid": identity.backend_pid,
        "backend_uid": identity.backend_uid,
        "backend_gid": identity.backend_gid,
        "backend_start_time": identity.backend_start_time,
        "backend_boot_id": identity.backend_boot_id,
    }


def build_enrollment_record_digest(identity: "RunEnvelopeIdentity") -> str:
    """Checksum an enrollment record; this is NOT an authentication signature."""
    payload = json.dumps(
        _enrollment_payload(identity),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8", "strict")
    return hashlib.sha256(payload).hexdigest()


@dataclass(frozen=True)
class RunEnvelopeIdentity:
    """Immutable identity issued by the external TCB after systemd unit start."""

    run_id: str
    unit_name: str
    invocation_id: str
    control_group: str
    cgroup_dev: int
    cgroup_ino: int
    delegated_parent: str
    parent_dev: int
    parent_ino: int
    cgroup_type: str
    policy_digest: str
    payload_digest: str
    backend_pid: int
    backend_uid: int
    backend_gid: int
    backend_start_time: str
    backend_boot_id: str
    enrollment_record_digest: str

    def validate(self) -> None:
        if type(self.run_id) is not str or _RUN_ID_RE.fullmatch(self.run_id) is None:
            raise ValueError("run_id is malformed")
        if self.unit_name != f"frontier-run@{self.run_id}.service":
            raise ValueError("systemd unit name is not bound to run_id")
        if (
            type(self.invocation_id) is not str
            or _INVOCATION_ID_RE.fullmatch(self.invocation_id) is None
        ):
            raise ValueError("systemd invocation_id is malformed")
        if type(self.control_group) is not str or not self.control_group.startswith("/"):
            raise ValueError("control_group must be an absolute cgroup path")
        if type(self.delegated_parent) is not str or not self.delegated_parent.startswith("/"):
            raise ValueError("delegated_parent must be an absolute cgroup path")
        control_path = PurePosixPath(self.control_group)
        parent_path = PurePosixPath(self.delegated_parent)
        if (
            control_path.as_posix() != self.control_group
            or parent_path.as_posix() != self.delegated_parent
            or control_path.parent != parent_path
            or control_path.name != self.unit_name
        ):
            raise ValueError("run envelope must be a canonical direct child of its delegated parent")
        for name, value in (
            ("cgroup_dev", self.cgroup_dev),
            ("cgroup_ino", self.cgroup_ino),
            ("parent_dev", self.parent_dev),
            ("parent_ino", self.parent_ino),
        ):
            if type(value) is not int or value <= 0:
                raise ValueError(f"{name} must be a positive exact integer")
        if self.cgroup_type != "domain":
            raise ValueError("run envelope must be a domain cgroup")
        if type(self.policy_digest) is not str or _SHA256_RE.fullmatch(self.policy_digest) is None:
            raise ValueError("policy_digest must be a lowercase SHA-256 hex digest")
        if type(self.payload_digest) is not str or _SHA256_RE.fullmatch(self.payload_digest) is None:
            raise ValueError("payload_digest must be a lowercase SHA-256 hex digest")
        if type(self.backend_pid) is not int or self.backend_pid <= 0:
            raise ValueError("backend_pid must be a positive exact integer")
        for name, value in (("backend_uid", self.backend_uid), ("backend_gid", self.backend_gid)):
            if type(value) is not int or value < 0:
                raise ValueError(f"{name} must be a non-negative exact integer")
        if (
            type(self.backend_start_time) is not str
            or not self.backend_start_time.isascii()
            or not self.backend_start_time.isdecimal()
            or int(self.backend_start_time) <= 0
        ):
            raise ValueError("backend_start_time must be a positive decimal process start time")
        if (
            type(self.backend_boot_id) is not str
            or re.fullmatch(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", self.backend_boot_id, re.ASCII) is None
        ):
            raise ValueError("backend_boot_id must be a canonical Linux boot UUID")
        if (
            type(self.enrollment_record_digest) is not str
            or _SHA256_RE.fullmatch(self.enrollment_record_digest) is None
        ):
            raise ValueError("enrollment_record_digest must be a lowercase SHA-256 hex digest")
        if build_enrollment_record_digest(self) != self.enrollment_record_digest:
            raise ValueError("enrollment record digest does not bind this immutable identity")


@dataclass(frozen=True)
class RunEnvelopeObservation:
    """Independent observations returned by the TCB controller after stop.

    `invocation_id` is the immutable value captured by the TCB immediately
    before it submits StopUnit for this enrollment. It is not a fresh read of
    the systemd InvocationID property after the unit becomes inactive, since
    systemd may clear that live property when the invocation ends.
    """

    unit_name: str
    invocation_id: str
    control_group: str
    cgroup_dev: int
    cgroup_ino: int
    cgroup_type: str
    delegated_parent: str
    parent_dev: int
    parent_ino: int
    policy_digest: str
    enrollment_record_digest: str
    cgroup_dirfd_pinned: bool
    enrollment_record_verified: bool
    tcb_authority_present: bool
    active_state: str
    sub_state: str
    populated: bool | None
    process_enumeration_complete: bool
    process_set_empty: bool
    resource_policy_verified: bool
    confinement_policy_preserved: bool
    observer_authoritative: bool
    subtree_kill_requested: bool = False
    cgroup_root_removed: bool = False
    cgroup_root_identity_verified: bool = False
    subtree_removal_evidence_verified: bool = False
    dac_containment_verified: bool = False
    invocation_id_current: str = ""
    # PRESENT/EMPTY require a successful property read; UNIT_GONE is reserved
    # for an explicit systemd NoSuchUnit/UnknownObject observation. UNAVAILABLE
    # and UNRECORDED must never be downgraded into EXPECTED_ABSENT.
    invocation_id_read_status: str = "UNRECORDED"
    restart_policy: str = ""
    n_restarts: int | None = None
    unit_result: str = ""
    oom_kill_count: int | None = None
    finalizer_kill_attributed: bool = False
    control_group_current: str = ""
    systemd_job_result: str = ""
    systemd_job_path: str = ""
    systemd_job_unit: str = ""
    systemd_job_sender: str = ""
    systemd_manager_owner: str = ""
    cgroup_fd_state: str = ""
    cgroup_path_state: str = ""
    cgroup_procs_empty: bool | None = None
    pids_current: int | None = None
    cgroup_children_empty: bool | None = None
    unit_loaded: bool | None = None
    unit_name_single_use: bool = False
    pre_stop_wal_sealed: bool = False
    unit_gc_verified: bool = False
    termination_mode: str = ""
    unit_lease_sha256: str = ""
    pre_stop_wal_sha256: str = ""


@dataclass(frozen=True)
class RunEnvelopeAttestationBundle:
    """Publicly verifiable TCB signatures returned after the stop observation."""

    enrollment_signature: object
    observation_signature: object
    public_key: bytes
    key_id: str


def inspect_cgroup_children_empty(directory_fd: int) -> bool | None:
    """Verify every descendant cgroup is process-empty through pinned FDs.

    A delegated unit may legitimately retain an empty ``init`` child cgroup.
    Requiring that no child directories exist would make DIRECT impossible for
    the configured ``DelegateSubgroup=init`` template. Instead, recursively
    inspect each child cgroup's ``cgroup.events``, ``cgroup.procs`` and
    ``pids.current`` without following symlinks. Return True only when every
    descendant is readable and empty; False for observed population/unsafe
    entries; None when the proof is incomplete.
    """
    if type(directory_fd) is not int or directory_fd < 0:
        raise ValueError("directory_fd must be a non-negative exact file descriptor")

    directory_flags = (
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
    )
    read_flags = os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)

    def read_child(fd: int, name: str, limit: int = 65536) -> bytes:
        child_fd = os.open(name, read_flags, dir_fd=fd)
        try:
            chunks: list[bytes] = []
            total = 0
            while True:
                chunk = os.read(child_fd, min(4096, limit + 1 - total))
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if total > limit:
                    raise ValueError(f"cgroup control file exceeds bound: {name}")
            return b"".join(chunks)
        finally:
            os.close(child_fd)

    def inspect(fd: int, *, root: bool = False) -> bool | None:
        try:
            # The caller separately checks the pinned root's population and
            # counters. This helper's contract is specifically about every
            # descendant cgroup, so only child directories require their own
            # cgroup control files here.
            if not root:
                events_raw = read_child(fd, "cgroup.events")
                procs_raw = read_child(fd, "cgroup.procs")
                pids_raw = read_child(fd, "pids.current")
                events: dict[str, int] = {}
                for line in events_raw.decode("ascii", "strict").splitlines():
                    fields = line.split()
                    if len(fields) != 2 or not fields[1].isdecimal():
                        return None
                    events[fields[0]] = int(fields[1], 10)
                if "populated" not in events:
                    return None
                pids_text = pids_raw.decode("ascii", "strict").strip()
                if not pids_text.isdecimal():
                    return None
                pids_current = int(pids_text, 10)
                procs_text = procs_raw.decode("ascii", "strict").splitlines()
                if any(not item.isdecimal() or int(item, 10) <= 0 for item in procs_text):
                    return None
                if events["populated"] != 0 or pids_current != 0 or procs_text:
                    return False

            for name in os.listdir(fd):
                st = os.stat(name, dir_fd=fd, follow_symlinks=False)
                if stat.S_ISLNK(st.st_mode):
                    return False
                if stat.S_ISDIR(st.st_mode):
                    child_fd = os.open(name, directory_flags, dir_fd=fd)
                    try:
                        child_st = os.fstat(child_fd)
                        if not stat.S_ISDIR(child_st.st_mode):
                            return None
                        child_result = inspect(child_fd)
                    finally:
                        os.close(child_fd)
                    if child_result is not True:
                        return child_result
                elif not stat.S_ISREG(st.st_mode):
                    return None
            return True
        except FileNotFoundError:
            return False
        except OSError as exc:
            if exc.errno in (getattr(os, "ELOOP", 40), getattr(os, "ENOTDIR", 20)):
                return False
            return None
        except (UnicodeError, ValueError):
            return None

    scan_fd = -1
    try:
        scan_fd = os.open(".", directory_flags, dir_fd=directory_fd)
        return inspect(scan_fd, root=True)
    except OSError:
        return None
    finally:
        if scan_fd >= 0:
            os.close(scan_fd)


def classify_envelope_termination(
    *,
    populated: bool | None,
    cgroup_root_removed: bool,
    launcher_pidfd_readable: bool,
) -> bool:
    """Require both recursive envelope closure and enrolled-launcher exit.

    pidfd is identity/liveness evidence for the enrolled launcher only. It is
    never a descendant-completeness oracle; recursive cgroup population or
    kernel-backed root removal supplies that independent completeness proof.
    """
    envelope_empty = populated is False or (
        populated is None and cgroup_root_removed is True
    )
    return envelope_empty and launcher_pidfd_readable is True


@dataclass(frozen=True)
class RunEnvelopeVerdict:
    status: str
    code: str
    reasons: tuple[str, ...]

    @property
    def verified(self) -> bool:
        return self.status == "VERIFIED" and self.code == "RUN_ENVELOPE_CLOSED"


class RunEnvelopeController(Protocol):
    """External TCB interface. Implementations must execute outside the run unit."""

    @property
    def tcb_authority_present(self) -> bool:
        """True only for a separately deployed TCB holding systemd manager authority."""

    def stop_exact_invocation(
        self, identity: RunEnvelopeIdentity, timeout_seconds: float
    ) -> None:
        """Re-read live InvocationID, compare to the enrollment record, then submit StopUnit.
        
        The TCB must not submit StopUnit if the unit is inactive or the live
        InvocationID differs from the enrolled value. It records the exact ID
        bound to the stop request before systemd clears its live property.
        Raise on mismatch or timeout.
        """

    def observe_after_stop(
        self, identity: RunEnvelopeIdentity
    ) -> RunEnvelopeObservation:
        """Return fresh host-authoritative stop observations.

        The observation's invocation_id is the immutable value from the
        authenticated TCB enrollment/stop record captured before StopUnit.
        invocation_id_current is classified as MATCH, EXPECTED_ABSENT, or
        MISMATCH. EXPECTED_ABSENT is accepted only with complete independent
        pinned-cgroup closure evidence and the durable pre-stop record.
        """

    def attest_after_stop(
        self,
        identity: RunEnvelopeIdentity,
        observation: RunEnvelopeObservation,
    ) -> RunEnvelopeAttestationBundle:
        """Return Ed25519 enrollment and observation signatures plus public key."""



def classify_invocation_id_state(
    identity: RunEnvelopeIdentity,
    observation: RunEnvelopeObservation,
) -> str:
    """Classify mutable post-stop InvocationID without treating absence as a match.

    MATCH requires the exact enrolled value. EXPECTED_ABSENT requires a typed,
    successful EMPTY read for DIRECT mode or an explicit UNIT_GONE result for
    VERIFIED_GC, plus independent closure evidence. Transport, authorization,
    timeout, and unclassified read failures are BLOCKED, never absence.
    """
    current = observation.invocation_id_current
    read_status = observation.invocation_id_read_status
    if current == identity.invocation_id:
        return "MATCH"
    if current not in (None, ""):
        return "MISMATCH"
    if read_status in ("UNAVAILABLE", "UNRECORDED"):
        return "BLOCKED"
    if read_status not in ("EMPTY", "UNIT_GONE"):
        return "BLOCKED"

    common_identity = (
        observation.invocation_id == identity.invocation_id
        and observation.unit_name == identity.unit_name
        and observation.control_group == identity.control_group
        and observation.cgroup_dev == identity.cgroup_dev
        and observation.cgroup_ino == identity.cgroup_ino
        and observation.cgroup_root_identity_verified is True
        and observation.systemd_job_result == "done"
        and observation.unit_name_single_use is True
        and observation.pre_stop_wal_sealed is True
        and type(observation.unit_lease_sha256) is str
        and _SHA256_RE.fullmatch(observation.unit_lease_sha256) is not None
        and type(observation.pre_stop_wal_sha256) is str
        and _SHA256_RE.fullmatch(observation.pre_stop_wal_sha256) is not None
    )
    direct_empty = (
        read_status == "EMPTY"
        and observation.termination_mode == "DIRECT"
        and observation.unit_loaded is True
        and observation.unit_gc_verified is False
        and observation.active_state == "inactive"
        and observation.sub_state == "dead"
        and observation.cgroup_fd_state == "empty"
        and observation.cgroup_procs_empty is True
        and observation.pids_current == 0
        and observation.cgroup_children_empty is True
        and observation.cgroup_path_state in ("same_ino", "absent")
        and observation.control_group_current in (identity.control_group, "")
        and observation.populated is False
        and observation.process_enumeration_complete is True
        and observation.process_set_empty is True
        and observation.subtree_removal_evidence_verified is True
    )
    verified_gc = (
        read_status == "UNIT_GONE"
        and observation.termination_mode == "VERIFIED_GC"
        and observation.unit_loaded is False
        and observation.unit_gc_verified is True
        and observation.control_group_current == ""
        and observation.cgroup_fd_state == "dead"
        and observation.cgroup_path_state == "absent"
        and observation.cgroup_root_removed is True
        and observation.populated is None
        and observation.process_enumeration_complete is True
        and observation.process_set_empty is True
        and observation.subtree_removal_evidence_verified is True
    )
    return "EXPECTED_ABSENT" if common_identity and (direct_empty or verified_gc) else "MISMATCH"


def evaluate_run_envelope(
    identity: RunEnvelopeIdentity,
    observation: RunEnvelopeObservation,
    *,
    enrollment_attestation=None,
    observation_attestation=None,
    attestation_key: bytes | None = None,
    expected_key_id: str | None = None,
    enrollment_signature=None,
    observation_signature=None,
    attestation_public_key: bytes | None = None,
    expected_public_key_fingerprint: str | None = None,
) -> RunEnvelopeVerdict:
    """Evaluate closure criteria, but remain INCOMPLETE until TCB attestation is authenticated."""
    identity.validate()
    checks = {
        "unit_name_matches": observation.unit_name == identity.unit_name,
        "invocation_id_matches": observation.invocation_id == identity.invocation_id,
        "control_group_matches": observation.control_group == identity.control_group,
        "cgroup_device_matches": observation.cgroup_dev == identity.cgroup_dev,
        "cgroup_inode_matches": observation.cgroup_ino == identity.cgroup_ino,
        "domain_cgroup": observation.cgroup_type == "domain",
        "delegated_parent_matches": observation.delegated_parent == identity.delegated_parent,
        "parent_device_matches": observation.parent_dev == identity.parent_dev,
        "parent_inode_matches": observation.parent_ino == identity.parent_ino,
        "policy_digest_matches": observation.policy_digest == identity.policy_digest,
        "enrollment_record_digest_matches": (
            observation.enrollment_record_digest == identity.enrollment_record_digest
        ),
        "cgroup_dirfd_pinned": observation.cgroup_dirfd_pinned is True,
        "enrollment_record_verified": observation.enrollment_record_verified is True,
        "tcb_authority_present": observation.tcb_authority_present is True,
        "unit_inactive": observation.active_state == "inactive",
        "unit_dead": observation.sub_state == "dead",
        # A pre-pinned root entry may be removed by systemd after a completed
        # stop. Direct evidence and verified-GC evidence are separate proofs.
        "envelope_empty": (
            observation.populated is False
            or (
                observation.populated is None
                and observation.cgroup_root_removed is True
                and observation.termination_mode == "VERIFIED_GC"
                and observation.unit_gc_verified is True
            )
        ),
        "subtree_kill_requested": observation.subtree_kill_requested is True,
        "cgroup_root_identity_verified": observation.cgroup_root_identity_verified is True,
        "cgroup_path_identity_valid": observation.cgroup_path_state in ("absent", "same_ino"),
        "unit_name_single_use": observation.unit_name_single_use is True,
        "pre_stop_wal_sealed": observation.pre_stop_wal_sealed is True,
        "unit_lease_digest_valid": (
            type(observation.unit_lease_sha256) is str
            and _SHA256_RE.fullmatch(observation.unit_lease_sha256) is not None
        ),
        "pre_stop_wal_digest_valid": (
            type(observation.pre_stop_wal_sha256) is str
            and _SHA256_RE.fullmatch(observation.pre_stop_wal_sha256) is not None
        ),
        "termination_mode_valid": (
            observation.termination_mode == "DIRECT"
            and observation.unit_loaded is True
            and observation.unit_gc_verified is False
            and classify_invocation_id_state(identity, observation) in ("MATCH", "EXPECTED_ABSENT")
            and observation.cgroup_fd_state == "empty"
            and observation.cgroup_procs_empty is True
            and observation.pids_current == 0
            and observation.cgroup_children_empty is True
            and observation.cgroup_path_state in ("same_ino", "absent")
            or observation.termination_mode == "VERIFIED_GC"
            and observation.unit_loaded is False
            and observation.unit_gc_verified is True
            and observation.invocation_id_current == ""
            and observation.control_group_current == ""
            and observation.cgroup_fd_state == "dead"
            and observation.cgroup_path_state == "absent"
            and observation.systemd_job_result == "done"
            and observation.cgroup_root_identity_verified is True
            and observation.unit_name_single_use is True
            and observation.pre_stop_wal_sealed is True
        ),
        "cgroup_fd_empty_or_dead": (
            observation.cgroup_fd_state == "empty"
            and observation.cgroup_procs_empty is True
            and observation.pids_current == 0
            or observation.cgroup_fd_state == "dead"
            and observation.cgroup_path_state == "absent"
            and observation.unit_loaded is False
            and observation.unit_gc_verified is True
            and observation.invocation_id_current == ""
        ),
        "subtree_removal_evidence_verified": (
            observation.subtree_removal_evidence_verified is True
        ),
        "systemd_stop_job_done": observation.systemd_job_result == "done",
        "systemd_stop_job_identity_authenticated": (
            type(observation.systemd_job_path) is str
            and re.fullmatch(
                r"/org/freedesktop/systemd1/job/[0-9]+",
                observation.systemd_job_path, re.ASCII,
            ) is not None
            and observation.systemd_job_unit == identity.unit_name
            and type(observation.systemd_manager_owner) is str
            and re.fullmatch(r":[0-9]+\.[0-9]+", observation.systemd_manager_owner, re.ASCII) is not None
            and observation.systemd_job_sender == observation.systemd_manager_owner
        ),
        "unit_loaded_state_known": (
            observation.unit_loaded is True
            and observation.termination_mode == "DIRECT"
            or observation.unit_loaded is False
            and observation.unit_gc_verified is True
            and observation.termination_mode == "VERIFIED_GC"
        ),
        "control_group_current_matches_or_cgroup_is_proven_empty": (
            observation.control_group_current == identity.control_group
            or (
                observation.control_group_current == ""
                and observation.termination_mode == "DIRECT"
                and observation.cgroup_fd_state == "empty"
                and observation.cgroup_procs_empty is True
                and observation.pids_current == 0
                and observation.cgroup_root_identity_verified is True
            )
            or (
                observation.control_group_current == ""
                and observation.termination_mode == "VERIFIED_GC"
                and observation.unit_gc_verified is True
                and observation.cgroup_fd_state == "dead"
                and observation.cgroup_path_state == "absent"
            )
        ),
        "process_enumeration_complete": observation.process_enumeration_complete is True,
        "process_set_empty": observation.process_set_empty is True,
        "resource_policy_verified": observation.resource_policy_verified is True,
        "confinement_policy_preserved": observation.confinement_policy_preserved is True,
        "observer_authoritative": observation.observer_authoritative is True,
        "dac_containment_verified": observation.dac_containment_verified is True,
        "invocation_id_state_valid": (
            classify_invocation_id_state(identity, observation)
            in ("MATCH", "EXPECTED_ABSENT")
        ),
        "restart_disabled": observation.restart_policy == "no",
        "restart_count_zero": observation.n_restarts == 0,
        "unit_result_recorded": bool(observation.unit_result),
        "oom_attribution_recorded": (
            type(observation.oom_kill_count) is int and observation.oom_kill_count >= 0
        ),
    }
    failed = tuple(name for name, passed in checks.items() if passed is not True)
    if failed:
        return RunEnvelopeVerdict(
            "INCOMPLETE",
            "ERR_RUN_ENVELOPE_NOT_CLOSED",
            failed,
        )
    # Prefer independently verifiable Ed25519 attestations. The public key is
    # sufficient for verification and may be retained in the evidence bundle;
    # the private signing key must remain inside the external TCB.
    asymmetric_supplied = any(
        value is not None
        for value in (enrollment_signature, observation_signature, attestation_public_key)
    )
    if asymmetric_supplied:
        if (
            enrollment_signature is None
            or observation_signature is None
            or attestation_public_key is None
            or expected_key_id is None
            or type(expected_public_key_fingerprint) is not str
            or not _SHA256_RE.fullmatch(expected_public_key_fingerprint)
        ):
            return RunEnvelopeVerdict(
                "INCOMPLETE",
                "ERR_TCB_ATTESTATION_INVALID",
                ("complete Ed25519 enrollment/observation signature bundle is required",),
            )
        try:
            from verification.tcb_ed25519_verifier import verify_tcb_attestation
            from sandbox.tcb_ed25519 import public_key_fingerprint, load_ed25519_public_key
            pinned_key = load_ed25519_public_key(attestation_public_key)
            fingerprint_matches = (
                public_key_fingerprint(pinned_key) == expected_public_key_fingerprint
            )
            authenticated = fingerprint_matches and (
                verify_tcb_attestation(
                    purpose="enrollment",
                    identity=identity,
                    attestation=enrollment_signature,
                    public_key_raw=attestation_public_key,
                    expected_key_id=expected_key_id,
                )
                and verify_tcb_attestation(
                    purpose="observation",
                    identity=identity,
                    observation=observation,
                    attestation=observation_signature,
                    public_key_raw=attestation_public_key,
                    expected_key_id=expected_key_id,
                )
            )
        except (TypeError, ValueError):
            authenticated = False
        if not authenticated:
            return RunEnvelopeVerdict(
                "INCOMPLETE",
                "ERR_TCB_ATTESTATION_INVALID",
                ("Ed25519 enrollment or stop-observation signature verification failed",),
            )
        return RunEnvelopeVerdict("VERIFIED", "RUN_ENVELOPE_CLOSED", ())

    # Backward-compatible HMAC verification is retained for the disposable
    # CI prototype only. It is symmetric and cannot be verified offline without
    # exposing the signing key; production certification must use Ed25519.
    if (
        enrollment_attestation is None
        or observation_attestation is None
        or attestation_key is None
        or expected_key_id is None
    ):
        return RunEnvelopeVerdict(
            "INCOMPLETE",
            "ERR_TCB_ATTESTOR_NOT_INTEGRATED",
            ("authenticated external TCB enrollment/observation MAC is absent",),
        )
    try:
        from sandbox.tcb_attestation import (
            verify_enrollment_mac,
            verify_observation_mac,
        )
        authenticated = verify_enrollment_mac(
            identity,
            enrollment_attestation,
            key=attestation_key,
            expected_key_id=expected_key_id,
        ) and verify_observation_mac(
            identity,
            observation,
            observation_attestation,
            key=attestation_key,
            expected_key_id=expected_key_id,
        )
    except (TypeError, ValueError):
        authenticated = False
    if not authenticated:
        return RunEnvelopeVerdict(
            "INCOMPLETE",
            "ERR_TCB_ATTESTATION_INVALID",
            ("TCB enrollment or stop-observation MAC verification failed",),
        )
    return RunEnvelopeVerdict(
        "PROTOTYPE_ONLY",
        "ERR_TCB_HMAC_PROTOTYPE_ONLY",
        ("symmetric HMAC is not accepted as production trust or VERIFIED evidence",),
    )



def finalize_run_envelope(
    controller: RunEnvelopeController,
    identity: RunEnvelopeIdentity,
    *,
    timeout_seconds: float = 5.0,
    expected_public_key_fingerprint: str | None = None,
) -> RunEnvelopeVerdict:
    """Stop the exact TCB-owned invocation, then independently evaluate fresh state."""
    identity.validate()
    if (
        type(timeout_seconds) not in (int, float)
        or timeout_seconds <= 0
        or timeout_seconds != timeout_seconds
        or timeout_seconds == float("inf")
    ):
        raise ValueError("timeout_seconds must be finite and positive")
    if getattr(controller, "tcb_authority_present", False) is not True:
        return RunEnvelopeVerdict(
            "INCOMPLETE",
            "ERR_TCB_AUTHORITY_ABSENT",
            ("external TCB authority is not present",),
        )
    try:
        controller.stop_exact_invocation(identity, float(timeout_seconds))
        observation = controller.observe_after_stop(identity)
        attest = getattr(controller, "attest_after_stop", None)
        if not callable(attest):
            return evaluate_run_envelope(identity, observation)
        bundle = attest(identity, observation)
    except Exception as exc:
        return RunEnvelopeVerdict(
            "INCOMPLETE",
            "ERR_TCB_STOP_OR_OBSERVATION_FAILED",
            (f"{type(exc).__name__}: {exc}",),
        )
    if not isinstance(bundle, RunEnvelopeAttestationBundle):
        return RunEnvelopeVerdict(
            "INCOMPLETE",
            "ERR_TCB_ATTESTATION_INVALID",
            ("controller returned an invalid TCB attestation bundle",),
        )
    return evaluate_run_envelope(
        identity,
        observation,
        enrollment_signature=bundle.enrollment_signature,
        observation_signature=bundle.observation_signature,
        attestation_public_key=bundle.public_key,
        expected_key_id=bundle.key_id,
        expected_public_key_fingerprint=expected_public_key_fingerprint,
    )
