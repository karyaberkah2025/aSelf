"""Dedicated-UID systemd TCB for run-envelope enrollment and finalization.

This module is intended to run only inside the separately deployed
frontier-tcb.service. It never runs inside a worker unit. The TCB owns the
systemd transient unit and cgroup directory; the worker is created by the
native C clone3 launcher and runs under a distinct UID.
"""
from __future__ import annotations

import errno
import hashlib
import hmac
import json
import os
import re
import shutil
import stat
import subprocess
import time
from dataclasses import asdict, dataclass, replace
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence

from cryptography.hazmat.primitives import serialization

from sandbox.run_envelope import (
    CgroupDirectoryPin,
    RunEnvelopeAttestationBundle,
    RunEnvelopeIdentity,
    RunEnvelopeObservation,
    build_enrollment_record_digest,
    evaluate_run_envelope,
    inspect_cgroup_children_empty,
)
from sandbox.payload_binding import inspect_sealed_payload_fd
from sandbox.policy_manifest import build_policy_digest

from sandbox.tcb_ed25519 import (
    Ed25519Attestation,
    create_enrollment_signature,
    create_observation_signature,
    export_ed25519_public_key,
    public_key_fingerprint,
    read_ed25519_private_key_fd,
    verify_enrollment_signature,
)


_RUN_ID_RE = re.compile(r"run-[0-9a-f]{24}", re.ASCII)
_INVOCATION_ID_RE = re.compile(r"[0-9a-f]{32}", re.ASCII)
_SHA256_RE = re.compile(r"[0-9a-f]{64}", re.ASCII)


class TcbBlocked(RuntimeError):
    """TCB admission or finalization failed closed."""


@dataclass(frozen=True)
class SystemdTcbLimits:
    # Align fixed unit ceilings with the backend's default cgroup contract.
    tasks_max: int = 16
    memory_max_bytes: int = 268435456
    cpu_quota_percent: int = 100
    runtime_max_seconds: int = 120

    def validate(self) -> None:
        for name, value, minimum in (
            ("tasks_max", self.tasks_max, 1),
            ("memory_max_bytes", self.memory_max_bytes, 16 * 1024 * 1024),
            ("cpu_quota_percent", self.cpu_quota_percent, 1),
            ("runtime_max_seconds", self.runtime_max_seconds, 1),
        ):
            if type(value) is not int or value < minimum:
                raise ValueError(f"{name} must be an exact integer >= {minimum}")


@dataclass
class TcbRunHandle:
    identity: RunEnvelopeIdentity
    enrollment_signature: object
    root_pin: CgroupDirectoryPin
    parent_pin: CgroupDirectoryPin
    leaf_fd: int
    leaf_path: Path
    root_path: Path
    unit_policy: Mapping[str, str]
    enrollment_record_path: Path
    resource_policy_verified: bool
    leaf_policy_verified: bool
    policy_manifest: Mapping[str, Any]
    closure_premise_verified: bool
    post_invocation_id: str = ""
    restart_policy: str = ""
    n_restarts: int | None = None
    unit_result: str = ""
    oom_kill_count: int | None = None
    finalizer_kill_attributed: bool = False
    unit_lease_digest: str = ""
    start_intent_digest: str = ""
    systemd_owner: str = ""
    start_job_path: str = ""
    start_job_result: str = ""
    pre_stop_wal_digest: str = ""
    pre_stop_wal_sealed: bool = False
    pre_stop_n_restarts: int | None = None
    job_result: str = ""
    stop_job_path: str = ""
    stop_job_unit: str = ""
    stop_job_sender: str = ""
    stop_manager_owner: str = ""
    unit_pin: Any = None
    cgroup_proof_fds: dict[str, tuple[int, int, int]] | None = None
    unit_gc_verified: bool = False
    termination_mode: str = ""
    post_properties: dict[str, object] | None = None


class SystemdTcbController:
    @staticmethod
    def _unit_pin_class():
        try:
            from sandbox.systemd_unit_pin import SystemdUnitPin
        except ImportError as exc:
            raise TcbBlocked("the hash-locked real Jeepney dependency is unavailable") from exc
        return SystemdUnitPin

    @staticmethod
    def _proc_start_time(pid: int) -> str | None:
        try:
            raw = Path(f"/proc/{pid}/stat").read_text(encoding="ascii")
        except FileNotFoundError:
            return None
        except (OSError, UnicodeError) as exc:
            raise TcbBlocked("cannot inspect enrolled backend process identity") from exc
        close = raw.rfind(")")
        if close < 0:
            raise TcbBlocked("backend /proc stat record is malformed")
        fields = raw[close + 2:].split()
        return fields[19] if len(fields) > 19 else None

    @staticmethod
    def _current_boot_id() -> str:
        try:
            value = Path("/proc/sys/kernel/random/boot_id").read_text(
                encoding="ascii"
            ).strip()
        except (OSError, UnicodeError) as exc:
            raise TcbBlocked("Linux boot identity is unavailable") from exc
        return value

    @staticmethod
    def _mode_allows_worker_write(st: os.stat_result, worker_uid: int, worker_gid: int) -> bool:
        mode = stat.S_IMODE(st.st_mode)
        if worker_uid == st.st_uid:
            return bool(mode & stat.S_IWUSR)
        if worker_gid == st.st_gid:
            return bool(mode & stat.S_IWGRP)
        return bool(mode & stat.S_IWOTH)

    def _verify_worker_dac_containment(
        self,
        parent_path: Path,
        root_path: Path | None = None,
        leaf_path: Path | None = None,
    ) -> bool:
        """Prove worker DAC cannot migrate to any cgroup outside its envelope.

        The clone3 launcher clears supplementary groups before setting the
        worker UID/GID. Scan the mounted cgroup-v2 tree and fail closed if the
        worker could write any cgroup directory (create a new child) or any
        cgroup.procs control file (migrate into an existing cgroup).
        """
        if (
            self.worker_uid <= 0
            or self.worker_uid == self.backend_uid
            or self.worker_gid == self.backend_gid
        ):
            return False
        try:
            cgroup_root = self.cgroup_root.resolve(strict=True)
            parent = parent_path.resolve(strict=True)
            if parent != cgroup_root and cgroup_root not in parent.parents:
                return False
            if root_path is not None and leaf_path is not None:
                root = root_path.resolve(strict=True)
                leaf = leaf_path.resolve(strict=True)
                if root.parent != parent or leaf.parent != root:
                    return False

            stack = [cgroup_root]
            visited: set[tuple[int, int]] = set()
            while stack:
                directory = stack.pop()
                directory_st = directory.stat(follow_symlinks=False)
                if not stat.S_ISDIR(directory_st.st_mode):
                    return False
                inode_key = (directory_st.st_dev, directory_st.st_ino)
                if inode_key in visited:
                    return False
                visited.add(inode_key)
                if self._mode_allows_worker_write(
                    directory_st, self.worker_uid, self.worker_gid
                ):
                    return False

                control_st = (directory / "cgroup.procs").stat(follow_symlinks=False)
                if (
                    not stat.S_ISREG(control_st.st_mode)
                    or self._mode_allows_worker_write(
                        control_st, self.worker_uid, self.worker_gid
                    )
                ):
                    return False

                for entry in os.scandir(directory):
                    if entry.is_symlink():
                        return False
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
            return True
        except (OSError, ValueError):
            return False

    @staticmethod
    def _read_oom_kill_count(handle: TcbRunHandle) -> int | None:
        fd = -1
        try:
            fd = handle.root_pin.open_child("memory.events", os.O_RDONLY)
            raw = os.read(fd, 4096).decode("ascii", "strict")
            values = {}
            for line in raw.splitlines():
                fields = line.split()
                if len(fields) == 2 and fields[1].isdecimal():
                    values[fields[0]] = int(fields[1], 10)
            value = values.get("oom_kill")
            return value if type(value) is int and value >= 0 else None
        except (OSError, UnicodeError, ValueError):
            return None
        finally:
            if fd >= 0:
                os.close(fd)

    def _backend_owner_is_live(self, identity: RunEnvelopeIdentity) -> bool:
        if identity.backend_boot_id != self._current_boot_id():
            return False
        start_time = self._proc_start_time(identity.backend_pid)
        if start_time is None or start_time != identity.backend_start_time:
            return False
        try:
            status = Path(f"/proc/{identity.backend_pid}/status").read_text(
                encoding="ascii"
            )
        except FileNotFoundError:
            return False
        except (OSError, UnicodeError) as exc:
            raise TcbBlocked("cannot verify enrolled backend owner credentials") from exc
        values = {}
        for line in status.splitlines():
            if (
                line.startswith("Uid:")
                or line.startswith("Gid:")
                or line.startswith("State:")
            ):
                fields = line.split()
                if len(fields) >= 2:
                    values[fields[0][:-1]] = fields[1]
        if (
            values.get("Uid") != str(identity.backend_uid)
            or values.get("Gid") != str(identity.backend_gid)
            or values.get("State") in (None, "Z", "X")
        ):
            return False
        return True

    """Systemd/cgroup authority hosted by a dedicated, non-root TCB service."""

    def __init__(
        self,
        *,
        tcb_uid: int,
        tcb_gid: int,
        worker_uid: int,
        worker_gid: int,
        backend_uid: int,
        backend_gid: int,
        private_key_path: str | Path,
        key_id: str,
        expected_public_key_fingerprint: str,
        state_dir: str | Path,
        launcher_path: str | Path,
        launcher_sha256: str,
        cgroup_root: str | Path = "/sys/fs/cgroup",
        systemd_run: str = "/usr/bin/systemd-run",
        systemctl: str = "/usr/bin/systemctl",
        limits: SystemdTcbLimits | None = None,
        command_runner=None,
    ):
        if os.getuid() != tcb_uid or os.getgid() != tcb_gid:
            raise TcbBlocked(
                f"TCB process identity mismatch: expected uid/gid {tcb_uid}/{tcb_gid}, "
                f"observed {os.getuid()}/{os.getgid()}"
            )
        if worker_uid == tcb_uid or worker_gid == tcb_gid:
            raise ValueError("worker and TCB must use distinct UID and GID")
        if backend_uid in (tcb_uid, worker_uid) or backend_gid in (tcb_gid, worker_gid):
            raise ValueError("backend, TCB and worker must use distinct UID and GID")
        if not _SHA256_RE.fullmatch(expected_public_key_fingerprint):
            raise ValueError("expected public-key fingerprint must be SHA-256 hex")
        if not _SHA256_RE.fullmatch(launcher_sha256):
            raise ValueError("native launcher SHA-256 pin is malformed")
        self.tcb_uid = tcb_uid
        self.tcb_gid = tcb_gid
        self.worker_uid = worker_uid
        self.worker_gid = worker_gid
        self.backend_uid = backend_uid
        self.backend_gid = backend_gid
        self.key_id = key_id
        self.expected_public_key_fingerprint = expected_public_key_fingerprint
        self.state_dir = Path(state_dir)
        self.cgroup_root = Path(cgroup_root)
        self.systemd_run = systemd_run
        self.systemctl = systemctl
        self.limits = limits or SystemdTcbLimits()
        self.limits.validate()
        self._runner = command_runner or subprocess.run
        self._runs: dict[str, TcbRunHandle] = {}
        self._self_cgroup_path = self._read_self_cgroup_path()

        self._validate_private_state_dir()
        self.private_key_fd = os.open(
            private_key_path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        self.private_key = read_ed25519_private_key_fd(
            self.private_key_fd, expected_uid=tcb_uid
        )
        public_key = self.private_key.public_key()
        self.public_key_raw = export_ed25519_public_key(self.private_key)
        if public_key_fingerprint(public_key) != expected_public_key_fingerprint:
            os.close(self.private_key_fd)
            raise TcbBlocked("private key does not match the out-of-band pinned public-key fingerprint")

        self.launcher_path = Path(launcher_path)
        self.launcher_fd = self._open_verified_launcher(self.launcher_path, launcher_sha256)
        self.launcher_sha256 = launcher_sha256

    def _validate_private_state_dir(self) -> None:
        st = self.state_dir.lstat()
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != self.tcb_uid
            or st.st_gid != self.tcb_gid
        ):
            raise TcbBlocked("TCB state directory must be owned by the exact TCB UID/GID")
        if stat.S_IMODE(st.st_mode) != 0o700:
            raise TcbBlocked("TCB state directory mode must be exactly 0700")

    @staticmethod
    def _hash_fd(fd: int) -> str:
        digest = hashlib.sha256()
        offset = 0
        while True:
            block = os.pread(fd, 1024 * 1024, offset)
            if not block:
                break
            digest.update(block)
            offset += len(block)
        return digest.hexdigest()

    def _open_verified_launcher(self, path: Path, expected_sha256: str) -> int:
        fd = os.open(
            path,
            os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != 0:
                raise TcbBlocked("native clone3 launcher must be a root-owned regular file")
            if stat.S_IMODE(st.st_mode) & 0o022:
                raise TcbBlocked("native clone3 launcher must not be group/other writable")
            if self._hash_fd(fd) != expected_sha256:
                raise TcbBlocked("native clone3 launcher SHA-256 pin mismatch")
            return fd
        except Exception:
            os.close(fd)
            raise

    def _run(self, argv: Sequence[str], *, check: bool = True, timeout: float = 10.0):
        result = self._runner(
            list(argv),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
            timeout=timeout,
            check=False,
        )
        if check and result.returncode != 0:
            raise TcbBlocked(
                f"systemd command failed ({result.returncode}): "
                f"{' '.join(argv)}: {result.stderr.strip()}"
            )
        return result

    def _show(self, unit: str, property_name: str, *, check: bool = True) -> str:
        result = self._run(
            [self.systemctl, "show", "--property", property_name, "--value", unit],
            check=check,
        )
        return result.stdout.strip()

    def _show_invocation_observation(self, unit: str) -> tuple[str, str]:
        """Read InvocationID without collapsing command failure into absence.

        A zero exit with empty stdout is a successful EMPTY property observation.
        Any nonzero exit is UNAVAILABLE here; it is deliberately not guessed to
        mean NoSuchUnit. VERIFIED_GC requires a future explicit D-Bus error-name
        observation and therefore remains fail-closed until then.
        """
        result = self._run(
            [self.systemctl, "show", "--property", "InvocationID", "--value", unit],
            check=False,
        )
        if result.returncode != 0:
            return "", "UNAVAILABLE"
        value = result.stdout.strip()
        return (value, "PRESENT") if value else ("", "EMPTY")

    @staticmethod
    def _read_self_cgroup_path() -> str:
        rows = [
            line.split(":", 2)[2]
            for line in Path("/proc/self/cgroup").read_text(encoding="ascii").splitlines()
            if line.startswith("0::")
        ]
        if len(rows) != 1 or not rows[0].startswith("/"):
            raise TcbBlocked("TCB cannot establish its own unified cgroup membership")
        return rows[0]

    @property
    def tcb_authority_present(self) -> bool:
        if os.getuid() != self.tcb_uid or os.getgid() != self.tcb_gid:
            return False
        if any(
            self._self_cgroup_path == handle.identity.control_group
            or self._self_cgroup_path.startswith(handle.identity.control_group.rstrip("/") + "/")
            for handle in self._runs.values()
        ):
            return False
        try:
            return Path(self.systemctl).is_file()
        except OSError:
            return False

    def _unit_name(self, run_id: str) -> str:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise ValueError("run_id must be run- followed by 24 lowercase hex characters")
        return f"frontier-run@{run_id}.service"

    def policy_binding(self) -> dict[str, Any]:
        """Return the exact TCB-controlled policy fields the backend must bind."""
        return {
            "systemd_unit_policy": {
                "Type": "exec",
                "Restart": "no",
                "User": "frontier-backend",
                "Slice": "system.slice",
                "Group": "frontier-backend",
                "Delegate": "yes",
                "DelegateSubgroup": "init",
                "KillMode": "control-group",
                "TimeoutStopUSec": "5s",
                "TasksMax": str(self.limits.tasks_max),
                "MemoryMax": str(self.limits.memory_max_bytes),
                "RuntimeMaxUSec": "2min",
                "OOMPolicy": "kill",
            },
            "tcb_execution": {
                "worker_uid": self.worker_uid,
                "worker_gid": self.worker_gid,
                "backend_uid": self.backend_uid,
                "backend_gid": self.backend_gid,
                "launcher_path": str(self.launcher_path),
                "launcher_sha256": self.launcher_sha256,
            },
        }

    def _canonical_policy_digest(self, policy_manifest: Mapping[str, Any]) -> tuple[str, dict[str, str]]:
        if not isinstance(policy_manifest, Mapping):
            raise ValueError("policy_manifest must be a mapping")
        binding = self.policy_binding()
        for key, expected in binding.items():
            if policy_manifest.get(key) != expected:
                raise TcbBlocked(f"backend policy manifest does not match TCB-controlled {key}")
        payload_binding = policy_manifest.get("payload_binding")
        if not isinstance(payload_binding, Mapping) or payload_binding.get("schema") != "frontier-payload-binding-v1":
            raise TcbBlocked("policy manifest omitted the sealed payload binding")
        for name in ("source_sha256", "input_sha256", "payload_sha256"):
            if type(payload_binding.get(name)) is not str or not _SHA256_RE.fullmatch(payload_binding[name]):
                raise TcbBlocked(f"payload binding {name} is malformed")
        for name in ("source_size", "input_size", "payload_size"):
            if type(payload_binding.get(name)) is not int or payload_binding[name] < 0:
                raise TcbBlocked(f"payload binding {name} is malformed")
        owner = policy_manifest.get("backend_owner")
        if not isinstance(owner, Mapping) or set(owner) != {
            "pid", "uid", "gid", "process_start_time", "boot_id"
        }:
            raise TcbBlocked("policy manifest omitted the backend owner binding")
        return build_policy_digest(policy_manifest), dict(binding["systemd_unit_policy"])


    def _state_dir_fd(self) -> int:
        """Open the TCB state directory component-by-component without symlinks."""
        absolute = os.path.abspath(os.fspath(self.state_dir))
        flags = (
            os.O_RDONLY
            | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0)
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(os.path.sep, flags)
        try:
            for component in Path(absolute).parts[1:]:
                next_fd = os.open(component, flags, dir_fd=fd)
                os.close(fd)
                fd = next_fd
            st = os.fstat(fd)
            if (
                not stat.S_ISDIR(st.st_mode)
                or st.st_uid != self.tcb_uid
                or st.st_gid != self.tcb_gid
                or stat.S_IMODE(st.st_mode) != 0o700
            ):
                raise TcbBlocked("TCB state directory ownership/mode is not trusted")
            return fd
        except Exception:
            os.close(fd)
            raise

    @staticmethod
    def _canonical_state_record_bytes(record: Mapping[str, Any]) -> bytes:
        return json.dumps(
            dict(record), sort_keys=True, separators=(",", ":"),
            ensure_ascii=False, allow_nan=False,
        ).encode("utf-8", "strict")

    def _create_immutable_state_record(
        self, filename: str, record: Mapping[str, Any]
    ) -> str:
        if (
            type(filename) is not str
            or not filename
            or filename in (".", "..")
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError("invalid TCB state record filename")
        record_bytes = self._canonical_state_record_bytes(record)
        digest = hashlib.sha256(record_bytes).hexdigest()
        envelope = self._canonical_state_record_bytes(
            {"record": dict(record), "record_sha256": digest}
        )
        if not envelope or len(envelope) > 32768:
            raise TcbBlocked("TCB state record size is invalid")
        dir_fd = self._state_dir_fd()
        fd = -1
        try:
            fd = os.open(
                filename,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                0o600,
                dir_fd=dir_fd,
            )
            os.fchown(fd, self.tcb_uid, self.tcb_gid)
            os.fchmod(fd, 0o600)
            view = memoryview(envelope)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write to TCB state record")
                view = view[written:]
            os.fsync(fd)
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.tcb_uid
                or st.st_gid != self.tcb_gid
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
            ):
                raise TcbBlocked("TCB state record metadata is not trusted")
            os.fsync(dir_fd)
            return digest
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(dir_fd)

    def _read_immutable_state_record(self, filename: str) -> tuple[dict[str, Any], str]:
        if (
            type(filename) is not str
            or not filename
            or filename in (".", "..")
            or "/" in filename
            or "\\" in filename
        ):
            raise ValueError("invalid TCB state record filename")
        dir_fd = self._state_dir_fd()
        fd = -1
        try:
            fd = os.open(
                filename,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=dir_fd,
            )
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.tcb_uid
                or st.st_gid != self.tcb_gid
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
                or st.st_size <= 0
                or st.st_size > 32768
            ):
                raise TcbBlocked("TCB state record metadata is not trusted")
            raw = os.pread(fd, st.st_size, 0)
            if len(raw) != st.st_size:
                raise TcbBlocked("TCB state record read was incomplete")
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(dir_fd)
        try:
            envelope = json.loads(raw.decode("utf-8", "strict"))
            record = envelope["record"]
            digest = envelope["record_sha256"]
            if not isinstance(record, dict) or type(digest) is not str:
                raise ValueError("state record envelope shape is invalid")
            actual = hashlib.sha256(self._canonical_state_record_bytes(record)).hexdigest()
            if not hmac.compare_digest(actual, digest):
                raise ValueError("state record digest mismatch")
            return record, digest
        except (UnicodeError, ValueError, TypeError, KeyError) as exc:
            raise TcbBlocked(f"TCB state record is malformed or tampered: {filename}") from exc

    def _reserve_unit_name(
        self,
        run_id: str,
        unit_name: str,
        *,
        policy_digest: str,
        payload_digest: str,
        owner: Mapping[str, Any],
        systemd_owner: str,
    ) -> tuple[str, str]:
        """Durably reserve a single-use unit name before StartUnit is attempted.

        Lease and intent are create-once records. A failed or ambiguous start
        never releases them; startup recovery must reconcile or quarantine the
        name instead of reusing it.
        """
        if type(systemd_owner) is not str or re.fullmatch(r":[0-9]+\.[0-9]+", systemd_owner) is None:
            raise TcbBlocked("systemd manager unique owner is unavailable before start intent")
        dir_fd = self._state_dir_fd()
        try:
            for suffix in ("lease.json", "start-intent.json", "enrollment.json", "pre-stop.json"):
                existing = f"{run_id}.{suffix}"
                try:
                    os.stat(existing, dir_fd=dir_fd, follow_symlinks=False)
                except FileNotFoundError:
                    continue
                else:
                    raise TcbBlocked(f"run ID already has durable state {existing}; refusing reuse")
        finally:
            os.close(dir_fd)
        common = {
            "run_id": run_id,
            "unit_name": unit_name,
            "boot_id": self._current_boot_id(),
            "tcb_uid": self.tcb_uid,
            "tcb_gid": self.tcb_gid,
            "policy_digest": policy_digest,
            "payload_digest": payload_digest,
            "backend_pid": owner["pid"],
            "backend_uid": owner["uid"],
            "backend_gid": owner["gid"],
            "backend_start_time": owner["process_start_time"],
            "backend_boot_id": owner["boot_id"],
            "systemd_owner": systemd_owner,
        }
        lease_record = {
            "schema": "frontier-tcb-unit-lease-v1",
            **common,
            "state": "RESERVED",
        }
        lease_digest = self._create_immutable_state_record(
            f"{run_id}.lease.json", lease_record
        )
        intent_record = {
            "schema": "frontier-tcb-start-intent-v1",
            **common,
            "unit_lease_sha256": lease_digest,
            "state": "START_INTENT_DURABLE",
        }
        try:
            intent_digest = self._create_immutable_state_record(
                f"{run_id}.start-intent.json", intent_record
            )
        except Exception:
            # The lease remains as a tombstone if intent creation is partial or
            # ambiguous. Never reuse this run ID automatically.
            raise
        return lease_digest, intent_digest

    def _verify_unit_lease(self, run_id: str, unit_name: str, expected_digest: str) -> bool:
        record, digest = self._read_immutable_state_record(f"{run_id}.lease.json")
        expected = {
            "schema": "frontier-tcb-unit-lease-v1",
            "run_id": run_id,
            "unit_name": unit_name,
            "boot_id": self._current_boot_id(),
            "tcb_uid": self.tcb_uid,
            "tcb_gid": self.tcb_gid,
            "policy_digest": record.get("policy_digest"),
            "payload_digest": record.get("payload_digest"),
            "backend_pid": record.get("backend_pid"),
            "backend_uid": record.get("backend_uid"),
            "backend_gid": record.get("backend_gid"),
            "backend_start_time": record.get("backend_start_time"),
            "backend_boot_id": record.get("backend_boot_id"),
            "systemd_owner": record.get("systemd_owner"),
            "state": "RESERVED",
        }
        if (
            record != expected
            or digest != expected_digest
            or re.fullmatch(r":[0-9]+\.[0-9]+", str(record.get("systemd_owner", ""))) is None
        ):
            raise TcbBlocked("single-use unit lease does not match this run")
        return True

    def _verify_start_intent(
        self,
        run_id: str,
        unit_name: str,
        *,
        lease_digest: str,
        policy_digest: str,
        payload_digest: str,
        owner: Mapping[str, Any],
        systemd_owner: str,
        expected_digest: str,
    ) -> bool:
        record, digest = self._read_immutable_state_record(
            f"{run_id}.start-intent.json"
        )
        expected = {
            "schema": "frontier-tcb-start-intent-v1",
            "run_id": run_id,
            "unit_name": unit_name,
            "boot_id": self._current_boot_id(),
            "tcb_uid": self.tcb_uid,
            "tcb_gid": self.tcb_gid,
            "policy_digest": policy_digest,
            "payload_digest": payload_digest,
            "backend_pid": owner["pid"],
            "backend_uid": owner["uid"],
            "backend_gid": owner["gid"],
            "backend_start_time": owner["process_start_time"],
            "backend_boot_id": owner["boot_id"],
            "systemd_owner": systemd_owner,
            "unit_lease_sha256": lease_digest,
            "state": "START_INTENT_DURABLE",
        }
        if record != expected or digest != expected_digest:
            raise TcbBlocked("durable start intent does not match the requested run")
        return True

    @staticmethod
    def _pin_cgroup_proof_files(root_pin: CgroupDirectoryPin) -> dict[str, tuple[int, int, int]]:
        """Pin recursive cgroup proof files before systemd can remove the unit tree."""
        pinned: dict[str, tuple[int, int, int]] = {}
        try:
            for name in ("cgroup.events", "cgroup.procs", "pids.current"):
                fd = root_pin.open_child(name, os.O_RDONLY)
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    os.close(fd)
                    raise TcbBlocked(f"cgroup proof file is not a regular virtual file: {name}")
                pinned[name] = (fd, st.st_dev, st.st_ino)
            return pinned
        except Exception:
            for fd, _dev, _ino in pinned.values():
                try:
                    os.close(fd)
                except OSError:
                    pass
            raise

    @staticmethod
    def _close_cgroup_proof_files(handle: TcbRunHandle) -> None:
        for fd, _dev, _ino in (handle.cgroup_proof_fds or {}).values():
            try:
                os.close(fd)
            except OSError:
                pass
        handle.cgroup_proof_fds = {}

    @staticmethod
    def _read_cgroup_fd_state(
        root_fd: int, proof_fds: Mapping[str, tuple[int, int, int]] | None
    ) -> tuple[str, bool | None, int | None, bool | None]:
        """Read cgroup-v2 population and cross-checks through pinned file descriptors."""
        def read(name: str) -> bytes:
            if proof_fds is None or name not in proof_fds:
                raise OSError(errno.EBADF, f"missing pinned cgroup proof file: {name}")
            fd, expected_dev, expected_ino = proof_fds[name]
            st = os.fstat(fd)
            if (st.st_dev, st.st_ino) != (expected_dev, expected_ino):
                raise OSError(errno.ESTALE, f"pinned cgroup proof file identity changed: {name}")
            os.lseek(fd, 0, os.SEEK_SET)
            chunks: list[bytes] = []
            while True:
                chunk = os.read(fd, 4096)
                if not chunk:
                    break
                chunks.append(chunk)
            return b"".join(chunks)

        try:
            events_raw = read("cgroup.events")
            procs_raw = read("cgroup.procs")
            pids_raw = read("pids.current")
        except OSError as exc:
            # EBADF is a local descriptor/programming failure, not evidence that
            # systemd removed the cgroup. Only filesystem/object-gone errors may
            # enter the later independently verified GC path.
            if exc.errno in (errno.ENOENT, errno.ENODEV, errno.ESTALE):
                return "dead", None, None, None
            return "unknown", None, None, None
        try:
            events: dict[str, int] = {}
            for line in events_raw.decode("ascii", "strict").splitlines():
                key, value = line.split()
                events[key] = int(value, 10)
            pids_current = int(pids_raw.decode("ascii", "strict").strip(), 10)
            if pids_current < 0:
                raise ValueError("negative pids.current")
            procs = [
                int(value, 10)
                for value in procs_raw.decode("ascii", "strict").splitlines()
                if value
            ]
            if any(pid <= 0 for pid in procs):
                raise ValueError("invalid cgroup.procs PID")
        except (UnicodeError, ValueError):
            return "unknown", None, None, None
        children_empty = inspect_cgroup_children_empty(root_fd)
        procs_empty = not procs
        populated = events.get("populated")
        if populated == 0 and pids_current == 0 and procs_empty and children_empty is True:
            return "empty", True, pids_current, True
        if populated == 1 or pids_current > 0 or not procs_empty or children_empty is False:
            return "populated", procs_empty, pids_current, children_empty
        return "unknown", procs_empty, pids_current, children_empty

    def _verify_start_intent_for_recovery(
        self, run_id: str, unit_name: str, record: Mapping[str, Any],
        policy_manifest: Mapping[str, Any], *, expected_boot_id: str | None = None,
    ) -> tuple[str, str]:
        lease, lease_digest = self._read_immutable_state_record(f"{run_id}.lease.json")
        intent, intent_digest = self._read_immutable_state_record(f"{run_id}.start-intent.json")
        owner = policy_manifest.get("backend_owner")
        payload = policy_manifest.get("payload_binding")
        if not isinstance(owner, Mapping) or not isinstance(payload, Mapping):
            raise TcbBlocked("startup enrollment lacks backend/payload identity")
        systemd_owner = record.get("systemd_owner")
        if (
            type(systemd_owner) is not str
            or re.fullmatch(r":[0-9]+\.[0-9]+", systemd_owner) is None
        ):
            raise TcbBlocked("startup intent has no valid systemd manager identity")
        # Active orphan adoption must be bound to the current boot. A terminal
        # receipt, however, may legitimately outlive a reboot because the
        # transient unit cannot survive it. In that offline verification path,
        # use the boot UUID already bound to the signed enrollment identity.
        boot_id = self._current_boot_id() if expected_boot_id is None else expected_boot_id
        if (
            type(boot_id) is not str
            or re.fullmatch(
                r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}",
                boot_id, re.ASCII,
            ) is None
            or owner.get("boot_id") != boot_id
        ):
            raise TcbBlocked("recovery boot identity does not match the enrolled backend owner")
        common = {
            "run_id": run_id, "unit_name": unit_name,
            "boot_id": boot_id,
            "tcb_uid": self.tcb_uid, "tcb_gid": self.tcb_gid,
            "policy_digest": build_policy_digest(policy_manifest),
            "payload_digest": payload.get("payload_sha256"),
            "backend_pid": owner.get("pid"),
            "backend_uid": owner.get("uid"),
            "backend_gid": owner.get("gid"),
            "backend_start_time": owner.get("process_start_time"),
            "backend_boot_id": owner.get("boot_id"),
            "systemd_owner": record.get("systemd_owner"),
        }
        expected_lease = {"schema": "frontier-tcb-unit-lease-v1", **common, "state": "RESERVED"}
        expected_intent = {
            "schema": "frontier-tcb-start-intent-v1", **common,
            "unit_lease_sha256": lease_digest, "state": "START_INTENT_DURABLE",
        }
        if lease != expected_lease or intent != expected_intent:
            raise TcbBlocked("startup lease/start-intent mismatch; run quarantined without adoption")
        if (
            record.get("unit_lease_sha256") != lease_digest
            or record.get("start_intent_sha256") != intent_digest
        ):
            raise TcbBlocked("startup enrollment is not bound to durable lease/start-intent")
        return lease_digest, intent_digest

    def _pre_stop_record(self, handle: TcbRunHandle) -> dict[str, Any]:
        if type(handle.pre_stop_n_restarts) is not int or handle.pre_stop_n_restarts < 0:
            raise TcbBlocked("pre-stop NRestarts snapshot is unavailable")
        identity = handle.identity
        return {
            "schema": "frontier-tcb-pre-stop-wal-v1",
            "run_id": identity.run_id,
            "unit_name": identity.unit_name,
            "invocation_id": identity.invocation_id,
            "control_group": identity.control_group,
            "cgroup_dev": identity.cgroup_dev,
            "cgroup_ino": identity.cgroup_ino,
            "parent_dev": identity.parent_dev,
            "parent_ino": identity.parent_ino,
            "n_restarts": handle.pre_stop_n_restarts,
            "boot_id": self._current_boot_id(),
            "unit_lease_sha256": handle.unit_lease_digest,
            "start_intent_sha256": handle.start_intent_digest,
            "systemd_owner": handle.systemd_owner,
            "start_job_path": handle.start_job_path,
            "start_job_result": handle.start_job_result,
            "enrollment_record_digest": identity.enrollment_record_digest,
            "policy_digest": identity.policy_digest,
            "tcb_uid": self.tcb_uid,
            "tcb_gid": self.tcb_gid,
        }

    def _verify_handle_intent(self, handle: TcbRunHandle) -> bool:
        owner = handle.policy_manifest.get("backend_owner")
        payload = handle.policy_manifest.get("payload_binding")
        if not isinstance(owner, Mapping) or not isinstance(payload, Mapping):
            raise TcbBlocked("run handle omitted backend/payload identity for intent verification")
        self._verify_unit_lease(
            handle.identity.run_id, handle.identity.unit_name, handle.unit_lease_digest
        )
        self._verify_start_intent(
            handle.identity.run_id, handle.identity.unit_name,
            lease_digest=handle.unit_lease_digest,
            policy_digest=handle.identity.policy_digest,
            payload_digest=handle.identity.payload_digest,
            owner=owner, systemd_owner=handle.systemd_owner,
            expected_digest=handle.start_intent_digest,
        )
        if not handle.systemd_owner or not handle.start_job_path or handle.start_job_result != "done":
            raise TcbBlocked("run handle lacks correlated systemd start event identity")
        return True

    def _seal_pre_stop_wal(self, handle: TcbRunHandle) -> str:
        if not handle.unit_lease_digest or not handle.start_intent_digest:
            raise TcbBlocked("durable single-use lease/start intent is not available")
        self._verify_handle_intent(handle)
        record = self._pre_stop_record(handle)
        filename = f"{handle.identity.run_id}.pre-stop.json"
        try:
            digest = self._create_immutable_state_record(filename, record)
        except FileExistsError:
            existing, digest = self._read_immutable_state_record(filename)
            if existing != record:
                raise TcbBlocked("existing pre-stop WAL does not match this run")
        handle.pre_stop_wal_digest = digest
        handle.pre_stop_wal_sealed = True
        return digest

    def _verify_pre_stop_wal(self, handle: TcbRunHandle) -> bool:
        try:
            record, digest = self._read_immutable_state_record(
                f"{handle.identity.run_id}.pre-stop.json"
            )
            return (
                record == self._pre_stop_record(handle)
                and digest == handle.pre_stop_wal_digest
                and bool(handle.pre_stop_wal_digest)
            )
        except (OSError, ValueError, TcbBlocked):
            return False

    def _persist_enrollment(
        self,
        identity: RunEnvelopeIdentity,
        signature: object,
        policy_manifest: Mapping[str, Any],
        *,
        unit_lease_digest: str,
        start_intent_digest: str,
        systemd_owner: str,
        start_job_path: str,
        start_job_result: str,
    ) -> Path:
        """Persist the signed enrollment through the pinned state-directory FD."""
        if not self._verify_unit_lease(
            identity.run_id, identity.unit_name, unit_lease_digest
        ):
            raise TcbBlocked("cannot enroll a run without its durable unit lease")
        _intent_record, actual_intent_digest = self._read_immutable_state_record(
            f"{identity.run_id}.start-intent.json"
        )
        if actual_intent_digest != start_intent_digest:
            raise TcbBlocked("enrollment start-intent digest mismatch")
        if (
            type(systemd_owner) is not str
            or re.fullmatch(r":[0-9]+\.[0-9]+", systemd_owner) is None
            or type(start_job_path) is not str
            or re.fullmatch(r"/org/freedesktop/systemd1/job/[0-9]+", start_job_path) is None
            or start_job_result != "done"
        ):
            raise TcbBlocked("cannot enroll a run without an authenticated StartUnit job result")

        payload = json.dumps(
            {
                "schema": "frontier-tcb-enrollment-v1",
                "identity": asdict(identity),
                "signature": asdict(signature),
                "public_key_fingerprint": self.expected_public_key_fingerprint,
                "unit_lease_sha256": unit_lease_digest,
                "start_intent_sha256": start_intent_digest,
                "systemd_owner": systemd_owner,
                "start_job_path": start_job_path,
                "start_job_result": start_job_result,
                "policy_manifest": dict(policy_manifest),
            },
            sort_keys=True,
            separators=(",", ":"),
            ensure_ascii=False,
            allow_nan=False,
        ).encode("utf-8", "strict")
        if not payload or len(payload) > 1024 * 1024:
            raise TcbBlocked("TCB enrollment record size is invalid")

        filename = f"{identity.run_id}.enrollment.json"
        dir_fd = self._state_dir_fd()
        fd = -1
        try:
            fd = os.open(
                filename,
                os.O_WRONLY | os.O_CREAT | os.O_EXCL
                | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                0o400,
                dir_fd=dir_fd,
            )
            os.fchown(fd, self.tcb_uid, self.tcb_gid)
            os.fchmod(fd, 0o400)
            view = memoryview(payload)
            while view:
                written = os.write(fd, view)
                if written <= 0:
                    raise OSError("short write persisting TCB enrollment")
                view = view[written:]
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.tcb_uid
                or st.st_gid != self.tcb_gid
                or stat.S_IMODE(st.st_mode) != 0o400
                or st.st_nlink != 1
                or st.st_size != len(payload)
            ):
                raise TcbBlocked("persisted enrollment metadata is not trusted")
            os.fsync(fd)
            os.fsync(dir_fd)
        finally:
            if fd >= 0:
                os.close(fd)
            os.close(dir_fd)
        return self.state_dir / filename

    def _verify_enrollment_record(self, handle: TcbRunHandle) -> bool:
        filename = f"{handle.identity.run_id}.enrollment.json"
        dir_fd = -1
        fd = -1
        try:
            dir_fd = self._state_dir_fd()
            fd = os.open(
                filename,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=dir_fd,
            )
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.tcb_uid
                or st.st_gid != self.tcb_gid
                or stat.S_IMODE(st.st_mode) != 0o400
                or st.st_nlink != 1
                or st.st_size <= 0
                or st.st_size > 1024 * 1024
            ):
                return False
            raw = os.pread(fd, st.st_size, 0)
            if len(raw) != st.st_size:
                return False
        except (OSError, ValueError, TcbBlocked):
            return False
        finally:
            if fd >= 0:
                os.close(fd)
            if dir_fd >= 0:
                os.close(dir_fd)

        try:
            record = json.loads(raw.decode("utf-8", "strict"))
            if record.get("schema") != "frontier-tcb-enrollment-v1":
                return False
            if record.get("identity") != asdict(handle.identity):
                return False
            if record.get("public_key_fingerprint") != self.expected_public_key_fingerprint:
                return False
            if record.get("unit_lease_sha256") != handle.unit_lease_digest:
                return False
            if record.get("start_intent_sha256") != handle.start_intent_digest:
                return False
            if record.get("systemd_owner") != handle.systemd_owner:
                return False
            if record.get("start_job_path") != handle.start_job_path:
                return False
            if record.get("start_job_result") != "done" or handle.start_job_result != "done":
                return False
            self._verify_handle_intent(handle)
            policy_manifest = record.get("policy_manifest")
            if not isinstance(policy_manifest, Mapping):
                return False
            if build_policy_digest(policy_manifest) != handle.identity.policy_digest:
                return False
            signature_data = record.get("signature", {})
            signature = Ed25519Attestation(
                algorithm=signature_data["algorithm"],
                key_id=signature_data["key_id"],
                signature_b64=signature_data["signature_b64"],
            )
            return verify_enrollment_signature(
                handle.identity,
                signature,
                public_key=self.private_key.public_key(),
                expected_key_id=self.key_id,
            )
        except (OSError, ValueError, TypeError, KeyError, UnicodeError, TcbBlocked):
            return False

    def _build_terminal_receipt_record(
        self,
        handle: TcbRunHandle,
        observation: RunEnvelopeObservation,
        enrollment_signature: Ed25519Attestation,
        observation_signature: Ed25519Attestation,
    ) -> dict[str, Any]:
        return {
            "schema": "frontier-tcb-terminal-receipt-v1",
            "state": "VERIFIED",
            "run_id": handle.identity.run_id,
            "identity": asdict(handle.identity),
            "observation": asdict(observation),
            "enrollment_signature": asdict(enrollment_signature),
            "observation_signature": asdict(observation_signature),
            "public_key_fingerprint": self.expected_public_key_fingerprint,
            "key_id": self.key_id,
            "unit_lease_sha256": handle.unit_lease_digest,
            "start_intent_sha256": handle.start_intent_digest,
            "pre_stop_wal_sha256": handle.pre_stop_wal_digest,
            "systemd_owner": handle.systemd_owner,
            "start_job_path": handle.start_job_path,
            "start_job_result": handle.start_job_result,
            "stop_job_path": handle.stop_job_path,
            "stop_job_unit": handle.stop_job_unit,
            "stop_job_sender": handle.stop_job_sender,
            "stop_manager_owner": handle.stop_manager_owner,
        }

    def _verify_terminal_receipt(self, run_id: str) -> bool:
        """Verify a durable terminal receipt before ignoring a vanished unit.

        An intent/lease without a verified receipt and without an active unit is
        ambiguous. It may represent a crash before StartUnit, a lost StartUnit
        reply, or state loss after execution. Such runs stay quarantined.
        """
        try:
            receipt, _receipt_digest = self._read_immutable_state_record(
                f"{run_id}.terminal.json"
            )
            if (
                receipt.get("schema") != "frontier-tcb-terminal-receipt-v1"
                or receipt.get("state") != "VERIFIED"
                or receipt.get("run_id") != run_id
                or receipt.get("public_key_fingerprint") != self.expected_public_key_fingerprint
                or receipt.get("key_id") != self.key_id
            ):
                return False

            identity = RunEnvelopeIdentity(**receipt["identity"])
            observation = RunEnvelopeObservation(**receipt["observation"])
            enrollment_signature = Ed25519Attestation(**receipt["enrollment_signature"])
            observation_signature = Ed25519Attestation(**receipt["observation_signature"])
            identity.validate()
            if identity.run_id != run_id or identity.unit_name != self._unit_name(run_id):
                return False

            # Re-read the root-owned enrollment record and require the same
            # signed identity/policy that was committed before the run began.
            enrollment_path = self.state_dir / f"{run_id}.enrollment.json"
            fd = os.open(
                enrollment_path,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
            )
            try:
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != self.tcb_uid
                    or st.st_gid != self.tcb_gid
                    or stat.S_IMODE(st.st_mode) != 0o400
                    or st.st_nlink != 1
                    or st.st_size <= 0
                    or st.st_size > 1024 * 1024
                ):
                    return False
                raw = os.pread(fd, st.st_size, 0)
                if len(raw) != st.st_size:
                    return False
            finally:
                os.close(fd)
            enrollment = json.loads(raw.decode("utf-8", "strict"))
            if (
                enrollment.get("schema") != "frontier-tcb-enrollment-v1"
                or enrollment.get("identity") != asdict(identity)
                or enrollment.get("public_key_fingerprint") != self.expected_public_key_fingerprint
                or not isinstance(enrollment.get("policy_manifest"), Mapping)
                or build_policy_digest(enrollment["policy_manifest"]) != identity.policy_digest
            ):
                return False
            stored_enrollment_signature = Ed25519Attestation(**enrollment["signature"])
            if asdict(stored_enrollment_signature) != asdict(enrollment_signature):
                return False

            lease_digest, intent_digest = self._verify_start_intent_for_recovery(
                run_id, identity.unit_name, enrollment, enrollment["policy_manifest"],
                expected_boot_id=identity.backend_boot_id,
            )
            if (
                receipt.get("unit_lease_sha256") != lease_digest
                or receipt.get("start_intent_sha256") != intent_digest
                or receipt.get("systemd_owner") != enrollment.get("systemd_owner")
                or receipt.get("start_job_path") != enrollment.get("start_job_path")
                or receipt.get("start_job_result") != "done"
                or enrollment.get("start_job_result") != "done"
                or type(receipt.get("stop_job_path")) is not str
                or re.fullmatch(
                    r"/org/freedesktop/systemd1/job/[0-9]+",
                    receipt.get("stop_job_path", ""), re.ASCII,
                ) is None
                or receipt.get("stop_job_unit") != identity.unit_name
                or receipt.get("stop_job_sender") != receipt.get("systemd_owner")
                or receipt.get("stop_manager_owner") != receipt.get("systemd_owner")
                or receipt.get("stop_job_path") != observation.systemd_job_path
                or receipt.get("stop_job_unit") != observation.systemd_job_unit
                or receipt.get("stop_job_sender") != observation.systemd_job_sender
                or receipt.get("stop_manager_owner") != observation.systemd_manager_owner
            ):
                return False

            wal, wal_digest = self._read_immutable_state_record(
                f"{run_id}.pre-stop.json"
            )
            if (
                wal_digest != receipt.get("pre_stop_wal_sha256")
                or wal.get("schema") != "frontier-tcb-pre-stop-wal-v1"
                or wal.get("run_id") != run_id
                or wal.get("unit_name") != identity.unit_name
                or wal.get("invocation_id") != identity.invocation_id
                or wal.get("control_group") != identity.control_group
                or wal.get("cgroup_dev") != identity.cgroup_dev
                or wal.get("cgroup_ino") != identity.cgroup_ino
                or wal.get("unit_lease_sha256") != lease_digest
                or wal.get("start_intent_sha256") != intent_digest
                or wal.get("enrollment_record_digest") != identity.enrollment_record_digest
                or wal.get("systemd_owner") != enrollment.get("systemd_owner")
                or wal.get("start_job_path") != enrollment.get("start_job_path")
                or wal.get("start_job_result") != "done"
                or wal.get("n_restarts") != 0
                or wal.get("boot_id") != identity.backend_boot_id
            ):
                return False

            verdict = evaluate_run_envelope(
                identity,
                observation,
                enrollment_signature=enrollment_signature,
                observation_signature=observation_signature,
                attestation_public_key=self.public_key_raw,
                expected_key_id=self.key_id,
                expected_public_key_fingerprint=self.expected_public_key_fingerprint,
            )
            return verdict.status == "VERIFIED" and verdict.code == "RUN_ENVELOPE_CLOSED"
        except (
            OSError, ValueError, TypeError, KeyError, UnicodeError,
            AttributeError, TcbBlocked,
        ):
            return False

    def _verify_terminal_receipts_for_vanished_units(
        self, active_run_ids: set[str]
    ) -> tuple[str, ...]:
        """Fail closed on any durable lease whose unit is gone without proof."""
        dir_fd = self._state_dir_fd()
        try:
            names = os.listdir(dir_fd)
        finally:
            os.close(dir_fd)

        lease_ids: set[str] = set()
        for name in names:
            match = re.fullmatch(r"(run-[0-9a-f]{24})\.lease\.json", name, re.ASCII)
            if match:
                lease_ids.add(match.group(1))

        verified_terminal: list[str] = []
        dir_fd = self._state_dir_fd()
        try:
            for run_id in sorted(lease_ids - active_run_ids):
                required = (
                    f"{run_id}.start-intent.json",
                    f"{run_id}.enrollment.json",
                    f"{run_id}.pre-stop.json",
                    f"{run_id}.terminal.json",
                )
                missing = []
                for filename in required:
                    try:
                        os.stat(filename, dir_fd=dir_fd, follow_symlinks=False)
                    except FileNotFoundError:
                        missing.append(filename)
                    except OSError as exc:
                        raise TcbBlocked(
                            f"cannot inspect durable recovery record {filename}: {type(exc).__name__}"
                        ) from exc
                if missing:
                    raise TcbBlocked(
                        f"unresolved durable TCB intent for {run_id}; missing records={missing}; "
                        "unit is absent and no terminal proof exists; run quarantined"
                    )
                if not self._verify_terminal_receipt(run_id):
                    raise TcbBlocked(
                        f"durable terminal receipt failed verification for vanished run {run_id}; "
                        "run quarantined"
                    )
                verified_terminal.append(run_id)
        finally:
            os.close(dir_fd)
        return tuple(verified_terminal)

    def recover_orphaned_runs(self) -> tuple[str, ...]:
        """Compatibility wrapper for identity-checked startup recovery."""
        return tuple(
            item["unit_name"] for item in self.recover_startup_orphans()
        )

    def begin_run(
        self, *, run_id: str, policy_manifest: Mapping[str, Any],
        payload_fd: int, peer_pid: int, peer_uid: int, peer_gid: int,
    ) -> TcbRunHandle:
        """Durably reserve, start, pin, validate and enroll one run.

        The durable unit lease and start intent are fsynced before StartUnit.
        The D-Bus observer installs its JobRemoved match before the side effect
        and buffers early signals. No worker is launched until this method
        returns an enrolled handle to the trusted backend.
        """
        if not self.tcb_authority_present:
            raise TcbBlocked("external TCB authority is absent")
        if run_id in self._runs:
            raise TcbBlocked("run_id is already enrolled in this TCB process")
        unit = self._unit_name(run_id)
        policy_digest, unit_policy = self._canonical_policy_digest(policy_manifest)
        owner = policy_manifest["backend_owner"]
        if (
            type(peer_pid) is not int or peer_pid <= 0
            or peer_uid != self.backend_uid or peer_gid != self.backend_gid
            or owner.get("pid") != peer_pid
            or owner.get("uid") != peer_uid
            or owner.get("gid") != peer_gid
            or owner.get("boot_id") != self._current_boot_id()
            or owner.get("process_start_time") != self._proc_start_time(peer_pid)
        ):
            raise TcbBlocked(
                "backend owner binding does not match authenticated SO_PEERCRED/process identity"
            )
        try:
            payload = inspect_sealed_payload_fd(
                payload_fd, policy_manifest["payload_binding"]
            )
        except (OSError, ValueError, TypeError) as exc:
            raise TcbBlocked(f"sealed payload verification failed: {exc}") from exc

        UnitPin = self._unit_pin_class()
        # Capture the manager's unique owner before the durable intent. The
        # StartUnit observer must see this same owner or abort before StartUnit.
        try:
            systemd_owner = UnitPin.get_manager_owner(timeout=5.0)
        except Exception as exc:
            raise TcbBlocked("systemd manager identity is unavailable before start intent") from exc

        try:
            lease_digest, intent_digest = self._reserve_unit_name(
                run_id,
                unit,
                policy_digest=policy_digest,
                payload_digest=payload["payload_digest"],
                owner=owner,
                systemd_owner=systemd_owner,
            )
            # Read back both fsynced records immediately before the systemd
            # side effect. Any mismatch permanently burns this run ID.
            self._verify_unit_lease(run_id, unit, lease_digest)
            self._verify_start_intent(
                run_id,
                unit,
                lease_digest=lease_digest,
                policy_digest=policy_digest,
                payload_digest=payload["payload_digest"],
                owner=owner,
                systemd_owner=systemd_owner,
                expected_digest=intent_digest,
            )
        except Exception as exc:
            raise TcbBlocked(
                "durable run reservation failed before StartUnit; run ID remains burned"
            ) from exc

        start_event: dict[str, str] | None = None
        unit_pin = None
        root_pin = None
        parent_pin = None
        proof_fds: dict[str, tuple[int, int, int]] = {}
        leaf_fd = -1
        expected_control_group = f"/system.slice/{unit}"
        try:
            start_event = UnitPin.start_unit_and_wait(
                unit,
                timeout=15.0,
                mode="replace",
                expected_owner=systemd_owner,
            )
            if (
                start_event.get("sender") != systemd_owner
                or start_event.get("unit_name") != unit
                or start_event.get("result") != "done"
                or re.fullmatch(
                    r"/org/freedesktop/systemd1/job/[0-9]+",
                    start_event.get("job_path", ""),
                ) is None
            ):
                raise TcbBlocked("StartUnit did not produce a correlated JobRemoved(done)")

            # The template ExecStart is a stable sleep process (Type=exec), so
            # the unit object remains present while we immediately acquire Ref.
            unit_pin = UnitPin(
                unit,
                timeout=15.0,
                hold_ref=True,
                expected_owner=systemd_owner,
            )
            initial_properties = unit_pin.read_properties(
                ("InvocationID", "ControlGroup", "ActiveState"),
                interfaces={"InvocationID": "org.freedesktop.systemd1.Service"},
            )
            invocation_id = initial_properties.get("InvocationID")
            control_group = initial_properties.get("ControlGroup")
            active_state = initial_properties.get("ActiveState")
            if (
                not isinstance(invocation_id, str)
                or _INVOCATION_ID_RE.fullmatch(invocation_id) is None
                or control_group != expected_control_group
                or active_state != "active"
            ):
                raise TcbBlocked(
                    "started systemd unit lacks exact active InvocationID/ControlGroup identity"
                )

            root_path = self.cgroup_root / control_group.lstrip("/")
            parent_path = root_path.parent
            root_pin = CgroupDirectoryPin.open(root_path)
            parent_pin = CgroupDirectoryPin.open(parent_path)
            proof_fds = self._pin_cgroup_proof_files(root_pin)
            leaf_path = root_path / "init"
            leaf_fd = os.open(
                "init",
                os.O_RDONLY
                | getattr(os, "O_DIRECTORY", 0)
                | getattr(os, "O_CLOEXEC", 0)
                | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=root_pin.fd,
            )
            leaf_st = os.fstat(leaf_fd)
            procs_st = os.stat(
                "cgroup.procs", dir_fd=leaf_fd, follow_symlinks=False
            )
            if (
                leaf_st.st_uid != self.backend_uid
                or leaf_st.st_gid != self.backend_gid
                or procs_st.st_uid != self.backend_uid
                or procs_st.st_gid != self.backend_gid
                or not (stat.S_IMODE(procs_st.st_mode) & stat.S_IWUSR)
                or (stat.S_IMODE(procs_st.st_mode) & (stat.S_IWGRP | stat.S_IWOTH))
            ):
                raise TcbBlocked(
                    "systemd cgroup leaf must be writable only by the trusted backend UID"
                )

            from sandbox.clone3_enrollment import validate_clone3_target
            validate_clone3_target(leaf_fd)
            type_fd = root_pin.open_child("cgroup.type", os.O_RDONLY)
            try:
                root_type = os.read(type_fd, 256).decode("ascii", "strict").strip()
            finally:
                os.close(type_fd)
            if root_type != "domain":
                raise TcbBlocked(f"systemd unit root is not a domain cgroup: {root_type!r}")

            observed_properties = {
                name: self._show(unit, name, check=False)
                for name in unit_policy
            }
            resource_policy_verified = all(
                observed_properties[name] == expected
                for name, expected in unit_policy.items()
            )
            if not resource_policy_verified:
                raise TcbBlocked("systemd unit resource policy differs from the pinned TCB policy")

            if not root_pin.matches_current_path():
                raise TcbBlocked("unit cgroup root changed while being enrolled")
            root_st = os.fstat(root_pin.fd)
            parent_st = os.fstat(parent_pin.fd)
            identity0 = RunEnvelopeIdentity(
                run_id=run_id,
                unit_name=unit,
                invocation_id=invocation_id,
                control_group=control_group,
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                delegated_parent=PurePosixPath(control_group).parent.as_posix(),
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
                cgroup_type=root_type,
                policy_digest=policy_digest,
                payload_digest=payload["payload_digest"],
                backend_pid=peer_pid,
                backend_uid=peer_uid,
                backend_gid=peer_gid,
                backend_start_time=str(owner["process_start_time"]),
                backend_boot_id=str(owner["boot_id"]),
                enrollment_record_digest="0" * 64,
            )
            identity = replace(
                identity0,
                enrollment_record_digest=build_enrollment_record_digest(identity0),
            )
            closure_premise_verified = self._verify_worker_dac_containment(
                parent_path, root_path, leaf_path
            )
            if not closure_premise_verified:
                raise TcbBlocked(
                    "worker DAC containment closure premise could not be verified"
                )
            signature = create_enrollment_signature(
                identity,
                private_key=self.private_key,
                key_id=self.key_id,
            )
            record_path = self._persist_enrollment(
                identity,
                signature,
                policy_manifest,
                unit_lease_digest=lease_digest,
                start_intent_digest=intent_digest,
                systemd_owner=systemd_owner,
                start_job_path=start_event["job_path"],
                start_job_result=start_event["result"],
            )
            handle = TcbRunHandle(
                identity=identity,
                enrollment_signature=signature,
                root_pin=root_pin,
                parent_pin=parent_pin,
                leaf_fd=leaf_fd,
                leaf_path=leaf_path,
                root_path=root_path,
                unit_policy=unit_policy,
                enrollment_record_path=record_path,
                resource_policy_verified=resource_policy_verified,
                leaf_policy_verified=False,
                policy_manifest=dict(policy_manifest),
                closure_premise_verified=closure_premise_verified,
                unit_lease_digest=lease_digest,
                start_intent_digest=intent_digest,
                systemd_owner=systemd_owner,
                start_job_path=start_event["job_path"],
                start_job_result=start_event["result"],
                unit_pin=unit_pin,
                cgroup_proof_fds=proof_fds,
            )
            self._runs[run_id] = handle
            return handle
        except Exception as original_error:
            uncertain_start = getattr(original_error, "outcome_uncertain", False) is True
            cleanup_verified = start_event is None and not uncertain_start
            # A lost StartUnit method reply or lost JobRemoved is ambiguous: the
            # side effect may have happened. Query only under the manager owner
            # pinned in the durable intent. Explicit NoSuchUnit proves no unit
            # remains; every other observation is either exact-stop cleanup or
            # quarantine.
            if uncertain_start and start_event is None:
                try:
                    loaded = UnitPin.is_loaded(
                        unit, expected_owner=systemd_owner, timeout=5.0
                    )
                    if loaded is False:
                        cleanup_verified = True
                except Exception as cleanup_error:
                    original_error = TcbBlocked(
                        "StartUnit outcome is uncertain and manager reconciliation failed; "
                        f"intent retained: {type(cleanup_error).__name__}: {cleanup_error}"
                    )

            if start_event is not None or (uncertain_start and not cleanup_verified):
                try:
                    if unit_pin is None:
                        unit_pin = UnitPin(
                            unit,
                            timeout=15.0,
                            hold_ref=True,
                            expected_owner=systemd_owner,
                        )
                    props = unit_pin.read_properties(
                        ("InvocationID", "ControlGroup", "ActiveState"),
                        interfaces={"InvocationID": "org.freedesktop.systemd1.Service"},
                    )
                    failed_invocation = props.get("InvocationID")
                    failed_cgroup = props.get("ControlGroup")
                    if (
                        not isinstance(failed_invocation, str)
                        or _INVOCATION_ID_RE.fullmatch(failed_invocation) is None
                        or failed_cgroup != expected_control_group
                    ):
                        raise TcbBlocked("failed-start cleanup identity is ambiguous")
                    if root_pin is None:
                        root_path = self.cgroup_root / expected_control_group.lstrip("/")
                        parent_path = root_path.parent
                        root_pin = CgroupDirectoryPin.open(root_path)
                    if parent_pin is None:
                        parent_pin = CgroupDirectoryPin.open(root_pin.path.parent)
                    if not proof_fds:
                        proof_fds = self._pin_cgroup_proof_files(root_pin)
                    unit_pin.stop_and_wait(timeout=15.0)
                    post = unit_pin.read_properties(
                        ("ActiveState", "SubState", "ControlGroup"),
                    )
                    if (
                        post.get("ActiveState") != "inactive"
                        or post.get("SubState") != "dead"
                        or post.get("ControlGroup") not in (expected_control_group, "")
                    ):
                        raise TcbBlocked(
                            "failed-start StopUnit did not leave an inactive/dead unit"
                        )
                    fd_state, procs_empty, pids_current, children_empty = (
                        self._read_cgroup_fd_state(root_pin.fd, proof_fds)
                    )
                    try:
                        current = os.stat(
                            root_pin.path.name,
                            dir_fd=parent_pin.fd,
                            follow_symlinks=False,
                        )
                        path_same = (current.st_dev, current.st_ino) == (
                            root_pin.device, root_pin.inode
                        )
                        path_absent = False
                    except FileNotFoundError:
                        path_same = False
                        path_absent = True
                    cleanup_verified = (
                        fd_state == "empty"
                        and procs_empty is True
                        and pids_current == 0
                        and children_empty is True
                        and (path_same or path_absent)
                    ) or (fd_state == "dead" and path_absent)
                    if not cleanup_verified:
                        raise TcbBlocked(
                            "failed-start cleanup did not prove empty/removed cgroup"
                        )
                except Exception as cleanup_error:
                    cleanup_verified = False
                    original_error = TcbBlocked(
                        "begin_run failed after a possible StartUnit side effect; "
                        "exact cleanup was not verified; lease/start intent retained "
                        "and unit quarantined: "
                        f"{type(cleanup_error).__name__}: {cleanup_error}"
                    )

            if unit_pin is not None:
                try:
                    unit_pin.close()
                except Exception as close_error:
                    cleanup_verified = False
                    original_error = TcbBlocked(
                        "begin_run observer cleanup failed; Unit.Ref release was not confirmed: "
                        f"{type(close_error).__name__}: {close_error}"
                    )
            for fd, _dev, _ino in proof_fds.values():
                try:
                    os.close(fd)
                except OSError as close_error:
                    cleanup_verified = False
                    original_error = TcbBlocked(
                        f"begin_run cgroup proof FD cleanup failed: {close_error}"
                    )
            if leaf_fd >= 0:
                try:
                    os.close(leaf_fd)
                except OSError as close_error:
                    cleanup_verified = False
                    original_error = TcbBlocked(
                        f"begin_run leaf FD cleanup failed: {close_error}"
                    )
            if root_pin is not None:
                try:
                    root_pin.close()
                except Exception as close_error:
                    cleanup_verified = False
                    original_error = TcbBlocked(
                        f"begin_run root cgroup pin cleanup failed: {close_error}"
                    )
            if parent_pin is not None:
                try:
                    parent_pin.close()
                except Exception as close_error:
                    cleanup_verified = False
                    original_error = TcbBlocked(
                        f"begin_run parent cgroup pin cleanup failed: {close_error}"
                    )
            if not cleanup_verified and not isinstance(original_error, TcbBlocked):
                original_error = TcbBlocked(
                    "begin_run did not establish a safe pre-start/no-unit or post-start cleanup result; "
                    "durable lease/start intent retained for startup quarantine"
                )
            raise original_error

    def recover_startup_orphans(self, *, timeout_seconds: float = 10.0) -> list[dict[str, str]]:
        """Adopt runs with a live signed backend owner; stop only proven orphans."""
        if type(timeout_seconds) not in (int, float) or timeout_seconds <= 0:
            raise ValueError("startup recovery timeout must be positive")
        system_slice = self.cgroup_root / "system.slice"
        slice_st = system_slice.lstat()
        if not stat.S_ISDIR(slice_st.st_mode):
            raise TcbBlocked("system.slice cgroup path is not a real directory")

        recovered: list[dict[str, str]] = []
        active_run_ids: set[str] = set()
        candidates = sorted(
            path for path in system_slice.iterdir()
            if re.fullmatch(r"frontier-run@run-[0-9a-f]{24}\.service", path.name, re.ASCII)
        )
        for root_path in candidates:
            root_lstat = root_path.lstat()
            if not stat.S_ISDIR(root_lstat.st_mode):
                raise TcbBlocked(f"refusing non-directory startup orphan: {root_path.name}")
            match = re.fullmatch(r"frontier-run@(run-[0-9a-f]{24})\.service", root_path.name, re.ASCII)
            if match is None:
                raise TcbBlocked("startup candidate unit name is not a canonical run instance")
            run_id = match.group(1)
            active_run_ids.add(run_id)
            unit_name = root_path.name
            expected_control_group = f"/system.slice/{unit_name}"
            invocation_id = self._show(unit_name, "InvocationID", check=False)
            control_group = self._show(unit_name, "ControlGroup", check=False)
            if (
                not _INVOCATION_ID_RE.fullmatch(invocation_id)
                or control_group != expected_control_group
            ):
                raise TcbBlocked(
                    f"startup unit identity is ambiguous for {unit_name}: "
                    f"InvocationID={invocation_id!r} ControlGroup={control_group!r}"
                )

            record_path = self.state_dir / f"{run_id}.enrollment.json"
            try:
                fd = os.open(
                    record_path,
                    os.O_RDONLY | getattr(os, "O_CLOEXEC", 0)
                    | getattr(os, "O_NOFOLLOW", 0),
                )
            except FileNotFoundError as exc:
                raise TcbBlocked(
                    f"startup unit {unit_name} has no enrollment record; quarantined without stop"
                ) from exc
            try:
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != self.tcb_uid
                    or stat.S_IMODE(st.st_mode) != 0o400
                    or st.st_nlink != 1
                    or st.st_size > 1024 * 1024
                ):
                    raise TcbBlocked("startup enrollment record metadata is invalid")
                raw = os.pread(fd, st.st_size, 0)
                if len(raw) != st.st_size:
                    raise TcbBlocked("startup enrollment record read was short")
            finally:
                os.close(fd)

            try:
                record = json.loads(raw.decode("utf-8", "strict"))
                identity = RunEnvelopeIdentity(**record["identity"])
                signature_data = record["signature"]
                signature = Ed25519Attestation(
                    algorithm=signature_data["algorithm"],
                    key_id=signature_data["key_id"],
                    signature_b64=signature_data["signature_b64"],
                )
                policy_manifest = record["policy_manifest"]
            except (ValueError, TypeError, KeyError, UnicodeError) as exc:
                raise TcbBlocked("startup enrollment record is malformed; quarantined") from exc
            identity.validate()
            if (
                record.get("schema") != "frontier-tcb-enrollment-v1"
                or record.get("public_key_fingerprint") != self.expected_public_key_fingerprint
                or identity.run_id != run_id
                or identity.unit_name != unit_name
                or identity.invocation_id != invocation_id
                or identity.control_group != control_group
                or identity.delegated_parent != "/system.slice"
                or not isinstance(policy_manifest, Mapping)
                or build_policy_digest(policy_manifest) != identity.policy_digest
                or policy_manifest.get("payload_binding", {}).get("payload_sha256") != identity.payload_digest
                or policy_manifest.get("backend_owner", {}).get("pid") != identity.backend_pid
                or policy_manifest.get("backend_owner", {}).get("uid") != identity.backend_uid
                or policy_manifest.get("backend_owner", {}).get("gid") != identity.backend_gid
                or policy_manifest.get("backend_owner", {}).get("process_start_time") != identity.backend_start_time
                or policy_manifest.get("backend_owner", {}).get("boot_id") != identity.backend_boot_id
                or not verify_enrollment_signature(
                    identity,
                    signature,
                    public_key=self.private_key.public_key(),
                    expected_key_id=self.key_id,
                )
            ):
                raise TcbBlocked("startup enrollment signature/policy/owner binding mismatch; quarantined")

            lease_digest, start_intent_digest = self._verify_start_intent_for_recovery(
                run_id, unit_name, record, policy_manifest
            )
            systemd_owner = record.get("systemd_owner")
            start_job_path = record.get("start_job_path")
            start_job_result = record.get("start_job_result")
            if (
                type(systemd_owner) is not str
                or re.fullmatch(r":[0-9]+\.[0-9]+", systemd_owner) is None
                or type(start_job_path) is not str
                or re.fullmatch(r"/org/freedesktop/systemd1/job/[0-9]+", start_job_path) is None
                or start_job_result != "done"
            ):
                raise TcbBlocked("startup enrollment lacks a valid correlated StartUnit event")

            root_pin = CgroupDirectoryPin.open(root_path)
            parent_pin = CgroupDirectoryPin.open(system_slice)
            leaf_fd = -1
            adopted = False
            handle = None
            try:
                if (root_pin.device, root_pin.inode) != (identity.cgroup_dev, identity.cgroup_ino):
                    raise TcbBlocked("startup unit cgroup inode differs from signed enrollment")
                if (parent_pin.device, parent_pin.inode) != (identity.parent_dev, identity.parent_ino):
                    raise TcbBlocked("startup delegated-parent inode differs from signed enrollment")
                leaf_path = root_path / "init"
                leaf_fd = os.open(
                    leaf_path,
                    os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
                    | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                )
                unit_policy = policy_manifest.get("systemd_unit_policy")
                if not isinstance(unit_policy, Mapping):
                    raise TcbBlocked("persisted policy omitted systemd unit properties")
                unit_policy = {str(k): str(v) for k, v in unit_policy.items()}
                systemd_policy_ok = all(
                    self._show(unit_name, name, check=False) == expected
                    for name, expected in unit_policy.items()
                )
                UnitPin = self._unit_pin_class()
                unit_pin = UnitPin(
                    unit_name, timeout=timeout_seconds, hold_ref=True,
                    expected_owner=systemd_owner,
                )
                proof_fds = self._pin_cgroup_proof_files(root_pin)
                handle = TcbRunHandle(
                    identity=identity, enrollment_signature=signature,
                    root_pin=root_pin, parent_pin=parent_pin, leaf_fd=leaf_fd,
                    leaf_path=leaf_path, root_path=root_path, unit_policy=unit_policy,
                    enrollment_record_path=record_path,
                    resource_policy_verified=systemd_policy_ok,
                    leaf_policy_verified=False, policy_manifest=dict(policy_manifest),
                    closure_premise_verified=self._verify_worker_dac_containment(
                        system_slice, root_path, leaf_path
                    ),
                    unit_lease_digest=lease_digest,
                    start_intent_digest=start_intent_digest,
                    systemd_owner=systemd_owner, start_job_path=start_job_path,
                    start_job_result=start_job_result, unit_pin=unit_pin,
                    cgroup_proof_fds=proof_fds,
                )
                self._runs[run_id] = handle
                prelaunch = self.verify_prelaunch_policy(handle)
                if systemd_policy_ok is not True or prelaunch.get("verified") is not True:
                    raise TcbBlocked("adopted run no longer satisfies TCB resource policy")
                if self._backend_owner_is_live(identity):
                    adopted = True
                    recovered.append({
                        "run_id": run_id,
                        "unit_name": unit_name,
                        "status": "ADOPTED_LIVE_OWNER",
                    })
                    continue

                self.stop_exact_invocation(identity, timeout_seconds)
                deadline = time.monotonic() + timeout_seconds
                removed = False
                while time.monotonic() < deadline:
                    try:
                        current = os.stat(
                            root_path.name,
                            dir_fd=parent_pin.fd,
                            follow_symlinks=False,
                        )
                        if (current.st_dev, current.st_ino) != (
                            root_pin.device, root_pin.inode
                        ):
                            raise TcbBlocked("startup orphan path was replaced during stop")
                    except FileNotFoundError:
                        removed = True
                        break
                    time.sleep(0.02)
                if not removed:
                    raise TcbBlocked(f"startup orphan cgroup remains after StopUnit: {unit_name}")
                recovered.append({
                    "run_id": run_id,
                    "unit_name": unit_name,
                    "status": "TERMINATED_ORPHANED_ENROLLED",
                })
            finally:
                if not adopted:
                    self._runs.pop(run_id, None)
                    if handle is not None:
                        if handle.leaf_fd >= 0:
                            os.close(handle.leaf_fd)
                            handle.leaf_fd = -1
                        if handle.unit_pin is not None:
                            try:
                                handle.unit_pin.close()
                            finally:
                                handle.unit_pin = None
                        self._close_cgroup_proof_files(handle)
                        handle.root_pin.close()
                        handle.parent_pin.close()
                    else:
                        if leaf_fd >= 0:
                            os.close(leaf_fd)
                        root_pin.close()
                        parent_pin.close()
        for run_id in self._verify_terminal_receipts_for_vanished_units(active_run_ids):
            recovered.append({
                "run_id": run_id,
                "unit_name": self._unit_name(run_id),
                "status": "VERIFIED_TERMINAL_RECEIPT",
            })
        return recovered

    def verify_prelaunch_policy(self, handle: TcbRunHandle) -> Mapping[str, Any]:
        """Revalidate signed systemd policy and unit-root cgroup limits.

        The delegated init subgroup is only a clone3 placement target. Resource
        controls are owned by the systemd unit root and are never written by
        the backend. This check is repeated before admission, after daemon
        recovery, and immediately before stopping the run.
        """
        if self._runs.get(handle.identity.run_id) is not handle:
            raise TcbBlocked("run handle is not owned by this TCB process")
        if not handle.root_pin.matches_current_path():
            raise TcbBlocked("unit cgroup root changed before policy verification")

        leaf_stat = os.fstat(handle.leaf_fd)
        leaf_path_stat = os.stat(handle.leaf_path, follow_symlinks=False)
        if (leaf_stat.st_dev, leaf_stat.st_ino) != (leaf_path_stat.st_dev, leaf_path_stat.st_ino):
            raise TcbBlocked("delegated cgroup leaf FD no longer matches its path")

        expected_unit_policy = handle.unit_policy
        if not isinstance(expected_unit_policy, Mapping) or not expected_unit_policy:
            raise TcbBlocked("enrolled run omitted the signed systemd unit policy")
        observed_unit_policy = {
            name: self._show(handle.identity.unit_name, name, check=False)
            for name in expected_unit_policy
        }
        unit_policy_verified = all(
            observed_unit_policy[name] == expected
            for name, expected in expected_unit_policy.items()
        )

        controls = handle.policy_manifest.get("cgroup_controllers")
        if not isinstance(controls, Mapping):
            raise TcbBlocked("policy manifest omitted cgroup controller contract")
        cpu = controls.get("cpu.max")
        if not isinstance(cpu, Mapping):
            raise TcbBlocked("policy manifest cpu.max contract is malformed")
        integer_values = (
            controls.get("memory.max"),
            controls.get("pids.max"),
            cpu.get("quota_us"),
            cpu.get("period_us"),
        )
        if any(type(value) is not int or value <= 0 for value in integer_values):
            raise TcbBlocked("policy manifest contains malformed or non-positive cgroup limits")
        if controls.get("memory.oom.group") is not True:
            raise TcbBlocked("policy manifest requires memory.oom.group")

        requested = {
            "memory.max": integer_values[0],
            "pids.max": integer_values[1],
            "cpu_quota_us": integer_values[2],
            "cpu_period_us": integer_values[3],
        }
        observed: dict[str, str] = {}
        for name in ("memory.max", "pids.max", "cpu.max", "memory.oom.group"):
            fd = os.open(
                name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=handle.root_pin.fd,
            )
            try:
                observed[name] = os.read(fd, 4096).decode("ascii", "strict").strip()
            finally:
                os.close(fd)

        try:
            memory_value = int(observed["memory.max"], 10)
            pids_value = int(observed["pids.max"], 10)
            quota_value, period_value = (int(v, 10) for v in observed["cpu.max"].split())
            controls_verified = (
                0 < memory_value <= self.limits.memory_max_bytes
                and 0 < pids_value <= self.limits.tasks_max
                and quota_value > 0
                and period_value > 0
                and quota_value * 100 <= period_value * self.limits.cpu_quota_percent
                and observed["memory.oom.group"] == "1"
                and memory_value <= requested["memory.max"]
                and pids_value <= requested["pids.max"]
                and quota_value * requested["cpu_period_us"]
                <= requested["cpu_quota_us"] * period_value
            )
        except (ValueError, TypeError):
            controls_verified = False

        # Verification is cumulative: a later good read cannot retroactively
        # certify a run after an earlier policy drift was observed.
        handle.leaf_policy_verified = controls_verified
        handle.resource_policy_verified = (
            handle.resource_policy_verified and unit_policy_verified and controls_verified
        )
        return {
            "verified": handle.resource_policy_verified,
            "systemd_unit_policy_verified": unit_policy_verified,
            "cgroup_controls_verified": controls_verified,
            "within_tcb_ceiling": controls_verified,
            "no_more_permissive_than_requested": controls_verified,
            "authority": "systemd-unit-cgroup-root",
            "expected_unit_policy": dict(expected_unit_policy),
            "observed_unit_policy": observed_unit_policy,
            "expected": {
                "memory.max_at_most": requested["memory.max"],
                "pids.max_at_most": requested["pids.max"],
                "cpu.max_at_most": (requested["cpu_quota_us"], requested["cpu_period_us"]),
                "memory.oom.group": "1",
            },
            "observed": observed,
        }

    def stop_exact_invocation(self, identity: RunEnvelopeIdentity, timeout_seconds: float) -> None:
        handle = self._runs.get(identity.run_id)
        if handle is None or handle.identity != identity:
            raise TcbBlocked("run identity is not owned by this TCB process")
        if not self._verify_enrollment_record(handle):
            raise TcbBlocked("enrollment, single-use lease or start intent could not be verified")
        self._verify_handle_intent(handle)

        live_invocation, invocation_status = self._show_invocation_observation(identity.unit_name)
        live_control_group = self._show(identity.unit_name, "ControlGroup", check=False)
        if (
            invocation_status != "PRESENT"
            or live_invocation != identity.invocation_id
            or live_control_group != identity.control_group
        ):
            raise TcbBlocked("systemd unit name was reused or InvocationID/ControlGroup changed before StopUnit")
        if not handle.root_pin.matches_current_path():
            raise TcbBlocked("pinned unit cgroup root no longer matches its enrolled path")
        if handle.unit_pin is None:
            UnitPin = self._unit_pin_class()
            handle.unit_pin = UnitPin(
                identity.unit_name, timeout=timeout_seconds + 5.0, hold_ref=True,
                expected_owner=handle.systemd_owner,
            )

        # Re-check signed policy immediately before stop. Drift makes the final
        # observation incomplete; it never authorizes an alternate unit.
        try:
            pre_stop_policy = self.verify_prelaunch_policy(handle)
            if pre_stop_policy.get("verified") is not True:
                handle.resource_policy_verified = False
        except Exception:
            handle.resource_policy_verified = False
            handle.leaf_policy_verified = False

        restart_before = self._show(identity.unit_name, "Restart", check=False)
        restarts_raw = self._show(identity.unit_name, "NRestarts", check=False)
        if restart_before != "no" or not restarts_raw.isdecimal():
            handle.resource_policy_verified = False
            raise TcbBlocked("Restart/NRestarts pre-stop state is not valid")
        handle.pre_stop_n_restarts = int(restarts_raw, 10)
        handle.oom_kill_count = self._read_oom_kill_count(handle)

        # Capture proof file identities before StopUnit and seal the durable
        # pre-stop record (file + parent-directory fsync) before the side effect.
        if not handle.cgroup_proof_fds:
            handle.cgroup_proof_fds = self._pin_cgroup_proof_files(handle.root_pin)
        self._seal_pre_stop_wal(handle)
        if not self._verify_pre_stop_wal(handle):
            raise TcbBlocked("pre-stop WAL could not be independently re-read")

        try:
            handle.job_result = handle.unit_pin.stop_and_wait(
                timeout=timeout_seconds + 5.0
            )
        except Exception as exc:
            raise TcbBlocked(
                "systemd StopUnit did not produce a correlated JobRemoved(done): "
                f"{type(exc).__name__}: {exc}"
            ) from exc
        if handle.job_result != "done":
            raise TcbBlocked("systemd StopUnit job did not complete with result=done")
        stop_job = getattr(handle.unit_pin, "last_job_removed", None)
        if not isinstance(stop_job, Mapping):
            raise TcbBlocked("StopUnit completed without retained JobRemoved identity evidence")
        stop_job_path = stop_job.get("job_path")
        stop_job_unit = stop_job.get("unit_name")
        stop_job_sender = stop_job.get("sender")
        stop_job_result = stop_job.get("result")
        if (
            type(stop_job_path) is not str
            or re.fullmatch(r"/org/freedesktop/systemd1/job/[0-9]+", stop_job_path, re.ASCII) is None
            or stop_job_unit != identity.unit_name
            or stop_job_sender != handle.systemd_owner
            or stop_job_result != "done"
        ):
            raise TcbBlocked("StopUnit JobRemoved sender/path/unit/result identity is invalid")
        handle.stop_job_path = stop_job_path
        handle.stop_job_unit = stop_job_unit
        handle.stop_job_sender = stop_job_sender
        handle.stop_manager_owner = handle.systemd_owner

        try:
            handle.post_properties = handle.unit_pin.read_properties(
                ("ActiveState", "SubState", "ControlGroup", "InvocationID",
                 "Restart", "NRestarts", "Result"),
                interfaces={
                    "InvocationID": "org.freedesktop.systemd1.Service",
                    "Restart": "org.freedesktop.systemd1.Service",
                    "NRestarts": "org.freedesktop.systemd1.Service",
                    "Result": "org.freedesktop.systemd1.Service",
                },
            )
        except Exception as exc:
            # Read failures cannot be translated into EMPTY or UNIT_GONE. The
            # Unit.Ref connection is still open and the durable WAL is retained.
            raise TcbBlocked(
                "post-stop systemd properties are unavailable while Unit.Ref is held"
            ) from exc

        post = handle.post_properties
        post_invocation = post.get("InvocationID")
        if not isinstance(post_invocation, str):
            raise TcbBlocked("post-stop InvocationID property is not a string")
        if post_invocation and post_invocation != identity.invocation_id:
            raise TcbBlocked("post-stop InvocationID mismatches enrolled invocation")
        post_control_group = post.get("ControlGroup")
        if not isinstance(post_control_group, str) or post_control_group not in (identity.control_group, ""):
            raise TcbBlocked("post-stop ControlGroup changed to a different cgroup")
        handle.post_invocation_id = post_invocation
        handle.restart_policy = str(post["Restart"])
        n_restarts_value = post.get("NRestarts")
        handle.n_restarts = (
            int(n_restarts_value)
            if isinstance(n_restarts_value, (int, str)) and str(n_restarts_value).isdecimal()
            else None
        )
        handle.unit_result = str(post["Result"])
        oom_after = self._read_oom_kill_count(handle)
        if handle.oom_kill_count is not None and oom_after is not None:
            handle.oom_kill_count = max(handle.oom_kill_count, oom_after)
        elif handle.oom_kill_count is None:
            handle.oom_kill_count = oom_after
        handle.finalizer_kill_attributed = (
            handle.oom_kill_count == 0 and handle.unit_result == "signal"
        )
        if (
            handle.restart_policy != "no"
            or handle.n_restarts != handle.pre_stop_n_restarts
        ):
            handle.resource_policy_verified = False

    def observe_after_stop(self, identity: RunEnvelopeIdentity) -> RunEnvelopeObservation:
        handle = self._runs.get(identity.run_id)
        if handle is None or handle.identity != identity:
            raise TcbBlocked("run identity is not owned by this TCB process")
        if handle.unit_pin is None or handle.job_result != "done" or handle.post_properties is None:
            raise TcbBlocked("post-stop observation requires pinned Unit, JobRemoved(done), and property snapshot")
        if not self._verify_pre_stop_wal(handle) or not self._verify_enrollment_record(handle):
            raise TcbBlocked("durable enrollment/lease/pre-stop WAL verification failed")

        root_st = os.fstat(handle.root_pin.fd)
        parent_st = os.fstat(handle.parent_pin.fd)
        identity_ok = (
            root_st.st_dev == identity.cgroup_dev
            and root_st.st_ino == identity.cgroup_ino
            and parent_st.st_dev == identity.parent_dev
            and parent_st.st_ino == identity.parent_ino
        )
        path_state = "unknown"
        try:
            path_st = os.stat(
                handle.root_path.name, dir_fd=handle.parent_pin.fd,
                follow_symlinks=False,
            )
            path_state = (
                "same_ino"
                if (path_st.st_dev, path_st.st_ino) == (identity.cgroup_dev, identity.cgroup_ino)
                else "other_ino"
            )
        except FileNotFoundError:
            path_state = "absent"
        except OSError:
            path_state = "unknown"

        fd_state, procs_empty, pids_current, children_empty = self._read_cgroup_fd_state(
            handle.root_pin.fd, handle.cgroup_proof_fds
        )
        post = handle.post_properties
        required_properties = {
            "ActiveState", "SubState", "InvocationID", "ControlGroup",
            "Restart", "NRestarts", "Result",
        }
        if not isinstance(post, Mapping) or not required_properties.issubset(post):
            missing = sorted(required_properties - set(post)) if isinstance(post, Mapping) else sorted(required_properties)
            raise TcbBlocked(
                f"post-stop systemd property snapshot is incomplete: missing={missing}"
            )
        unit_active = str(post["ActiveState"])
        unit_sub = str(post["SubState"])
        invocation_current = str(post["InvocationID"])
        invocation_read_status = ("PRESENT" if invocation_current else "EMPTY")
        control_group_current = str(post["ControlGroup"])
        restart_policy = str(post.get("Restart", ""))
        try:
            n_restarts = int(str(post["NRestarts"]), 10)
        except ValueError:
            n_restarts = None
        unit_result = str(post.get("Result", ""))
        inactive = unit_active == "inactive"
        dead = unit_sub == "dead"
        removed = path_state == "absent"
        enrollment_verified = self._verify_enrollment_record(handle)
        lease_verified = self._verify_handle_intent(handle)
        wal_verified = self._verify_pre_stop_wal(handle)
        unit_loaded_before_release = True
        direct_empty = all((
            fd_state == "empty", procs_empty is True, pids_current == 0,
            children_empty is True, path_state in ("same_ino", "absent"),
            identity_ok is True, inactive is True, dead is True,
            control_group_current in (identity.control_group, ""),
            invocation_read_status in ("PRESENT", "EMPTY"),
            invocation_current in (identity.invocation_id, ""),
            restart_policy == "no",
            n_restarts == handle.pre_stop_n_restarts,
            bool(unit_result), handle.job_result == "done",
            lease_verified is True, wal_verified is True, enrollment_verified is True,
        ))

        termination_mode = "DIRECT" if direct_empty else ""
        unit_loaded = unit_loaded_before_release
        unit_gc_verified = False
        if not direct_empty and all((
            fd_state == "dead", removed is True, identity_ok is True,
            inactive is True, dead is True,
            invocation_read_status in ("PRESENT", "EMPTY"),
            invocation_current in (identity.invocation_id, ""),
            control_group_current in (identity.control_group, ""),
            restart_policy == "no",
            n_restarts == handle.pre_stop_n_restarts, bool(unit_result),
            handle.job_result == "done", lease_verified is True,
            wal_verified is True, enrollment_verified is True,
        )):
            # Unit.Ref held the object for the property snapshot. Release it only
            # after all pre-release identity data is captured, then require an
            # explicit NoSuchUnit from a fresh connection as the GC proof.
            handle.unit_pin.close()
            handle.unit_pin = None
            UnitPin = self._unit_pin_class()
            try:
                unit_gc_verified = UnitPin.is_loaded(
                    identity.unit_name,
                    expected_owner=handle.systemd_owner,
                    timeout=2.0,
                ) is False
            except Exception:
                unit_gc_verified = False
            if unit_gc_verified:
                termination_mode = "VERIFIED_GC"
                unit_loaded = False
                invocation_current = ""
                invocation_read_status = "UNIT_GONE"
                control_group_current = ""

        direct_closure = termination_mode == "DIRECT" and direct_empty
        gc_closure = (
            termination_mode == "VERIFIED_GC" and unit_gc_verified is True
            and fd_state == "dead" and path_state == "absent"
            and identity_ok is True and removed is True
            and handle.job_result == "done" and lease_verified is True
            and wal_verified is True and enrollment_verified is True
        )
        closure_readback = direct_closure or gc_closure
        resource_policy_verified = handle.resource_policy_verified
        dac_containment_verified = (
            handle.closure_premise_verified is True
            and identity_ok is True
            and (
                path_state == "absent"
                or self._verify_worker_dac_containment(
                    handle.parent_pin.path, handle.root_path, handle.leaf_path
                )
            )
        )
        confinement_policy_preserved = all((
            resource_policy_verified is True,
            handle.leaf_policy_verified is True,
            enrollment_verified is True,
            lease_verified is True, wal_verified is True,
            identity_ok is True, closure_readback is True,
            inactive is True, dead is True,
            restart_policy == "no",
            n_restarts == handle.pre_stop_n_restarts, bool(unit_result),
            dac_containment_verified is True,
        ))
        populated = False if direct_closure else None if gc_closure else True if fd_state == "populated" else None
        process_empty = closure_readback

        observation = RunEnvelopeObservation(
            unit_name=identity.unit_name, invocation_id=identity.invocation_id,
            control_group=identity.control_group, cgroup_dev=identity.cgroup_dev,
            cgroup_ino=identity.cgroup_ino, cgroup_type=identity.cgroup_type,
            delegated_parent=identity.delegated_parent, parent_dev=identity.parent_dev,
            parent_ino=identity.parent_ino, policy_digest=identity.policy_digest,
            enrollment_record_digest=identity.enrollment_record_digest,
            cgroup_dirfd_pinned=True, enrollment_record_verified=enrollment_verified,
            tcb_authority_present=self.tcb_authority_present,
            active_state="inactive" if inactive else unit_active,
            sub_state="dead" if dead else unit_sub, populated=populated,
            process_enumeration_complete=process_empty, process_set_empty=process_empty,
            resource_policy_verified=resource_policy_verified,
            confinement_policy_preserved=confinement_policy_preserved,
            observer_authoritative=self.tcb_authority_present,
            dac_containment_verified=dac_containment_verified,
            invocation_id_current=invocation_current,
            invocation_id_read_status=invocation_read_status,
            restart_policy=restart_policy, n_restarts=n_restarts,
            unit_result=unit_result, oom_kill_count=handle.oom_kill_count,
            finalizer_kill_attributed=handle.finalizer_kill_attributed,
            subtree_kill_requested=True, cgroup_root_removed=removed,
            cgroup_root_identity_verified=identity_ok,
            subtree_removal_evidence_verified=closure_readback,
            control_group_current=control_group_current,
            systemd_job_result=handle.job_result,
            systemd_job_path=handle.stop_job_path,
            systemd_job_unit=handle.stop_job_unit,
            systemd_job_sender=handle.stop_job_sender,
            systemd_manager_owner=handle.stop_manager_owner,
            cgroup_fd_state=fd_state,
            cgroup_path_state=path_state, cgroup_procs_empty=procs_empty,
            pids_current=pids_current, cgroup_children_empty=children_empty,
            unit_loaded=unit_loaded, unit_name_single_use=lease_verified,
            pre_stop_wal_sealed=wal_verified, unit_gc_verified=unit_gc_verified,
            termination_mode=termination_mode,
            unit_lease_sha256=handle.unit_lease_digest,
            pre_stop_wal_sha256=handle.pre_stop_wal_digest,
        )
        if handle.unit_pin is not None:
            handle.unit_pin.close()
            handle.unit_pin = None
        return observation

    def attest_after_stop(
        self, identity: RunEnvelopeIdentity, observation: RunEnvelopeObservation
    ) -> RunEnvelopeAttestationBundle:
        handle = self._runs.get(identity.run_id)
        if handle is None or handle.identity != identity:
            raise TcbBlocked("cannot attest an identity not enrolled by this TCB")
        enrollment = handle.enrollment_signature
        observation_signature = create_observation_signature(
            identity,
            observation,
            private_key=self.private_key,
            key_id=self.key_id,
        )
        verdict = evaluate_run_envelope(
            identity,
            observation,
            enrollment_signature=enrollment,
            observation_signature=observation_signature,
            attestation_public_key=self.public_key_raw,
            expected_key_id=self.key_id,
            expected_public_key_fingerprint=self.expected_public_key_fingerprint,
        )
        if verdict.status == "VERIFIED" and verdict.code == "RUN_ENVELOPE_CLOSED":
            receipt = self._build_terminal_receipt_record(
                handle, observation, enrollment, observation_signature
            )
            filename = f"{identity.run_id}.terminal.json"
            try:
                self._create_immutable_state_record(filename, receipt)
            except FileExistsError:
                existing, _digest = self._read_immutable_state_record(filename)
                if existing != receipt:
                    raise TcbBlocked(
                        "existing terminal receipt does not match this verified observation"
                    )
        return RunEnvelopeAttestationBundle(
            enrollment_signature=enrollment,
            observation_signature=observation_signature,
            public_key=self.public_key_raw,
            key_id=self.key_id,
        )

    def finalize(self, handle: TcbRunHandle, *, expected_public_key_fingerprint: str):
        from sandbox.run_envelope import finalize_run_envelope
        return finalize_run_envelope(
            self,
            handle.identity,
            expected_public_key_fingerprint=expected_public_key_fingerprint,
        )

    def close_run(self, handle: TcbRunHandle) -> None:
        errors: list[BaseException] = []
        if handle.unit_pin is not None:
            try:
                handle.unit_pin.close()
            except BaseException as exc:
                errors.append(exc)
            finally:
                handle.unit_pin = None
        self._close_cgroup_proof_files(handle)
        if handle.leaf_fd >= 0:
            try:
                os.close(handle.leaf_fd)
            except OSError as exc:
                errors.append(exc)
            handle.leaf_fd = -1
        try:
            handle.root_pin.close()
        except BaseException as exc:
            errors.append(exc)
        try:
            handle.parent_pin.close()
        except BaseException as exc:
            errors.append(exc)
        self._runs.pop(handle.identity.run_id, None)
        if errors:
            raise TcbBlocked("one or more TCB run resources failed to close") from errors[0]

    def close(self) -> None:
        """Close daemon-local descriptors without terminating enrolled runs.

        A TCB daemon restart must not be interpreted as worker cancellation.
        Durable signed enrollment records and systemd-owned units survive this
        process; the next daemon instance authenticates each owner and adopts
        live runs or stops only owners proven dead.
        """
        for handle in list(self._runs.values()):
            self.close_run(handle)
        for name in ("launcher_fd", "private_key_fd"):
            fd = getattr(self, name, -1)
            if type(fd) is int and fd >= 0:
                os.close(fd)
                setattr(self, name, -1)
