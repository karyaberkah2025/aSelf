"""Adversarially conservative StopUnit execution and recovery coordinator."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass
from typing import Callable, Mapping

from sandbox.tcb_state_wal import JournalIntegrityError, StopRecoveryJournal

_JOB_PATH_RE = re.compile(r"/org/freedesktop/systemd1/job/([1-9][0-9]*)\Z", re.ASCII)
_SERVICE_IFACE = "org.freedesktop.systemd1.Service"


class StopRecoveryBlocked(RuntimeError):
    """Stop outcome or cleanup cannot be proven for the enrolled invocation."""


@dataclass(frozen=True)
class StopRecoveryResult:
    mode: str
    job_result: str
    post_properties: Mapping[str, object]
    cgroup_snapshot: Mapping[str, object]
    wal_sequence: int
    wal_digest: str
    unit_pin: object | None


class StopRecoveryCoordinator:
    """Execute or resume one exact StopUnit under a durable anchored WAL.

    cgroup_reader must read already-pinned cgroup-v2 proof FDs and return:
      state = empty | dead | populated | unknown
      populated = 0 | 1 | None
      procs_empty = bool | None
      pids_current = int | None
      root_dev/root_ino and parent_dev/parent_ino = pinned identities

    path_reader returns same, absent, other, or unknown, relative to a pinned
    delegated-parent FD. Callers must not infer absence from permission errors.
    """

    _PROPERTY_NAMES = (
        "InvocationID", "ControlGroup", "ActiveState", "SubState",
        "Restart", "NRestarts", "Result",
    )

    def __init__(
        self,
        *,
        identity: object,
        journal: StopRecoveryJournal,
        unit_pin_factory: Callable[..., object],
        cgroup_reader: Callable[[], Mapping[str, object]],
        path_reader: Callable[[], str],
        unit_is_loaded: Callable[[str], bool],
        pre_stop_provenance: Mapping[str, object],
        timeout_seconds: float,
        sleep: Callable[[float], None] = time.sleep,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if type(timeout_seconds) not in (int, float) or timeout_seconds <= 0:
            raise ValueError("Stop recovery timeout must be positive and finite")
        if not float(timeout_seconds) < float("inf"):
            raise ValueError("Stop recovery timeout must be finite")
        self.identity = identity
        self.journal = journal
        self.unit_pin_factory = unit_pin_factory
        self.cgroup_reader = cgroup_reader
        self.path_reader = path_reader
        self.unit_is_loaded = unit_is_loaded
        self.provenance = dict(pre_stop_provenance)
        self.timeout_seconds = float(timeout_seconds)
        self.sleep = sleep
        self.clock = clock

    @staticmethod
    def _restart_count(value: object) -> int | None:
        if type(value) is int and value >= 0:
            return value
        if type(value) is str and value.isdecimal():
            return int(value, 10)
        return None

    def _read_properties(self, pin: object) -> dict[str, object]:
        properties = pin.read_properties(
            self._PROPERTY_NAMES,
            interfaces={
                "InvocationID": _SERVICE_IFACE,
                "Restart": _SERVICE_IFACE,
                "NRestarts": _SERVICE_IFACE,
                "Result": _SERVICE_IFACE,
            },
        )
        if not isinstance(properties, Mapping):
            raise StopRecoveryBlocked("pinned systemd property read returned an invalid mapping")
        return dict(properties)

    def _identity_body(self, n_restarts: int) -> dict[str, object]:
        identity = self.identity
        body = {
            "run_id": identity.run_id,
            "unit_name": identity.unit_name,
            "invocation_id": identity.invocation_id,
            "control_group": identity.control_group,
            "cgroup_dev": identity.cgroup_dev,
            "cgroup_ino": identity.cgroup_ino,
            "parent_path": identity.delegated_parent,
            "parent_dev": identity.parent_dev,
            "parent_ino": identity.parent_ino,
            "policy_digest": identity.policy_digest,
            "payload_digest": identity.payload_digest,
            "enrollment_record_digest": identity.enrollment_record_digest,
            "n_restarts": n_restarts,
        }
        body.update(self.provenance)
        return body

    def _journal_state(self, pre_properties: Mapping[str, object]):
        head, entries = self.journal.verify()
        if not entries or entries[0].event != "RUN_START_INTENT":
            raise StopRecoveryBlocked("anchored RUN_START_INTENT is missing")
        expected_start = self.provenance.get("run_start_intent")
        if not isinstance(expected_start, Mapping) or dict(entries[0].body) != dict(expected_start):
            raise StopRecoveryBlocked("WAL RUN_START_INTENT does not match the durable start-intent record")

        stop_entries = entries[1:]
        if not stop_entries:
            n_restarts = self._restart_count(pre_properties.get("NRestarts"))
            if n_restarts is None:
                raise StopRecoveryBlocked("pre-stop NRestarts snapshot is unavailable")
            body = self._identity_body(n_restarts)
            head = self.journal.append("STOP_INTENT", body)
            head, entries = self.journal.verify()
            return head, entries, n_restarts

        first = stop_entries[0]
        if first.event != "STOP_INTENT":
            raise StopRecoveryBlocked("WAL does not transition from RUN_START_INTENT to STOP_INTENT")
        recorded = dict(first.body)
        n_restarts = self._restart_count(recorded.get("n_restarts"))
        if n_restarts is None:
            raise StopRecoveryBlocked("WAL pre-stop NRestarts is malformed")
        if recorded != self._identity_body(n_restarts):
            raise StopRecoveryBlocked("WAL STOP_INTENT does not bind the current enrolled identity")
        current_n_restarts = self._restart_count(pre_properties.get("NRestarts"))
        if current_n_restarts != n_restarts and not any(
            item.event == "STOP_JOB_DONE" for item in stop_entries
        ):
            raise StopRecoveryBlocked("NRestarts changed after STOP_INTENT; refusing retry")
        return head, entries, n_restarts

    def _validate_job_done(self, pin: object) -> dict[str, str]:
        event = getattr(pin, "last_job_removed", None)
        path = getattr(pin, "last_job_path", None)
        owner = getattr(pin, "systemd_owner", None)
        if not isinstance(event, Mapping):
            raise StopRecoveryBlocked("pinned UnitPin omitted the correlated JobRemoved event")
        sender = event.get("sender")
        job_path = event.get("job_path")
        unit_name = event.get("unit_name")
        result = event.get("result")
        if (
            type(sender) is not str or sender != owner or not sender.startswith(":")
            or type(job_path) is not str or _JOB_PATH_RE.fullmatch(job_path) is None
            or job_path != path
            or unit_name != self.identity.unit_name
            or result != "done"
        ):
            raise StopRecoveryBlocked("StopUnit JobRemoved does not match pinned owner/job/unit/result")
        return {
            "sender": sender,
            "job_path": job_path,
            "unit_name": unit_name,
            "result": result,
        }

    def _post_properties_are_stable(
        self, properties: Mapping[str, object], n_restarts: int
    ) -> bool:
        identity = self.identity
        invocation = properties.get("InvocationID")
        control_group = properties.get("ControlGroup")
        return all((
            invocation in (identity.invocation_id, ""),
            control_group in (identity.control_group, ""),
            properties.get("ActiveState") == "inactive",
            properties.get("SubState") == "dead",
            properties.get("Restart") == "no",
            self._restart_count(properties.get("NRestarts")) == n_restarts,
            type(properties.get("Result")) is str and bool(properties.get("Result")),
        ))

    def execute(self) -> StopRecoveryResult:
        pin = None
        head, entries = self.journal.verify()
        had_prior_wal = any(entry.event in {
            "STOP_INTENT", "STOP_RETRY_INTENT", "STOP_JOB_FAILED",
            "STOP_JOB_DONE", "CLEANUP_VERIFIED", "UNIT_GC_VERIFIED",
        } for entry in entries)
        has_done = any(entry.event == "STOP_JOB_DONE" for entry in entries)
        try:
            pin = self.unit_pin_factory(
                self.identity.unit_name, timeout=self.timeout_seconds + 5.0
            )
            before = self._read_properties(pin)
            if not has_done and (
                before.get("InvocationID") != self.identity.invocation_id
                or before.get("ControlGroup") != self.identity.control_group
            ):
                raise StopRecoveryBlocked("pre-stop pinned InvocationID/ControlGroup mismatch")
            if has_done and (
                before.get("InvocationID") not in (self.identity.invocation_id, "")
                or before.get("ControlGroup") not in (self.identity.control_group, "")
            ):
                raise StopRecoveryBlocked("recovered pinned InvocationID/ControlGroup mismatch")
            head, entries, n_restarts = self._journal_state(before)

            if not has_done:
                if had_prior_wal:
                    head = self.journal.append(
                        "STOP_RETRY_INTENT",
                        {"attempt_after_sequence": head.sequence, "reason": "recovery_or_retry"},
                    )
                try:
                    result = pin.stop_and_wait(timeout=self.timeout_seconds + 5.0)
                    if result != "done":
                        raise StopRecoveryBlocked(f"StopUnit result was not done: {result!r}")
                    job = self._validate_job_done(pin)
                except Exception as exc:
                    try:
                        self.journal.append(
                            "STOP_JOB_FAILED",
                            {"error_type": type(exc).__name__, "error": str(exc)[:512]},
                        )
                    except JournalIntegrityError as wal_exc:
                        raise StopRecoveryBlocked(
                            "StopUnit failed and WAL failure could not be anchored"
                        ) from wal_exc
                    raise StopRecoveryBlocked(
                        "StopUnit completion was not positively observed"
                    ) from exc
                head = self.journal.append("STOP_JOB_DONE", job)
                head, entries = self.journal.verify()
            else:
                job_entries = [entry for entry in entries if entry.event == "STOP_JOB_DONE"]
                if not job_entries or job_entries[-1].body.get("result") != "done":
                    raise StopRecoveryBlocked("anchored StopUnit completion event is malformed")
                job = dict(job_entries[-1].body)

            after = self._read_properties(pin)
            if not self._post_properties_are_stable(after, n_restarts):
                raise StopRecoveryBlocked(
                    "post-stop unit identity/state/restart counters are incomplete"
                )

            deadline = self.clock() + self.timeout_seconds
            snapshot: Mapping[str, object] = {}
            while True:
                snapshot = dict(self.cgroup_reader())
                path_state = self.path_reader()
                identity_ok = all((
                    snapshot.get("root_dev") == self.identity.cgroup_dev,
                    snapshot.get("root_ino") == self.identity.cgroup_ino,
                    snapshot.get("parent_dev") == self.identity.parent_dev,
                    snapshot.get("parent_ino") == self.identity.parent_ino,
                ))
                if not identity_ok or path_state in {"other", "unknown"}:
                    raise StopRecoveryBlocked(
                        "pinned cgroup or delegated-parent identity changed"
                    )
                direct_empty = all((
                    snapshot.get("state") == "empty",
                    snapshot.get("populated") == 0,
                    snapshot.get("procs_empty") is True,
                    snapshot.get("pids_current") == 0,
                    path_state in {"same", "absent"},
                ))
                dead_gc_candidate = all((
                    snapshot.get("state") == "dead",
                    path_state == "absent",
                ))
                if direct_empty:
                    if entries[-1].event not in {"CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"}:
                        head = self.journal.append(
                            "CLEANUP_VERIFIED",
                            {
                                "mode": "DIRECT",
                                "cgroup_state": "empty",
                                "path_state": path_state,
                                "root_dev": self.identity.cgroup_dev,
                                "root_ino": self.identity.cgroup_ino,
                                "job_path": job["job_path"],
                            },
                        )
                    return StopRecoveryResult(
                        "DIRECT", "done", after, snapshot,
                        head.sequence, head.digest, pin,
                    )
                if dead_gc_candidate:
                    pin.close()
                    pin = None
                    try:
                        loaded = self.unit_is_loaded(self.identity.unit_name)
                    except Exception as exc:
                        raise StopRecoveryBlocked(
                            "fresh NoSuchUnit observation is unavailable"
                        ) from exc
                    if loaded is not False:
                        raise StopRecoveryBlocked(
                            "systemd Unit was not proven garbage-collected"
                        )
                    if entries[-1].event not in {"CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"}:
                        head = self.journal.append(
                            "CLEANUP_VERIFIED",
                            {
                                "mode": "VERIFIED_GC",
                                "cgroup_state": "dead",
                                "path_state": "absent",
                                "root_dev": self.identity.cgroup_dev,
                                "root_ino": self.identity.cgroup_ino,
                                "job_path": job["job_path"],
                            },
                        )
                        head, entries = self.journal.verify()
                    if entries[-1].event != "UNIT_GC_VERIFIED":
                        head = self.journal.append(
                            "UNIT_GC_VERIFIED",
                            {"unit_name": self.identity.unit_name, "nosuchunit": True},
                        )
                    return StopRecoveryResult(
                        "VERIFIED_GC", "done", after, snapshot,
                        head.sequence, head.digest, None,
                    )
                if self.clock() >= deadline:
                    raise StopRecoveryBlocked("cgroup termination/cleanup proof timed out")
                self.sleep(0.05)
        except JournalIntegrityError as exc:
            raise StopRecoveryBlocked(
                "WAL verification/anchor failed; run is quarantined"
            ) from exc
        except Exception:
            # The caller owns this UnitPin. A timeout or lost method response
            # does not prove that StopUnit failed, so do not discard the held
            # reference or erase the caller's ability to retry/reconcile.
            raise
