"""Crash-consistent, externally anchored journal for TCB stop recovery.

Journal files are immutable and hash chained. The chain head MUST be anchored
by an independent monotonic authority (for example a root-owned broker or
TPM-backed counter). A head file stored beside the WAL is not sufficient:
it can be rolled back or deleted together with the WAL.

This module intentionally defines only the anchor protocol, not a production
anchor implementation. A missing or unavailable anchor is a hard failure.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import stat
from dataclasses import dataclass
from typing import Any, Mapping, Protocol

_RUN_ID_RE = re.compile(r"run-[0-9a-f]{24}\Z", re.ASCII)
_WAL_NAME_RE = re.compile(
    r"(?P<run>run-[0-9a-f]{24})\.stop-wal\.(?P<seq>[0-9]{8})\.json\Z",
    re.ASCII,
)
_SHA256_RE = re.compile(r"[0-9a-f]{64}\Z", re.ASCII)
_ZERO_SHA256 = "0" * 64
_SCHEMA = "frontier-tcb-stop-wal-v1"
_MAX_RECORD_BYTES = 32768


class JournalIntegrityError(RuntimeError):
    """The stop journal or its independent anchor cannot be trusted."""


@dataclass(frozen=True)
class JournalHead:
    sequence: int = 0
    digest: str = _ZERO_SHA256

    def validate(self) -> None:
        if type(self.sequence) is not int or self.sequence < 0:
            raise JournalIntegrityError("external WAL anchor sequence is invalid")
        if type(self.digest) is not str or _SHA256_RE.fullmatch(self.digest) is None:
            raise JournalIntegrityError("external WAL anchor digest is invalid")
        if self.sequence == 0 and self.digest != _ZERO_SHA256:
            raise JournalIntegrityError("empty WAL anchor must use the zero digest")


class MonotonicAnchor(Protocol):
    """Independent compare-and-swap anchor; implementations must be durable."""

    def read_head(self, run_id: str) -> JournalHead: ...

    def compare_and_swap(
        self, run_id: str, expected: JournalHead, replacement: JournalHead
    ) -> bool: ...


@dataclass(frozen=True)
class JournalEntry:
    sequence: int
    event: str
    previous_digest: str
    digest: str
    body: Mapping[str, Any]


class StopRecoveryJournal:
    """Immutable per-run WAL whose visible head is pinned outside state_dir."""

    _ALLOWED_NEXT = {
        None: {"RUN_START_INTENT"},
        "RUN_START_INTENT": {"START_JOB_DONE"},
        "START_JOB_DONE": {"STOP_INTENT"},
        "STOP_INTENT": {"STOP_RETRY_INTENT", "STOP_JOB_DONE", "STOP_JOB_FAILED"},
        "STOP_RETRY_INTENT": {"STOP_RETRY_INTENT", "STOP_JOB_DONE", "STOP_JOB_FAILED"},
        "STOP_JOB_FAILED": {"STOP_RETRY_INTENT"},
        "STOP_JOB_DONE": {"POST_STOP_PROPERTIES"},
        "POST_STOP_PROPERTIES": {"CLEANUP_VERIFIED"},
        "CLEANUP_VERIFIED": {"UNIT_GC_VERIFIED"},
        "UNIT_GC_VERIFIED": set(),
    }

    def __init__(
        self,
        state_dir: str | os.PathLike[str],
        run_id: str,
        *,
        uid: int,
        gid: int,
        anchor: MonotonicAnchor | None,
    ) -> None:
        if type(run_id) is not str or _RUN_ID_RE.fullmatch(run_id) is None:
            raise ValueError("run_id must be run- followed by 24 lowercase hex characters")
        if type(uid) is not int or uid < 0 or type(gid) is not int or gid < 0:
            raise ValueError("journal owner UID/GID must be non-negative exact integers")
        if anchor is None:
            raise JournalIntegrityError(
                "independent monotonic WAL anchor is not configured; recovery is blocked"
            )
        self.state_dir = os.fspath(state_dir)
        self.run_id = run_id
        self.uid = uid
        self.gid = gid
        self.anchor = anchor

    @staticmethod
    def canonical_bytes(value: Mapping[str, Any]) -> bytes:
        try:
            return json.dumps(
                dict(value), sort_keys=True, separators=(",", ":"),
                ensure_ascii=False, allow_nan=False,
            ).encode("utf-8", "strict")
        except (TypeError, ValueError, UnicodeError) as exc:
            raise JournalIntegrityError("WAL record is not canonical JSON data") from exc

    def _open_directory(self) -> int:
        flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
        flags |= getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(self.state_dir, flags)
        except OSError as exc:
            raise JournalIntegrityError("cannot open trusted TCB state directory") from exc
        st = os.fstat(fd)
        if (
            not stat.S_ISDIR(st.st_mode)
            or st.st_uid != self.uid
            or st.st_gid != self.gid
            or stat.S_IMODE(st.st_mode) != 0o700
        ):
            os.close(fd)
            raise JournalIntegrityError("TCB state directory owner or mode is not trusted")
        return fd

    def _name(self, sequence: int) -> str:
        if type(sequence) is not int or not 1 <= sequence <= 99_999_999:
            raise JournalIntegrityError("WAL sequence is outside the supported range")
        return f"{self.run_id}.stop-wal.{sequence:08d}.json"

    def _read_entry(self, dir_fd: int, sequence: int) -> JournalEntry:
        name = self._name(sequence)
        try:
            fd = os.open(
                name,
                os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                dir_fd=dir_fd,
            )
        except OSError as exc:
            raise JournalIntegrityError(f"WAL record {sequence} is missing or unreadable") from exc
        try:
            st = os.fstat(fd)
            if (
                not stat.S_ISREG(st.st_mode)
                or st.st_uid != self.uid
                or st.st_gid != self.gid
                or stat.S_IMODE(st.st_mode) != 0o600
                or st.st_nlink != 1
                or st.st_size <= 0
                or st.st_size > _MAX_RECORD_BYTES
            ):
                raise JournalIntegrityError(f"WAL record {sequence} metadata is not trusted")
            raw = os.pread(fd, st.st_size, 0)
            if len(raw) != st.st_size:
                raise JournalIntegrityError(f"WAL record {sequence} was truncated during read")
        finally:
            os.close(fd)

        try:
            envelope = json.loads(raw.decode("utf-8", "strict"))
            if type(envelope) is not dict or set(envelope) != {"record", "record_sha256"}:
                raise ValueError("invalid envelope fields")
            record = envelope["record"]
            digest = envelope["record_sha256"]
            if type(record) is not dict or type(digest) is not str:
                raise ValueError("invalid envelope types")
            actual = hashlib.sha256(self.canonical_bytes(record)).hexdigest()
            if not hmac.compare_digest(actual, digest):
                raise ValueError("record digest mismatch")
            if set(record) != {
                "schema", "run_id", "sequence", "event", "prev_sha256", "body"
            }:
                raise ValueError("invalid record fields")
            if record["schema"] != _SCHEMA or record["run_id"] != self.run_id:
                raise ValueError("schema or run ID mismatch")
            if type(record["sequence"]) is not int or record["sequence"] != sequence:
                raise ValueError("sequence mismatch")
            if type(record["event"]) is not str or not record["event"]:
                raise ValueError("event is invalid")
            if type(record["prev_sha256"]) is not str or _SHA256_RE.fullmatch(record["prev_sha256"]) is None:
                raise ValueError("previous digest is invalid")
            if type(record["body"]) is not dict:
                raise ValueError("body is invalid")
            if sequence == 1:
                body = record["body"]
                if (
                    record["event"] != "RUN_START_INTENT"
                    or body.get("schema") != "frontier-tcb-run-start-intent-v1"
                    or body.get("run_id") != self.run_id
                    or body.get("unit_name") != f"frontier-run@{self.run_id}.service"
                    or type(body.get("start_intent_sha256")) is not str
                    or _SHA256_RE.fullmatch(body["start_intent_sha256"]) is None
                    or type(body.get("controller_nonce")) is not str
                    or _SHA256_RE.fullmatch(body["controller_nonce"]) is None
                ):
                    raise ValueError("first record is not a complete canonical RUN_START_INTENT")
            if record["event"] == "START_JOB_DONE":
                body = record["body"]
                if (
                    set(body) != {"sender", "job_path", "unit_name", "result"}
                    or type(body.get("sender")) is not str
                    or re.fullmatch(r":[0-9]+\.[0-9]+", body["sender"]) is None
                    or type(body.get("job_path")) is not str
                    or re.fullmatch(r"/org/freedesktop/systemd1/job/[1-9][0-9]*", body["job_path"]) is None
                    or body.get("unit_name") != f"frontier-run@{self.run_id}.service"
                    or body.get("result") != "done"
                ):
                    raise ValueError("START_JOB_DONE is not bound to canonical systemd job evidence")
            return JournalEntry(
                sequence=sequence,
                event=record["event"],
                previous_digest=record["prev_sha256"],
                digest=digest,
                body=record["body"],
            )
        except (UnicodeError, ValueError, TypeError, KeyError, JournalIntegrityError) as exc:
            raise JournalIntegrityError(f"WAL record {sequence} is malformed or tampered") from exc

    def _read_anchor(self) -> JournalHead:
        try:
            head = self.anchor.read_head(self.run_id)
        except Exception as exc:
            raise JournalIntegrityError("independent WAL anchor is unavailable") from exc
        if not isinstance(head, JournalHead):
            raise JournalIntegrityError("independent WAL anchor returned an invalid head")
        head.validate()
        return head

    def verify(self) -> tuple[JournalHead, tuple[JournalEntry, ...]]:
        """Verify every record, sequence link, anchor head, and absence of loose tails."""
        head = self._read_anchor()
        if head.sequence > 99_999_999:
            raise JournalIntegrityError("WAL anchor sequence exceeds supported range")
        dir_fd = self._open_directory()
        try:
            entries: list[JournalEntry] = []
            previous = _ZERO_SHA256
            for sequence in range(1, head.sequence + 1):
                entry = self._read_entry(dir_fd, sequence)
                if entry.previous_digest != previous:
                    raise JournalIntegrityError(f"WAL hash chain breaks at sequence {sequence}")
                previous = entry.digest
                allowed = self._ALLOWED_NEXT.get(entries[-1].event, set()) if entries else self._ALLOWED_NEXT[None]
                if entry.event not in allowed:
                    prior = entries[-1].event if entries else None
                    raise JournalIntegrityError(
                        f"illegal WAL transition {prior!r} -> {entry.event!r}"
                    )
                entries.append(entry)

            if previous != head.digest:
                raise JournalIntegrityError("WAL records do not match the external monotonic head")

            prefix = f"{self.run_id}.stop-wal."
            for name in os.listdir(dir_fd):
                if name.startswith(prefix):
                    match = _WAL_NAME_RE.fullmatch(name)
                    if match is None or match.group("run") != self.run_id:
                        raise JournalIntegrityError("WAL directory contains a malformed record name")
                    if int(match.group("seq"), 10) > head.sequence:
                        raise JournalIntegrityError("WAL contains an unanchored tail record")
            return head, tuple(entries)
        finally:
            os.close(dir_fd)

    def append(self, event: str, body: Mapping[str, Any]) -> JournalHead:
        """Persist one immutable event, then advance the independent anchor by CAS."""
        if type(event) is not str or not event:
            raise ValueError("WAL event must be a non-empty string")
        if not isinstance(body, Mapping):
            raise ValueError("WAL body must be a mapping")
        if event == "RUN_START_INTENT" and (
            body.get("schema") != "frontier-tcb-run-start-intent-v1"
            or body.get("run_id") != self.run_id
            or body.get("unit_name") != f"frontier-run@{self.run_id}.service"
            or type(body.get("start_intent_sha256")) is not str
            or _SHA256_RE.fullmatch(body["start_intent_sha256"]) is None
            or type(body.get("controller_nonce")) is not str
            or _SHA256_RE.fullmatch(body["controller_nonce"]) is None
        ):
            raise JournalIntegrityError("RUN_START_INTENT body is incomplete or non-canonical")
        if event == "START_JOB_DONE" and (
            set(body) != {"sender", "job_path", "unit_name", "result"}
            or type(body.get("sender")) is not str
            or re.fullmatch(r":[0-9]+\.[0-9]+", body["sender"]) is None
            or type(body.get("job_path")) is not str
            or re.fullmatch(r"/org/freedesktop/systemd1/job/[1-9][0-9]*", body["job_path"]) is None
            or body.get("unit_name") != f"frontier-run@{self.run_id}.service"
            or body.get("result") != "done"
        ):
            raise JournalIntegrityError("START_JOB_DONE is not bound to canonical systemd job evidence")
        head, entries = self.verify()
        previous_event = entries[-1].event if entries else None
        if event not in self._ALLOWED_NEXT.get(previous_event, set()):
            raise JournalIntegrityError(
                f"illegal WAL transition {previous_event!r} -> {event!r}"
            )
        sequence = head.sequence + 1
        record = {
            "schema": _SCHEMA,
            "run_id": self.run_id,
            "sequence": sequence,
            "event": event,
            "prev_sha256": head.digest,
            "body": dict(body),
        }
        record_digest = hashlib.sha256(self.canonical_bytes(record)).hexdigest()
        envelope = self.canonical_bytes({"record": record, "record_sha256": record_digest})
        if not envelope or len(envelope) > _MAX_RECORD_BYTES:
            raise JournalIntegrityError("WAL record size is invalid")
        dir_fd = self._open_directory()
        try:
            try:
                fd = os.open(
                    self._name(sequence),
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL
                    | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
                    0o600,
                    dir_fd=dir_fd,
                )
            except FileExistsError as exc:
                raise JournalIntegrityError("WAL sequence already exists; possible replay or race") from exc
            try:
                os.fchmod(fd, 0o600)
                offset = 0
                while offset < len(envelope):
                    count = os.write(fd, envelope[offset:])
                    if count <= 0:
                        raise OSError("short write while persisting WAL record")
                    offset += count
                os.fsync(fd)
                st = os.fstat(fd)
                if (
                    not stat.S_ISREG(st.st_mode)
                    or st.st_uid != self.uid
                    or st.st_gid != self.gid
                    or stat.S_IMODE(st.st_mode) != 0o600
                    or st.st_nlink != 1
                ):
                    raise JournalIntegrityError("new WAL record metadata is not trusted")
            finally:
                os.close(fd)
            os.fsync(dir_fd)
        except OSError as exc:
            raise JournalIntegrityError("could not durably persist WAL record") from exc
        finally:
            os.close(dir_fd)

        replacement = JournalHead(sequence, record_digest)
        try:
            advanced = self.anchor.compare_and_swap(self.run_id, head, replacement)
        except Exception as exc:
            raise JournalIntegrityError("external WAL anchor update failed; run is quarantined") from exc
        if advanced is not True:
            raise JournalIntegrityError("external WAL anchor compare-and-swap failed; run is quarantined")
        verified_head, _ = self.verify()
        if verified_head != replacement:
            raise JournalIntegrityError("WAL did not verify after durable anchor update")
        return replacement

    def is_stop_job_done(self) -> bool:
        _head, entries = self.verify()
        return any(entry.event == "STOP_JOB_DONE" for entry in entries)

    def is_terminal(self) -> bool:
        _head, entries = self.verify()
        return bool(entries and entries[-1].event in {"CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"})

    def run_start_intent(self) -> JournalEntry:
        _head, entries = self.verify()
        if not entries or entries[0].event != "RUN_START_INTENT":
            raise JournalIntegrityError("anchored RUN_START_INTENT is missing")
        return entries[0]
