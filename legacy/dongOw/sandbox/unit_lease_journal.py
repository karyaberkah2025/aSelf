from __future__ import annotations

import hashlib
import json
import os
import re
import sqlite3
import stat
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class LeaseReuseError(RuntimeError):
    pass


class JournalIntegrityError(RuntimeError):
    pass


class JournalSecurityError(RuntimeError):
    pass


@dataclass(frozen=True)
class LeaseReceipt:
    unit_name: str
    lease_id: str
    payload_sha256: str
    journal_head: str
    sealed_at_ns: int


class UnitLeaseJournal:
    """Single-use unit leases and fsync-backed, hash-chained pre-stop records.

    The parent directory must be owned by the effective TCB UID and inaccessible
    to group/other users. Workers must run under a different UID.
    """

    ZERO_HASH = "0" * 64

    def __init__(self, database_path: str):
        target = Path(database_path)
        self.name = target.name
        if self.name in ("", ".", "..") or "/" in self.name or "\\" in self.name:
            raise ValueError("database path must end in one file component")
        self.parent = str(target.parent.resolve(strict=True))
        self.path = os.path.join(self.parent, self.name)
        self.parent_fd = os.open(
            self.parent,
            os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_CLOEXEC", 0),
        )
        self._closed = False
        try:
            self._verify_parent()
            self._create_or_verify_database_file()
            self.conn = sqlite3.connect(self.path, timeout=15, isolation_level=None)
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA trusted_schema=OFF")
            self.conn.execute("PRAGMA synchronous=FULL")
            mode = self.conn.execute("PRAGMA journal_mode=WAL").fetchone()[0]
            if str(mode).lower() != "wal":
                raise JournalSecurityError(f"SQLite WAL mode unavailable: {mode!r}")
            self._verify_database_file()
            self._create_schema()
            self._sync_durable()
        except BaseException:
            connection = getattr(self, "conn", None)
            if connection is not None:
                try: connection.close()
                except Exception: pass
            if self.parent_fd is not None:
                os.close(self.parent_fd)
                self.parent_fd = None
            self._closed = True
            raise

    def _verify_parent(self) -> None:
        st = os.fstat(self.parent_fd)
        if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid():
            raise JournalSecurityError("journal parent must be a directory owned by the TCB UID")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise JournalSecurityError("journal parent must not be accessible to group/other")

    def _create_or_verify_database_file(self) -> None:
        try:
            st = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        except FileNotFoundError:
            fd = os.open(
                self.name,
                os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
                | getattr(os, "O_CLOEXEC", 0),
                0o600,
                dir_fd=self.parent_fd,
            )
            os.close(fd)
            st = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise JournalSecurityError("journal database must be a regular TCB-owned file")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise JournalSecurityError("journal database must not be accessible to group/other")

    def _verify_database_file(self) -> None:
        st = os.stat(self.name, dir_fd=self.parent_fd, follow_symlinks=False)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
            raise JournalSecurityError("journal database identity/owner changed")
        if stat.S_IMODE(st.st_mode) & 0o077:
            raise JournalSecurityError("journal database permissions widened")

    @staticmethod
    def _canonical(value: Any) -> str:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)

    @classmethod
    def _hash(cls, value: Any) -> str:
        return hashlib.sha256(cls._canonical(value).encode("utf-8")).hexdigest()

    def _create_schema(self) -> None:
        self.conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS unit_leases (
                unit_name TEXT PRIMARY KEY,
                lease_id TEXT NOT NULL UNIQUE,
                reserved_at_ns INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS pre_stop_records (
                lease_id TEXT PRIMARY KEY REFERENCES unit_leases(lease_id),
                unit_name TEXT NOT NULL UNIQUE,
                payload_json TEXT NOT NULL,
                payload_sha256 TEXT NOT NULL,
                sealed_at_ns INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS journal (
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                event TEXT NOT NULL,
                unit_name TEXT NOT NULL,
                lease_id TEXT NOT NULL,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL
            );
            """
        )

    def _append_event(self, event: str, unit_name: str, lease_id: str, payload: dict[str, Any]) -> str:
        previous = self.conn.execute(
            "SELECT entry_hash FROM journal ORDER BY seq DESC LIMIT 1"
        ).fetchone()
        prev_hash = previous[0] if previous else self.ZERO_HASH
        seq = self.conn.execute("SELECT COALESCE(MAX(seq), 0) + 1 FROM journal").fetchone()[0]
        payload_json = self._canonical(payload)
        material = {
            "seq": seq, "event": event, "unit_name": unit_name,
            "lease_id": lease_id, "payload_json": payload_json,
            "prev_hash": prev_hash,
        }
        entry_hash = self._hash(material)
        self.conn.execute(
            "INSERT INTO journal(seq,event,unit_name,lease_id,payload_json,prev_hash,entry_hash) "
            "VALUES(?,?,?,?,?,?,?)",
            (seq, event, unit_name, lease_id, payload_json, prev_hash, entry_hash),
        )
        return entry_hash

    def _sync_durable(self) -> None:
        # FULL synchronous commits already fsync the WAL. PASSIVE checkpointing
        # is opportunistic and must not turn a concurrent reader into a false failure.
        self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)").fetchone()
        for suffix in ("", "-wal", "-shm"):
            path = self.path + suffix
            try:
                fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_CLOEXEC", 0))
            except FileNotFoundError:
                continue
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or st.st_uid != os.geteuid():
                    raise JournalSecurityError(f"unsafe journal component: {suffix or self.name}")
                if stat.S_IMODE(st.st_mode) & 0o077:
                    raise JournalSecurityError(f"journal component permissions widened: {suffix or self.name}")
                if suffix != "-shm":
                    os.fsync(fd)
            finally:
                os.close(fd)
        os.fsync(self.parent_fd)
        self._verify_parent()
        self._verify_database_file()

    def reserve_and_seal(self, unit_name: str, payload: dict[str, Any]) -> LeaseReceipt:
        if not isinstance(unit_name, str) or not re.fullmatch(r"[A-Za-z0-9_.@:-]+\.service", unit_name):
            raise ValueError("unit_name must be a safe systemd .service name")
        required = ("invocation_id", "cgroup_path", "cgroup_ino", "n_restarts")
        if not isinstance(payload, dict) or any(key not in payload for key in required):
            raise ValueError(f"pre-stop payload must contain {required!r}")
        cgroup_path = payload["cgroup_path"]
        if (not isinstance(payload["invocation_id"], str) or not payload["invocation_id"]
                or not isinstance(cgroup_path, str) or not cgroup_path.startswith("/")
                or ".." in Path(cgroup_path).parts):
            raise ValueError("pre-stop identity fields are incomplete")
        if not isinstance(payload["cgroup_ino"], int) or isinstance(payload["cgroup_ino"], bool) or payload["cgroup_ino"] <= 0:
            raise ValueError("cgroup_ino must be a positive integer")
        if not isinstance(payload["n_restarts"], int) or isinstance(payload["n_restarts"], bool) or payload["n_restarts"] < 0:
            raise ValueError("n_restarts must be a non-negative integer")

        lease_id = uuid.uuid4().hex
        reserved_at = time.time_ns()
        sealed_at = time.time_ns()
        payload_json = self._canonical(payload)
        payload_digest = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        try:
            self.conn.execute("BEGIN IMMEDIATE")
            self.conn.execute(
                "INSERT INTO unit_leases(unit_name,lease_id,reserved_at_ns) VALUES(?,?,?)",
                (unit_name, lease_id, reserved_at),
            )
            self._append_event("LEASE_RESERVED", unit_name, lease_id, {"reserved_at_ns": reserved_at})
            self.conn.execute(
                "INSERT INTO pre_stop_records(lease_id,unit_name,payload_json,payload_sha256,sealed_at_ns) "
                "VALUES(?,?,?,?,?)",
                (lease_id, unit_name, payload_json, payload_digest, sealed_at),
            )
            head = self._append_event("PRE_STOP_SEALED", unit_name, lease_id,
                                      {"payload_sha256": payload_digest, "sealed_at_ns": sealed_at})
            self.conn.execute("COMMIT")
        except sqlite3.IntegrityError as exc:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            if "unit_leases.unit_name" in str(exc) or "UNIQUE constraint failed: unit_leases.unit_name" in str(exc):
                raise LeaseReuseError(unit_name) from exc
            raise
        except BaseException:
            if self.conn.in_transaction:
                self.conn.execute("ROLLBACK")
            raise
        self._sync_durable()
        return LeaseReceipt(unit_name, lease_id, payload_digest, head, sealed_at)

    def verify_chain(self) -> str:
        previous = self.ZERO_HASH
        rows = self.conn.execute(
            "SELECT seq,event,unit_name,lease_id,payload_json,prev_hash,entry_hash "
            "FROM journal ORDER BY seq"
        ).fetchall()
        for seq, event, unit_name, lease_id, payload_json, prev_hash, entry_hash in rows:
            if prev_hash != previous:
                raise JournalIntegrityError(f"journal chain break at sequence {seq}")
            material = {
                "seq": seq, "event": event, "unit_name": unit_name,
                "lease_id": lease_id, "payload_json": payload_json,
                "prev_hash": prev_hash,
            }
            expected = self._hash(material)
            if expected != entry_hash:
                raise JournalIntegrityError(f"journal entry hash mismatch at sequence {seq}")
            previous = entry_hash
        return previous

    def verify_pre_stop(self, unit_name: str, lease_id: str) -> dict[str, Any]:
        row = self.conn.execute(
            "SELECT payload_json,payload_sha256 FROM pre_stop_records "
            "WHERE unit_name=? AND lease_id=?",
            (unit_name, lease_id),
        ).fetchone()
        if row is None:
            raise JournalIntegrityError("pre-stop record missing")
        payload_json, digest = row
        actual = hashlib.sha256(payload_json.encode("utf-8")).hexdigest()
        if actual != digest:
            raise JournalIntegrityError("pre-stop payload digest mismatch")
        event_row = self.conn.execute(
            "SELECT payload_json FROM journal WHERE event='PRE_STOP_SEALED' "
            "AND unit_name=? AND lease_id=? ORDER BY seq DESC LIMIT 1",
            (unit_name, lease_id),
        ).fetchone()
        if event_row is None or json.loads(event_row[0]).get("payload_sha256") != digest:
            raise JournalIntegrityError("pre-stop seal event does not match payload")
        payload = json.loads(payload_json)
        self.verify_chain()
        return payload

    def close(self) -> None:
        if getattr(self, "_closed", True):
            return
        try:
            if hasattr(self, "conn"):
                try:
                    self._sync_durable()
                finally:
                    self.conn.close()
        finally:
            if getattr(self, "parent_fd", None) is not None:
                os.close(self.parent_fd)
                self.parent_fd = None
            self._closed = True

    def __enter__(self) -> "UnitLeaseJournal":
        return self

    def __exit__(self, exc_type, exc, tb) -> bool:
        self.close()
        return False
