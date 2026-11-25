from __future__ import annotations

import json
import os

import pytest

from sandbox.tcb_state_wal import JournalHead, JournalIntegrityError, StopRecoveryJournal


class MemoryAnchor:
    """Test double only; not a production monotonic anchor."""

    def __init__(self):
        self.heads = {}
        self.fail_next_cas = False

    def read_head(self, run_id):
        return self.heads.get(run_id, JournalHead())

    def compare_and_swap(self, run_id, expected, replacement):
        if self.fail_next_cas:
            self.fail_next_cas = False
            return False
        if self.read_head(run_id) != expected:
            return False
        if replacement.sequence != expected.sequence + 1:
            return False
        self.heads[run_id] = replacement
        return True


def journal(tmp_path):
    return StopRecoveryJournal(
        tmp_path,
        "run-" + "a" * 24,
        uid=os.getuid(),
        gid=os.getgid(),
        anchor=MemoryAnchor(),
    )


def append_start_intent(j):
    run_id = j.run_id
    j.append("RUN_START_INTENT", {
        "schema": "frontier-tcb-run-start-intent-v1",
        "run_id": run_id,
        "unit_name": f"frontier-run@{run_id}.service",
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
    })
    j.append("START_JOB_DONE", {
        "sender": ":1.42",
        "job_path": "/org/freedesktop/systemd1/job/42",
        "unit_name": f"frontier-run@{run_id}.service",
        "result": "done",
    })


def test_wal_records_stop_intent_retry_done_and_gc(tmp_path):
    j = journal(tmp_path)
    body = {"invocation_id": "b" * 32, "cgroup_dev": 12, "cgroup_ino": 34}
    append_start_intent(j)
    j.append("STOP_INTENT", body)
    j.append("STOP_RETRY_INTENT", {"attempt": 2})
    j.append("STOP_JOB_DONE", {"job_path": "/org/freedesktop/systemd1/job/7", "result": "done"})
    j.append("POST_STOP_PROPERTIES", {"stable": True, "properties": {"ActiveState": "inactive"}})
    j.append("CLEANUP_VERIFIED", {"cgroup_root_removed": True})
    j.append("UNIT_GC_VERIFIED", {"nosuchunit": True})

    head, entries = j.verify()
    assert head.sequence == 8
    assert [entry.event for entry in entries] == [
        "RUN_START_INTENT", "START_JOB_DONE", "STOP_INTENT", "STOP_RETRY_INTENT",
        "STOP_JOB_DONE", "POST_STOP_PROPERTIES", "CLEANUP_VERIFIED", "UNIT_GC_VERIFIED",
    ]
    assert j.is_stop_job_done() is True
    assert j.is_terminal() is True


def test_missing_external_anchor_fails_closed(tmp_path):
    with pytest.raises(JournalIntegrityError, match="not configured"):
        StopRecoveryJournal(
            tmp_path, "run-" + "a" * 24,
            uid=os.getuid(), gid=os.getgid(), anchor=None,
        )


def test_unanchored_tail_after_anchor_cas_failure_is_detected(tmp_path):
    run_id = "run-" + "a" * 24
    anchor = MemoryAnchor()
    j = StopRecoveryJournal(tmp_path, run_id, uid=os.getuid(), gid=os.getgid(), anchor=anchor)
    append_start_intent(j)
    anchor.fail_next_cas = True
    with pytest.raises(JournalIntegrityError, match="compare-and-swap failed"):
        j.append("STOP_INTENT", {"nonce": "c" * 64})
    with pytest.raises(JournalIntegrityError, match="unanchored tail"):
        j.verify()


def test_truncated_tail_is_detected_by_independent_head(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    j.append("STOP_INTENT", {"nonce": "c" * 64})
    j.append("STOP_JOB_DONE", {"result": "done"})
    tail = tmp_path / ("run-" + "a" * 24 + ".stop-wal.00000004.json")
    tail.unlink()
    with pytest.raises(JournalIntegrityError, match="missing or unreadable"):
        j.verify()


def test_modified_record_is_detected(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    j.append("STOP_INTENT", {"nonce": "c" * 64})
    j.append("STOP_JOB_DONE", {"result": "done"})
    path = tmp_path / ("run-" + "a" * 24 + ".stop-wal.00000003.json")
    data = json.loads(path.read_text())
    data["record"]["body"]["nonce"] = "d" * 64
    path.write_text(json.dumps(data, sort_keys=True, separators=(",", ":")))
    with pytest.raises(JournalIntegrityError, match="tampered"):
        j.verify()


def test_illegal_state_transition_and_duplicate_intent_are_rejected(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    j.append("STOP_INTENT", {"nonce": "c" * 64})
    with pytest.raises(JournalIntegrityError, match="illegal WAL transition"):
        j.append("CLEANUP_VERIFIED", {"empty": True})
    with pytest.raises(JournalIntegrityError, match="illegal WAL transition"):
        j.append("STOP_INTENT", {"nonce": "c" * 64})


def test_unanchored_replayed_sequence_is_rejected(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    j.append("STOP_INTENT", {"nonce": "c" * 64})
    orphan = tmp_path / ("run-" + "a" * 24 + ".stop-wal.00000004.json")
    orphan.write_text("attacker-controlled-replay")
    with pytest.raises(JournalIntegrityError, match="unanchored tail"):
        j.append("STOP_JOB_DONE", {"result": "done"})


def test_journal_rejects_symlinked_record(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    j.append("STOP_INTENT", {"nonce": "c" * 64})
    path = tmp_path / ("run-" + "a" * 24 + ".stop-wal.00000003.json")
    original = path.read_bytes()
    path.unlink()
    target = tmp_path / "external-record.json"
    target.write_bytes(original)
    path.symlink_to(target)
    with pytest.raises(JournalIntegrityError, match="missing or unreadable"):
        j.verify()


def test_anchor_rollback_with_existing_tail_is_detected(tmp_path):
    run_id = "run-" + "a" * 24
    anchor = MemoryAnchor()
    j = StopRecoveryJournal(tmp_path, run_id, uid=os.getuid(), gid=os.getgid(), anchor=anchor)
    append_start_intent(j)
    first = j.append("STOP_INTENT", {"nonce": "c" * 64})
    j.append("STOP_JOB_DONE", {"result": "done"})
    anchor.heads[run_id] = first
    with pytest.raises(JournalIntegrityError, match="unanchored tail"):
        j.verify()


def test_wal_rejects_stop_intent_without_run_start_intent(tmp_path):
    j = journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="illegal WAL transition"):
        j.append("STOP_INTENT", {"nonce": "c" * 64})


def test_run_start_intent_must_bind_canonical_run_and_nonce(tmp_path):
    j = journal(tmp_path)
    with pytest.raises(JournalIntegrityError, match="RUN_START_INTENT body"):
        j.append("RUN_START_INTENT", {
            "schema": "frontier-tcb-run-start-intent-v1",
            "run_id": j.run_id,
            "unit_name": "attacker.service",
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
        })


def test_only_done_job_can_reach_cleanup_transition(tmp_path):
    j = journal(tmp_path)
    append_start_intent(j)
    j.append("STOP_INTENT", {"nonce": "c" * 64})
    j.append("STOP_JOB_FAILED", {"result": "timeout"})
    j.append("STOP_RETRY_INTENT", {"attempt": 2})
    j.append("STOP_JOB_DONE", {"result": "done"})
    j.append("POST_STOP_PROPERTIES", {"stable": True})
    j.append("CLEANUP_VERIFIED", {"empty": True})
    assert j.verify()[1][-1].event == "CLEANUP_VERIFIED"
