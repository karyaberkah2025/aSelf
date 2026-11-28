from __future__ import annotations

import os

from ci.rt85_rt86_systemd_probe import (
    _memory_events_evidence_state,
    _memory_events_fd_snapshot,
)


def _write(path, text: str) -> None:
    path.write_text(text, encoding="ascii")


def test_empty_memory_events_is_not_a_zero_counter(tmp_path):
    path = tmp_path / "memory.events"
    _write(path, "")
    fd = os.open(path, os.O_RDONLY)
    try:
        snapshot = _memory_events_fd_snapshot(fd, path)
    finally:
        os.close(fd)

    assert snapshot["bytes_read"] == 0
    assert snapshot["complete"] is False
    assert snapshot["values"] == {}


def test_valid_zero_memory_events_is_a_complete_measurement(tmp_path):
    path = tmp_path / "memory.events"
    _write(
        path,
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
    )
    fd = os.open(path, os.O_RDONLY)
    try:
        snapshot = _memory_events_fd_snapshot(fd, path)
    finally:
        os.close(fd)

    assert snapshot["bytes_read"] > 0
    assert snapshot["complete"] is True
    assert snapshot["values"]["oom_kill"] == 0
    assert snapshot["values"]["oom_group_kill"] == 0


def test_memory_events_snapshot_uses_offset_zero_without_rewinding_fd(tmp_path):
    path = tmp_path / "memory.events"
    _write(
        path,
        "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n",
    )
    fd = os.open(path, os.O_RDONLY)
    try:
        os.lseek(fd, 0, os.SEEK_END)
        snapshot = _memory_events_fd_snapshot(fd, path)
    finally:
        os.close(fd)

    assert snapshot["complete"] is True
    assert snapshot["values"]["oom_kill"] == 0


def test_memory_events_snapshot_rejects_path_inode_mismatch(tmp_path):
    original = tmp_path / "original.events"
    other = tmp_path / "other.events"
    content = "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\noom_group_kill 0\n"
    _write(original, content)
    _write(other, content)
    fd = os.open(original, os.O_RDONLY)
    try:
        snapshot = _memory_events_fd_snapshot(fd, other)
    finally:
        os.close(fd)

    assert snapshot["bytes_read"] > 0
    assert snapshot["path_identity_matches"] is False
    assert snapshot["complete"] is False


def test_memory_events_snapshot_rejects_missing_required_counter_key(tmp_path):
    path = tmp_path / "memory.events"
    _write(path, "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n")
    fd = os.open(path, os.O_RDONLY)
    try:
        snapshot = _memory_events_fd_snapshot(fd, path)
    finally:
        os.close(fd)

    assert "oom_group_kill" in snapshot["missing_keys"]
    assert snapshot["complete"] is False



def test_os_error_is_not_classified_as_an_empty_read():
    state = _memory_events_evidence_state(
        read_errors=["OSError:ENODEV", None],
        leaf_missing=False,
        localevents=False,
        raw_complete=False,
        root_before_bytes=70,
        root_after_bytes=0,
        leaf_before_bytes=0,
        leaf_after_bytes=0,
        counter_delta=False,
    )
    assert state == "EVIDENCE_READ_ERROR"


def test_zero_byte_read_is_distinct_from_io_error():
    state = _memory_events_evidence_state(
        read_errors=[None, None],
        leaf_missing=False,
        localevents=False,
        raw_complete=False,
        root_before_bytes=70,
        root_after_bytes=0,
        leaf_before_bytes=0,
        leaf_after_bytes=0,
        counter_delta=False,
    )
    assert state == "EVIDENCE_READ_EMPTY"


def test_valid_zero_counter_is_a_measured_zero_not_missing_evidence():
    state = _memory_events_evidence_state(
        read_errors=[None, None],
        leaf_missing=True,
        localevents=False,
        raw_complete=True,
        root_before_bytes=70,
        root_after_bytes=70,
        leaf_before_bytes=0,
        leaf_after_bytes=0,
        counter_delta=False,
    )
    assert state == "COUNTER_ZERO"


def test_counter_increment_is_pass_evidence_only_after_complete_reads():
    state = _memory_events_evidence_state(
        read_errors=[None, None],
        leaf_missing=True,
        localevents=False,
        raw_complete=True,
        root_before_bytes=70,
        root_after_bytes=71,
        leaf_before_bytes=0,
        leaf_after_bytes=0,
        counter_delta=True,
    )
    assert state == "COUNTER_INCREMENTED"


def test_memory_localevents_requires_workload_leaf_counter():
    state = _memory_events_evidence_state(
        read_errors=[None, None],
        leaf_missing=True,
        localevents=True,
        raw_complete=False,
        root_before_bytes=70,
        root_after_bytes=71,
        leaf_before_bytes=0,
        leaf_after_bytes=0,
        counter_delta=False,
    )
    assert state == "EVIDENCE_OBJECT_MISSING"
