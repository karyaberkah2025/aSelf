from __future__ import annotations

import os
from types import SimpleNamespace

import pytest

from sandbox.tcb_state_wal import JournalHead, StopRecoveryJournal
from sandbox.tcb_stop_recovery import StopRecoveryBlocked, StopRecoveryCoordinator


class MemoryAnchor:
    def __init__(self):
        self.heads = {}

    def read_head(self, run_id):
        return self.heads.get(run_id, JournalHead())

    def compare_and_swap(self, run_id, expected, replacement):
        if self.read_head(run_id) != expected:
            return False
        if replacement.sequence != expected.sequence + 1:
            return False
        self.heads[run_id] = replacement
        return True


class FakeUnitPin:
    def __init__(self, *, stop_result="done", sender=":1.0", post=None, error=None):
        self.systemd_owner = ":1.0"
        self.last_job_path = None
        self.last_job_removed = None
        self.stop_result = stop_result
        self.sender = sender
        self.error = error
        self.closed = False
        self.before = {
            "InvocationID": "b" * 32,
            "ControlGroup": "/system.slice/system-frontiertest.slice/frontier-run@run-" + "a" * 24 + ".service",
            "ActiveState": "active",
            "SubState": "running",
            "Restart": "no",
            "NRestarts": "0",
            "Result": "success",
        }
        self.after = post or {
            "InvocationID": "",
            "ControlGroup": "",
            "ActiveState": "inactive",
            "SubState": "dead",
            "Restart": "no",
            "NRestarts": "0",
            "Result": "signal",
        }
        self.read_count = 0
        self.close_calls = 0
        self.interfaces_seen = []

    def read_properties(self, _names, interfaces=None):
        self.read_count += 1
        self.interfaces_seen.append(dict(interfaces or {}))
        return self.before if self.read_count == 1 else self.after

    def stop_and_wait(self, timeout=None):
        if self.error is not None:
            raise self.error
        self.last_job_path = "/org/freedesktop/systemd1/job/7"
        self.last_job_removed = {
            "sender": self.sender,
            "job_path": self.last_job_path,
            "unit_name": self.before["ControlGroup"].split("/")[-1],
            "result": self.stop_result,
        }
        return self.stop_result

    def close(self):
        self.close_calls += 1
        self.closed = True


def make_identity():
    return SimpleNamespace(
        run_id="run-" + "a" * 24,
        unit_name="frontier-run@run-" + "a" * 24 + ".service",
        invocation_id="b" * 32,
        control_group="/system.slice/system-frontiertest.slice/frontier-run@run-" + "a" * 24 + ".service",
        cgroup_dev=11,
        cgroup_ino=22,
        delegated_parent="/system.slice/system-frontiertest.slice",
        parent_dev=33,
        parent_ino=44,
        policy_digest="c" * 64,
        payload_digest="d" * 64,
        enrollment_record_digest="e" * 64,
    )


def setup(tmp_path, *, pin=None, cgroup=None, path_state="same", loaded=True):
    identity = make_identity()
    anchor = MemoryAnchor()
    journal = StopRecoveryJournal(
        tmp_path,
        identity.run_id,
        uid=os.getuid(),
        gid=os.getgid(),
        anchor=anchor,
    )
    pin = pin or FakeUnitPin()
    boot_id = "11111111-2222-3333-4444-555555555555"
    start_body = {
        "schema": "frontier-tcb-run-start-intent-v1",
        "run_id": identity.run_id,
        "unit_name": identity.unit_name,
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "boot_id": boot_id,
        "policy_digest": identity.policy_digest,
        "payload_digest": identity.payload_digest,
        "operation_capability_hashes": {
            "verify_prelaunch": "1" * 64,
            "finalize": "2" * 64,
            "abort": "3" * 64,
        },
        "backend_owner": {
            "pid": os.getpid(),
            "uid": os.getuid(),
            "gid": os.getgid(),
            "process_start_time": "456",
            "boot_id": boot_id,
        },
    }
    journal.append("RUN_START_INTENT", start_body)
    journal.append("START_JOB_DONE", {
        "sender": pin.systemd_owner,
        "job_path": "/org/freedesktop/systemd1/job/42",
        "unit_name": identity.unit_name,
        "result": "done",
    })
    snapshot = cgroup or {
        "state": "empty",
        "populated": 0,
        "procs_empty": True,
        "pids_current": 0,
        "oom_kill_count": 0,
        "root_dev": identity.cgroup_dev,
        "root_ino": identity.cgroup_ino,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
    }
    coordinator = StopRecoveryCoordinator(
        identity=identity,
        journal=journal,
        unit_pin_factory=lambda *_args, **_kwargs: pin,
        cgroup_reader=lambda: snapshot,
        path_reader=lambda: path_state,
        unit_is_loaded=lambda _unit: not loaded,
        pre_stop_provenance={
            "run_start_intent": start_body,
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
            "oom_kill_count_before": 0,
        },
        timeout_seconds=0.02,
        sleep=lambda _seconds: None,
    )
    return identity, journal, pin, coordinator


def test_stop_recovery_normalizes_dbus_invocation_id_byte_array():
    pin = FakeUnitPin()
    pin.before["InvocationID"] = bytes.fromhex("bb" * 16)
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)

    properties = coordinator._read_properties(pin)

    assert properties["InvocationID"] == "b" * 32


def test_stop_recovery_rejects_malformed_dbus_invocation_id():
    pin = FakeUnitPin()
    pin.before["InvocationID"] = b"short"
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)

    properties = coordinator._read_properties(pin)

    assert properties["InvocationID"] is None


def test_stop_recovery_rejects_zero_invocation_id_values():
    pin = FakeUnitPin()
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)
    pin.before["InvocationID"] = bytes(16)
    properties = coordinator._read_properties(pin)
    assert properties["InvocationID"] is None


def test_stop_recovery_blocks_empty_enrolled_invocation_id(tmp_path):
    identity, _journal, pin, coordinator = setup(tmp_path)
    identity.invocation_id = ""
    with pytest.raises(StopRecoveryBlocked, match="enrolled InvocationID"):
        coordinator.execute()
    assert pin.read_count == 0


def test_stop_recovery_reads_invocation_id_from_unit_interface(tmp_path):
    pin = FakeUnitPin()
    coordinator = StopRecoveryCoordinator.__new__(StopRecoveryCoordinator)

    properties = coordinator._read_properties(pin)

    assert properties["InvocationID"] == "b" * 32
    assert pin.interfaces_seen == [{
        "ControlGroup": "org.freedesktop.systemd1.Service",
        "Restart": "org.freedesktop.systemd1.Service",
        "NRestarts": "org.freedesktop.systemd1.Service",
        "Result": "org.freedesktop.systemd1.Service",
    }]


def test_stop_done_and_direct_empty_are_durably_anchored(tmp_path):
    _identity, journal, _pin, coordinator = setup(tmp_path)
    result = coordinator.execute()
    assert result.mode == "DIRECT"
    assert result.job_result == "done"
    assert result.pre_stop_n_restarts == 0
    assert result.wal_sequence == 6
    assert [entry.event for entry in journal.verify()[1]] == [
        "RUN_START_INTENT",
        "START_JOB_DONE",
        "STOP_INTENT",
        "STOP_JOB_DONE",
        "POST_STOP_PROPERTIES",
        "CLEANUP_VERIFIED",
    ]


def test_empty_invocation_id_is_accepted_only_with_anchored_cleanup(tmp_path):
    post = {
        "InvocationID": "",
        "ControlGroup": "",
        "ActiveState": "inactive",
        "SubState": "dead",
        "Restart": "no",
        "NRestarts": "0",
        "Result": "signal",
    }
    _identity, _journal, _pin, coordinator = setup(tmp_path, pin=FakeUnitPin(post=post))
    assert coordinator.execute().mode == "DIRECT"



def test_post_stop_property_failure_reports_exact_field_and_pinned_cgroup_snapshot(tmp_path):
    post = {
        "InvocationID": "",
        "ControlGroup": "",
        "ActiveState": "inactive",
        "SubState": "running",
        "Restart": "no",
        "NRestarts": "0",
        "Result": "signal",
    }
    snapshot = {
        "state": "populated",
        "populated": 1,
        "procs_empty": False,
        "pids_current": 1,
        "oom_kill_count": 0,
        "root_dev": 11,
        "root_ino": 22,
        "parent_dev": 33,
        "parent_ino": 44,
    }
    _identity, journal, pin, coordinator = setup(
        tmp_path, pin=FakeUnitPin(post=post), cgroup=snapshot
    )

    with pytest.raises(StopRecoveryBlocked) as blocked:
        coordinator.execute()

    message = str(blocked.value)
    assert '"failed_fields":["SubState"]' in message
    assert '"populated":1' in message
    assert '"procs_empty":false' in message
    assert "DIAGNOSTIC_ONLY_NOT_CLEANUP_EVIDENCE" in message
    assert pin.closed is False
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" in events
    assert "POST_STOP_PROPERTIES" not in events
    assert "CLEANUP_VERIFIED" not in events
    pin.close()


def test_populated_cgroup_after_stop_remains_blocked(tmp_path):
    snapshot = {
        "state": "populated",
        "populated": 1,
        "procs_empty": False,
        "pids_current": 1,
        "oom_kill_count": 0,
        "root_dev": 11,
        "root_ino": 22,
        "parent_dev": 33,
        "parent_ino": 44,
    }
    _identity, journal, _pin, coordinator = setup(tmp_path, cgroup=snapshot)
    with pytest.raises(StopRecoveryBlocked, match="timed out"):
        coordinator.execute()
    assert _pin.closed is False
    _pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" in events
    assert "POST_STOP_PROPERTIES" in events
    assert "CLEANUP_VERIFIED" not in events


def test_wrong_sender_never_creates_stop_job_done(tmp_path):
    _identity, journal, _pin, coordinator = setup(
        tmp_path, pin=FakeUnitPin(sender=":1.99")
    )
    with pytest.raises(StopRecoveryBlocked, match="not positively observed"):
        coordinator.execute()
    assert _pin.closed is False
    _pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" not in events
    assert "STOP_JOB_FAILED" in events
    assert "CLEANUP_VERIFIED" not in events


def test_non_done_systemd_result_never_creates_cleanup(tmp_path):
    _identity, journal, _pin, coordinator = setup(
        tmp_path, pin=FakeUnitPin(stop_result="timeout")
    )
    with pytest.raises(StopRecoveryBlocked, match="not positively observed"):
        coordinator.execute()
    assert _pin.closed is False
    _pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_JOB_DONE" not in events
    assert "CLEANUP_VERIFIED" not in events


def test_saved_stop_refuses_same_name_replacement_invocation(tmp_path):
    _identity, journal, _pin, coordinator = setup(tmp_path)
    coordinator.execute()
    replacement = FakeUnitPin()
    replacement.before["InvocationID"] = "c" * 32
    replacement.before["ControlGroup"] = "/system.slice/frontier-run@replacement.service"
    _identity, _journal, _pin, retry = setup_existing(tmp_path, journal, replacement)
    before_head = journal.verify()[0]

    with pytest.raises(
        StopRecoveryBlocked,
        match="recovered pinned InvocationID/ControlGroup mismatch",
    ) as blocked:
        retry.execute()

    assert blocked.value.unit_pin is replacement
    assert replacement.last_job_path is None
    assert replacement.closed is False
    assert journal.verify()[0] == before_head
    replacement.close()


def test_saved_stop_blocks_unknown_unit_load_observation(tmp_path):
    _identity, journal, _pin, coordinator = setup(tmp_path)
    coordinator.execute()
    retry_pin = FakeUnitPin()
    _identity, _journal, _pin, retry = setup_existing(
        tmp_path, journal, retry_pin, loaded=None
    )

    with pytest.raises(StopRecoveryBlocked, match="non-boolean result"):
        retry.execute()

    assert retry_pin.last_job_path is None
    assert retry_pin.closed is False
    retry_pin.close()


def test_timeout_can_be_retried_without_losing_prior_wal(tmp_path):
    pin = FakeUnitPin(error=TimeoutError("reply lost"))
    _identity, journal, _pin, coordinator = setup(tmp_path, pin=pin)
    with pytest.raises(StopRecoveryBlocked, match="TimeoutError"):
        coordinator.execute()
    assert pin.closed is False
    assert journal.verify()[1][-1].event == "STOP_JOB_FAILED"
    pin.close()

    retry_pin = FakeUnitPin()
    _identity, _journal, _pin, retry = setup_existing(
        tmp_path, journal, retry_pin
    )
    result = retry.execute()
    events = [entry.event for entry in journal.verify()[1]]
    assert "STOP_RETRY_INTENT" in events
    assert events[-1] == "CLEANUP_VERIFIED"
    assert result.mode == "DIRECT"


def setup_existing(tmp_path, journal, pin, *, loaded=True):
    identity = make_identity()
    start_body = dict(journal.run_start_intent().body)
    snapshot = {
        "state": "empty",
        "populated": 0,
        "procs_empty": True,
        "pids_current": 0,
        "oom_kill_count": 0,
        "root_dev": identity.cgroup_dev,
        "root_ino": identity.cgroup_ino,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
    }
    coordinator = StopRecoveryCoordinator(
        identity=identity,
        journal=journal,
        unit_pin_factory=lambda *_args, **_kwargs: pin,
        cgroup_reader=lambda: snapshot,
        path_reader=lambda: "same",
        unit_is_loaded=lambda _unit: loaded,
        pre_stop_provenance={
            "run_start_intent": start_body,
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
            "oom_kill_count_before": 0,
        },
        timeout_seconds=0.02,
        sleep=lambda _seconds: None,
    )
    return identity, journal, pin, coordinator


def test_missing_oom_counter_blocks_cleanup_and_preserves_unit_pin(tmp_path):
    snapshot = {
        "state": "empty", "populated": 0, "procs_empty": True,
        "pids_current": 0, "oom_kill_count": None,
        "root_dev": 11, "root_ino": 22, "parent_dev": 33, "parent_ino": 44,
    }
    _identity, journal, pin, coordinator = setup(tmp_path, cgroup=snapshot)
    with pytest.raises(StopRecoveryBlocked, match="OOM counter"):
        coordinator.execute()
    assert pin.closed is False
    pin.close()
    events = [entry.event for entry in journal.verify()[1]]
    assert events[-1] == "POST_STOP_PROPERTIES"
    assert "CLEANUP_VERIFIED" not in events


@pytest.mark.parametrize("legacy_oom_count", [None, 0])
def test_unit_gc_recovery_requires_saved_stop_and_poststop_wal(tmp_path, legacy_oom_count):
    identity, journal, pin, _coordinator = setup(
        tmp_path,
        cgroup={
            "state": "dead", "populated": None, "procs_empty": None,
            "pids_current": None, "oom_kill_count": 0,
            "root_dev": 11, "root_ino": 22,
            "parent_dev": 33, "parent_ino": 44,
        },
        path_state="absent",
        loaded=False,
    )
    start_body = dict(journal.run_start_intent().body)
    stop_body = {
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
        "n_restarts": 0,
        "run_start_intent": start_body,
        "start_intent_sha256": "f" * 64,
        "controller_nonce": "9" * 64,
        "oom_kill_count_before": 0,
    }
    journal.append("STOP_INTENT", stop_body)
    job = {
        "sender": ":1.0",
        "job_path": "/org/freedesktop/systemd1/job/7",
        "unit_name": identity.unit_name,
        "result": "done",
    }
    journal.append("STOP_JOB_DONE", job)
    post = {
        "InvocationID": "",
        "ControlGroup": "",
        "ActiveState": "inactive",
        "SubState": "dead",
        "Restart": "no",
        "NRestarts": "0",
        "Result": "signal",
    }
    journal.append("POST_STOP_PROPERTIES", {
        "job_path": job["job_path"],
        "pre_stop_n_restarts": 0,
        "stable": True,
        "properties": post,
    })
    journal.append("CLEANUP_VERIFIED", {
        "mode": "VERIFIED_GC",
        "cgroup_state": "dead",
        "path_state": "absent",
        "root_dev": identity.cgroup_dev,
        "root_ino": identity.cgroup_ino,
        "parent_dev": identity.parent_dev,
        "parent_ino": identity.parent_ino,
        "job_path": job["job_path"],
        "oom_kill_count": legacy_oom_count,
    })

    def must_not_create_pin(*_args, **_kwargs):
        raise AssertionError("GC recovery must not create a new UnitPin")

    coordinator = StopRecoveryCoordinator(
        identity=identity,
        journal=journal,
        unit_pin_factory=must_not_create_pin,
        cgroup_reader=lambda: {
            "state": "dead", "populated": None, "procs_empty": None,
            "pids_current": None, "oom_kill_count": None,
            "root_dev": 11, "root_ino": 22,
            "parent_dev": 33, "parent_ino": 44,
        },
        path_reader=lambda: "absent",
        unit_is_loaded=lambda _unit: False,
        pre_stop_provenance={
            "run_start_intent": start_body,
            "start_intent_sha256": "f" * 64,
            "controller_nonce": "9" * 64,
            "oom_kill_count_before": 0,
        },
        timeout_seconds=0.02,
    )
    result = coordinator.execute()
    assert result.mode == "VERIFIED_GC"
    assert result.unit_pin is None
    assert result.cgroup_snapshot["oom_kill_count"] is None
    assert journal.verify()[1][-1].event == "UNIT_GC_VERIFIED"



def test_blocked_stop_returns_the_live_unit_pin_to_its_controller(tmp_path):
    pin = FakeUnitPin(error=TimeoutError("method reply lost"))
    _identity, _journal, _pin, coordinator = setup(tmp_path, pin=pin)
    with pytest.raises(StopRecoveryBlocked) as captured:
        coordinator.execute()
    assert captured.value.unit_pin is pin
    assert pin.closed is False
    pin.close()



def _dead_gc_snapshot():
    return {
        "state": "dead",
        "populated": None,
        "procs_empty": None,
        "pids_current": None,
        "oom_kill_count": 0,
        "root_dev": 11,
        "root_ino": 22,
        "parent_dev": 33,
        "parent_ino": 44,
    }


def test_live_unit_pin_is_closed_once_before_confirmed_unit_gc(tmp_path):
    pin = FakeUnitPin()
    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=pin,
        cgroup=_dead_gc_snapshot(),
        path_state="absent",
        loaded=True,
    )

    result = coordinator.execute()

    assert result.mode == "VERIFIED_GC"
    assert result.pre_stop_n_restarts is None
    assert result.unit_pin is None
    assert result.cgroup_snapshot["oom_kill_count"] is None
    assert pin.closed is True
    assert pin.close_calls == 1
    events = [entry.event for entry in journal.verify()[1]]
    assert events[-2:] == ["CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"]


def test_live_unit_pin_is_closed_once_when_fresh_unit_gc_check_is_negative(tmp_path):
    pin = FakeUnitPin()
    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=pin,
        cgroup=_dead_gc_snapshot(),
        path_state="absent",
        loaded=False,
    )

    with pytest.raises(StopRecoveryBlocked, match="Unit was not proven garbage-collected"):
        coordinator.execute()

    assert pin.closed is True
    assert pin.close_calls == 1
    events = [entry.event for entry in journal.verify()[1]]
    assert events[-1] == "POST_STOP_PROPERTIES"
    assert "CLEANUP_VERIFIED" not in events
    assert "UNIT_GC_VERIFIED" not in events


def test_dead_gc_waits_for_asynchronous_unit_unload(tmp_path):
    pin = FakeUnitPin()
    clock = FakeClock()
    observations = iter([True, True, False])
    calls = []

    def unit_is_loaded(_unit):
        calls.append("GetUnit")
        return next(observations)

    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=pin,
        cgroup=_dead_gc_snapshot(),
        path_state="absent",
        unit_is_loaded=unit_is_loaded,
        timeout_seconds=0.1,
        clock=clock,
        sleep=clock.sleep,
    )

    result = coordinator.execute()

    assert result.mode == "VERIFIED_GC"
    assert calls == ["GetUnit", "GetUnit", "GetUnit"]
    assert len(clock.sleeps) == 2
    assert pin.close_calls == 1
    assert journal.verify()[1][-2].event == "CLEANUP_VERIFIED"
    assert journal.verify()[1][-1].event == "UNIT_GC_VERIFIED"

def test_retry_after_unit_gc_becomes_visible_recovers_without_reopening_pin(tmp_path):
    pin = FakeUnitPin()
    clock = FakeClock()
    observations = iter([True, True, False])
    factory_calls = []

    def unit_is_loaded(_unit):
        return next(observations)

    def pin_factory(*_args, **_kwargs):
        factory_calls.append("create")
        return pin

    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=pin,
        cgroup=_dead_gc_snapshot(),
        path_state="absent",
        unit_is_loaded=unit_is_loaded,
        unit_pin_factory=pin_factory,
        timeout_seconds=0.05,
        clock=clock,
        sleep=clock.sleep,
    )

    with pytest.raises(StopRecoveryBlocked, match="remained loaded"):
        coordinator.execute()

    assert pin.closed is True
    assert pin.close_calls == 1
    assert journal.verify()[1][-1].event == "POST_STOP_PROPERTIES"

    # The next attempt observes exact NoSuchUnit. It must be able to finish
    # from the anchored Stop/POST_STOP WAL and dead, absent cgroup evidence;
    # it must not try to reopen a UnitPin that can no longer be constructed.
    result = coordinator.execute()

    assert result.mode == "VERIFIED_GC"
    assert result.unit_pin is None
    assert result.cgroup_snapshot["oom_kill_count"] is None
    assert pin.close_calls == 1
    assert factory_calls == ["create"]
    events = [entry.event for entry in journal.verify()[1]]
    assert events[-2:] == ["CLEANUP_VERIFIED", "UNIT_GC_VERIFIED"]

def test_unit_gc_observation_error_blocks_without_fabricating_cleanup(tmp_path):
    pin = FakeUnitPin()

    def unavailable(_unit):
        raise OSError("system bus unavailable")

    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=pin,
        cgroup=_dead_gc_snapshot(),
        path_state="absent",
        unit_is_loaded=unavailable,
    )

    with pytest.raises(StopRecoveryBlocked, match="NoSuchUnit observation is unavailable"):
        coordinator.execute()

    assert pin.closed is True
    assert pin.close_calls == 1
    events = [entry.event for entry in journal.verify()[1]]
    assert events[-1] == "POST_STOP_PROPERTIES"
    assert "CLEANUP_VERIFIED" not in events
    assert "UNIT_GC_VERIFIED" not in events

def test_loaded_replacement_invocation_is_never_adopted_after_stop_retry(tmp_path):
    first_pin = FakeUnitPin()
    replacement_pin = FakeUnitPin()
    replacement_pin.before["InvocationID"] = "c" * 32
    clock = FakeClock()
    observations = iter([True, True, True])
    factory_calls = []

    def unit_is_loaded(_unit):
        return next(observations)

    def pin_factory(*_args, **_kwargs):
        factory_calls.append("create")
        return first_pin if len(factory_calls) == 1 else replacement_pin

    _identity, journal, _pin, coordinator = setup(
        tmp_path,
        pin=first_pin,
        cgroup=_dead_gc_snapshot(),
        path_state="absent",
        unit_is_loaded=unit_is_loaded,
        unit_pin_factory=pin_factory,
        timeout_seconds=0.05,
        clock=clock,
        sleep=clock.sleep,
    )

    with pytest.raises(StopRecoveryBlocked, match="recovered pinned InvocationID/ControlGroup mismatch"):
        coordinator.execute()

    # The first attempt reaches the post-stop GC check and times out, releasing
    # the original pin. A second attempt sees a Unit with the same name but a
    # different InvocationID; that new invocation must never be adopted.
    assert first_pin.closed is True
    assert first_pin.close_calls == 1
    assert replacement_pin.closed is False
    assert factory_calls == ["create", "create"]
    assert journal.verify()[1][-1].event == "POST_STOP_PROPERTIES"
