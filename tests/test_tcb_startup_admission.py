from __future__ import annotations

import json

import pytest

from sandbox.systemd_tcb_controller import SystemdTcbController, TcbBlocked
from sandbox.systemd_tcb_daemon import SystemdTcbDaemon


class _ReplySocket:
    def __init__(self):
        self.sent = []

    def sendall(self, payload):
        self.sent.append(payload)


def _controller(recovery):
    controller = SystemdTcbController.__new__(SystemdTcbController)
    # Make the read-only authority property false without bypassing its contract.
    controller.tcb_uid = -1
    controller.tcb_gid = -1
    controller.expected_public_key_fingerprint = "f" * 64
    controller.configure_startup_admission(recovery)
    return controller


def _daemon(recovery):
    daemon = SystemdTcbDaemon.__new__(SystemdTcbDaemon)
    daemon.startup_recovery = recovery
    daemon.controller = _controller(recovery)
    daemon.allowed_client_uids = {61001}
    daemon.backend_gid = 61001
    return daemon


QUARANTINED = [
    "CAPABILITY_REBIND_PENDING",
    "CAPABILITY_REBIND_BLOCKED",
    "QUARANTINED",
    "QUARANTINED_NO_ENROLLMENT",
    "QUARANTINED_START_JOB_NO_ENROLLMENT",
    "QUARANTINED_START_JOB_NO_CGROUP",
    "QUARANTINED_START_INTENT_NO_ENROLLMENT",
    "QUARANTINED_UNTRUSTED_START_CHAIN",
    "TERMINATED_ORPHAN_INCOMPLETE",
    "TERMINATED_ORPHAN_CLEANUP_INCOMPLETE",
    "ORPHAN_RESOURCE_CLOSE_INCOMPLETE",
]

SAFE = [
    "ADOPTED_LIVE_OWNER",
    "PRESERVED_PENDING_LIVE_OWNER",
    "RECOVERED_VERIFIED_GC",
    "TERMINATED_ORPHAN_VERIFIED",
]


@pytest.mark.parametrize("status", QUARANTINED)
def test_known_unresolved_status_quarantines_only_its_run(status):
    blocked = "run-" + "a" * 24
    allowed = "run-" + "b" * 24
    controller = _controller([{"run_id": blocked, "status": status}])
    assert controller.startup_admission_blockers(blocked) == (status,)
    assert controller.startup_admission_blockers(allowed) == ()


@pytest.mark.parametrize("status", SAFE)
def test_identity_verified_startup_outcomes_do_not_block_admission(status):
    run_id = "run-" + "c" * 24
    controller = _controller([{"run_id": run_id, "status": status}])
    assert controller.startup_admission_blockers(run_id) == ()


def test_empty_successful_reconciliation_allows_admission():
    controller = _controller([])
    assert controller.startup_admission_blockers("run-" + "d" * 24) == ()


@pytest.mark.parametrize(
    "recovery",
    [
        None,
        {},
        ["not-an-object"],
        [{"status": 7, "run_id": "run-" + "e" * 24}],
        [{"status": "FUTURE_UNKNOWN", "run_id": "run-" + "e" * 24}],
        [{"status": "QUARANTINED", "run_id": "../foreign"}],
    ],
)
def test_missing_malformed_or_unknown_reconciliation_globally_blocks(recovery):
    controller = _controller(recovery)
    assert controller.startup_admission_blockers("run-" + "f" * 24)


def test_dispatch_blocks_same_quarantined_run_without_exposing_reason():
    run_id = "run-" + "a" * 24
    daemon = _daemon([{"run_id": run_id, "status": "CAPABILITY_REBIND_PENDING"}])
    conn = _ReplySocket()

    daemon._handle_packet(
        conn,
        (1234, 61001, 61001),
        json.dumps({"op": "enroll", "run_id": run_id}).encode(),
        [],
    )

    assert len(conn.sent) == 1
    assert json.loads(conn.sent[0].decode("utf-8")) == {
        "ok": False,
        "error": "TCB_ENROLLMENT_ADMISSION_BLOCKED",
    }


def test_dispatch_allows_different_run_after_scoped_quarantine():
    blocked = "run-" + "a" * 24
    allowed = "run-" + "b" * 24
    daemon = _daemon([{"run_id": blocked, "status": "QUARANTINED"}])
    conn = _ReplySocket()

    with pytest.raises(ValueError, match="exactly one sealed payload memfd"):
        daemon._handle_packet(
            conn,
            (1234, 61001, 61001),
            json.dumps({"op": "enroll", "run_id": allowed}).encode(),
            [],
        )
    assert conn.sent == []


def test_controller_begin_run_rechecks_quarantine_before_any_side_effect():
    run_id = "run-" + "a" * 24
    controller = _controller([{"run_id": run_id, "status": "QUARANTINED"}])
    with pytest.raises(TcbBlocked, match="startup reconciliation blocks"):
        controller.begin_run(
            run_id=run_id,
            policy_manifest={},
            payload_fd=-1,
            peer_pid=1234,
            peer_uid=61001,
            peer_gid=61001,
            operation_capability_hashes={
                "verify_prelaunch": "1" * 64,
                "finalize": "2" * 64,
                "abort": "3" * 64,
            },
        )


def test_controller_begin_run_allows_other_run_past_quarantine_gate():
    blocked = "run-" + "a" * 24
    allowed = "run-" + "b" * 24
    controller = _controller([{"run_id": blocked, "status": "QUARANTINED"}])
    with pytest.raises(TcbBlocked, match="external TCB authority is absent"):
        controller.begin_run(
            run_id=allowed,
            policy_manifest={},
            payload_fd=-1,
            peer_pid=1234,
            peer_uid=61001,
            peer_gid=61001,
            operation_capability_hashes={
                "verify_prelaunch": "1" * 64,
                "finalize": "2" * 64,
                "abort": "3" * 64,
            },
        )


def test_ping_returns_health_only_without_recovery_or_policy_details():
    daemon = _daemon([{"run_id": "run-" + "a" * 24, "status": "QUARANTINED"}])
    conn = _ReplySocket()
    daemon._handle_packet(conn, (1234, 61001, 61001), b'{"op":"ping"}', [])
    response = json.loads(conn.sent[0].decode("utf-8"))
    assert response == {
        "ok": True,
        "tcb_authority_present": False,
        "startup_recovery_complete": True,
        "public_key_fingerprint": daemon.controller.expected_public_key_fingerprint,
    }
