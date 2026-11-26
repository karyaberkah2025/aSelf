from __future__ import annotations

import json

import pytest

from sandbox.systemd_tcb_daemon import SystemdTcbDaemon


class _ReplySocket:
    def __init__(self):
        self.sent = []

    def sendall(self, payload):
        self.sent.append(payload)


def _daemon(recovery):
    daemon = SystemdTcbDaemon.__new__(SystemdTcbDaemon)
    daemon.startup_recovery = recovery
    daemon.allowed_client_uids = {61001}
    daemon.backend_gid = 61001
    return daemon


@pytest.mark.parametrize(
    "status",
    [
        "QUARANTINED",
        "QUARANTINED_NO_ENROLLMENT",
        "QUARANTINED_START_JOB_NO_ENROLLMENT",
        "QUARANTINED_START_JOB_NO_CGROUP",
        "QUARANTINED_START_INTENT_NO_ENROLLMENT",
        "QUARANTINED_UNTRUSTED_START_CHAIN",
        "TERMINATED_ORPHAN_INCOMPLETE",
        "TERMINATED_ORPHAN_CLEANUP_INCOMPLETE",
        "ORPHAN_RESOURCE_CLOSE_INCOMPLETE",
        "UNKNOWN_FUTURE_STATUS",
    ],
)
def test_unresolved_or_unknown_startup_status_blocks_new_enrollment(status):
    daemon = _daemon([{"run_id": "run-" + "a" * 24, "status": status}])
    assert daemon._enrollment_admission_blockers() == (
        f"run-{'a' * 24}:{status}",
    )


@pytest.mark.parametrize(
    "status",
    [
        "ADOPTED_LIVE_OWNER",
        "PRESERVED_PENDING_LIVE_OWNER",
        "RECOVERED_VERIFIED_GC",
        "TERMINATED_ORPHAN_VERIFIED",
    ],
)
def test_identity_verified_startup_outcomes_do_not_block_enrollment(status):
    daemon = _daemon([{"run_id": "run-" + "b" * 24, "status": status}])
    assert daemon._enrollment_admission_blockers() == ()


def test_empty_startup_recovery_allows_enrollment_admission():
    assert _daemon([])._enrollment_admission_blockers() == ()


@pytest.mark.parametrize("recovery", [None, {}, ["not-an-object"], [{"status": 7}]])
def test_malformed_startup_recovery_blocks_enrollment(recovery):
    assert _daemon(recovery)._enrollment_admission_blockers() == (
        "STARTUP_RECOVERY_UNTRUSTED",
    )


def test_real_enroll_dispatch_path_denies_quarantined_startup_before_side_effects():
    daemon = _daemon([{
        "run_id": "run-" + "c" * 24,
        "status": "QUARANTINED_START_INTENT_NO_ENROLLMENT",
    }])
    conn = _ReplySocket()

    daemon._handle_packet(
        conn,
        (1234, 61001, 61001),
        b'{"op":"enroll"}',
        [],
    )

    assert len(conn.sent) == 1
    response = json.loads(conn.sent[0].decode("utf-8"))
    assert response == {
        "ok": False,
        "error": "TCB_ENROLLMENT_ADMISSION_BLOCKED",
        "blockers": [
            f"run-{'c' * 24}:QUARANTINED_START_INTENT_NO_ENROLLMENT"
        ],
    }


def test_unknown_startup_status_fails_closed_in_real_enroll_dispatch_path():
    daemon = _daemon([{"run_id": "run-" + "d" * 24, "status": "NEW_STATUS"}])
    conn = _ReplySocket()
    daemon._handle_packet(conn, (1234, 61001, 61001), b'{"op":"enroll"}', [])
    response = json.loads(conn.sent[0].decode("utf-8"))
    assert response["error"] == "TCB_ENROLLMENT_ADMISSION_BLOCKED"


def test_safe_startup_status_reaches_normal_enroll_validation():
    daemon = _daemon([{"run_id": "run-" + "e" * 24, "status": "ADOPTED_LIVE_OWNER"}])
    conn = _ReplySocket()
    with pytest.raises(ValueError, match="exactly one sealed payload memfd"):
        daemon._handle_packet(conn, (1234, 61001, 61001), b'{"op":"enroll"}', [])
    assert conn.sent == []
