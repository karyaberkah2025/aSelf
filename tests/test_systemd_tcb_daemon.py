from __future__ import annotations

import os
import socket
from pathlib import Path

import pytest

from sandbox import systemd_tcb_daemon
from sandbox.systemd_tcb_client import SystemdTcbClient


class _FakeController:
    def __init__(self, **kwargs):
        self.kwargs = kwargs

    def recover_startup_orphans(self):
        return ()


def _config(**overrides):
    value = {
        "backend_uid": 61001,
        "backend_gid": 61001,
        "worker_uid": 65534,
        "worker_gid": 65534,
        "tcb_uid": 61002,
        "tcb_gid": 61002,
        "private_key_path": "/unused/private.key",
        "key_id": "test-key",
        "expected_public_key_fingerprint": "a" * 64,
        "state_dir": "/unused/state",
        "launcher_path": "/unused/launcher",
        "launcher_sha256": "b" * 64,
    }
    value.update(overrides)
    return value


def test_tcb_client_acl_allows_backend_but_never_worker(monkeypatch):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    daemon = systemd_tcb_daemon.SystemdTcbDaemon(
        _config(allowed_client_uids=[61001, 61003])
    )
    assert daemon.allowed_client_uids == {61001, 61003}
    assert daemon.worker_uid == 65534
    assert daemon.worker_uid not in daemon.allowed_client_uids
    assert daemon.controller.kwargs["worker_uid"] == 65534


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"allowed_client_uids": [61001, 65534]}, "worker UID"),
        ({"allowed_client_uids": [61003]}, "include the backend UID"),
        ({"allowed_client_uids": [61001, 61001]}, "duplicate"),
        ({"allowed_client_uids": [61001, True]}, "positive exact integers"),
        ({"allowed_client_uids": []}, "non-empty JSON array"),
        ({"allowed_client_uids": (61001,)}, "non-empty JSON array"),
    ],
)
def test_tcb_client_acl_rejects_invalid_or_worker_principals(
    monkeypatch, changes, message
):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    with pytest.raises(ValueError, match=message):
        systemd_tcb_daemon.SystemdTcbDaemon(_config(**changes))


@pytest.mark.parametrize(
    "changes, message",
    [
        ({"worker_uid": 61001}, "identities must be distinct"),
        ({"worker_gid": 61001}, "identities must be distinct"),
        ({"worker_uid": 0}, "worker_uid must be a positive exact integer"),
        ({"backend_uid": True}, "backend_uid must be a positive exact integer"),
    ],
)
def test_tcb_rejects_colliding_or_malformed_worker_identity(
    monkeypatch, changes, message
):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    with pytest.raises(ValueError, match=message):
        systemd_tcb_daemon.SystemdTcbDaemon(_config(**changes))


@pytest.mark.skipif(not hasattr(socket, "SOCK_SEQPACKET"), reason="Linux AF_UNIX seqpacket required")
def test_tcb_client_control_socket_is_explicitly_noninheritable(tmp_path: Path):
    socket_path = tmp_path / "tcb-control.sock"
    listener = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    listener.bind(str(socket_path))
    listener.listen(1)
    client = SystemdTcbClient(
        socket_path,
        expected_tcb_uid=os.getuid(),
        expected_public_key_fingerprint="c" * 64,
    )
    conn = None
    try:
        conn = client._connect()
        assert conn.type & socket.SOCK_SEQPACKET == socket.SOCK_SEQPACKET
        assert conn.get_inheritable() is False
    finally:
        if conn is not None:
            conn.close()
        listener.close()
