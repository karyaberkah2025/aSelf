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
        "wal_anchor_socket": "/unused/anchor.sock",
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


def _rights(fd_values):
    import array
    return (
        socket.SOL_SOCKET,
        socket.SCM_RIGHTS,
        array.array("i", fd_values).tobytes(),
    )


def _assert_closed(fd):
    with pytest.raises(OSError):
        os.fstat(fd)


def test_tcb_client_received_cgroup_fd_is_noninheritable():
    from sandbox.systemd_tcb_client import _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        result, received_fd = _decode_single_fd_response(
            b'{"ok":true}', [_rights([read_fd])], 0
        )
        assert result == {"ok": True}
        assert received_fd == read_fd
        assert os.get_inheritable(received_fd) is False
    finally:
        os.close(read_fd)
        os.close(write_fd)


def test_tcb_client_closes_all_received_fds_on_multiple_fd_response():
    from sandbox.systemd_tcb_client import TcbClientError, _decode_single_fd_response

    read_a, write_a = os.pipe()
    read_b, write_b = os.pipe()
    try:
        with pytest.raises(TcbClientError, match="exactly one cgroup FD"):
            _decode_single_fd_response(
                b'{"ok":true}', [_rights([read_a, read_b])], 0
            )
        _assert_closed(read_a)
        _assert_closed(read_b)
    finally:
        for fd in (read_a, write_a, read_b, write_b):
            try:
                os.close(fd)
            except OSError:
                pass


def test_tcb_client_closes_received_fd_on_truncated_response():
    from sandbox.systemd_tcb_client import TcbClientError, _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(TcbClientError, match="truncated"):
            _decode_single_fd_response(
                b'{"ok":true}', [_rights([read_fd])], socket.MSG_CTRUNC
            )
        _assert_closed(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def test_tcb_client_closes_received_fd_before_parsing_invalid_json():
    from sandbox.systemd_tcb_client import _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(UnicodeDecodeError):
            _decode_single_fd_response(b"\xff", [_rights([read_fd])], 0)
        _assert_closed(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def test_tcb_client_closes_received_fd_for_negative_enrollment_response():
    from sandbox.systemd_tcb_client import TcbClientError, _decode_single_fd_response

    read_fd, write_fd = os.pipe()
    try:
        with pytest.raises(TcbClientError, match="denied"):
            _decode_single_fd_response(
                b'{"ok":false,"error":"denied"}', [_rights([read_fd])], 0
            )
        _assert_closed(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


@pytest.mark.skipif(not hasattr(socket, "SOCK_SEQPACKET"), reason="Linux AF_UNIX seqpacket required")
def test_tcb_request_receive_has_a_finite_deadline():
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        with pytest.raises(socket.timeout):
            systemd_tcb_daemon._receive_request_packet(
                server, timeout_seconds=0.02
            )
        assert server.gettimeout() is None
    finally:
        server.close()
        client.close()


@pytest.mark.skipif(not hasattr(socket, "SOCK_SEQPACKET"), reason="Linux AF_UNIX seqpacket required")
def test_tcb_request_receive_rejects_truncated_seqpacket_prefix():
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    try:
        client.send(b'{"op":"ping"}' + b" " * 256)
        with pytest.raises(ValueError, match="packet.*truncated"):
            systemd_tcb_daemon._receive_request_packet(
                server, timeout_seconds=1.0, max_packet_bytes=32
            )
    finally:
        server.close()
        client.close()


def test_tcb_request_timeout_configuration_is_bounded(monkeypatch):
    monkeypatch.setattr(systemd_tcb_daemon, "SystemdTcbController", _FakeController)
    for value in (0, -1, 60.1, float("inf"), True, "5"):
        with pytest.raises(ValueError, match="request_timeout_seconds"):
            systemd_tcb_daemon.SystemdTcbDaemon(_config(request_timeout_seconds=value))
