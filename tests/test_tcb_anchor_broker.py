from __future__ import annotations

import errno
import json
import os
import socket
import struct
import threading

import pytest

from sandbox.tcb_anchor_broker import (
    AnchorBroker, AnchorBrokerError, AnchorStore, _SO_PEERPIDFD,
)


def store(tmp_path):
    return AnchorStore(tmp_path, owner_uid=os.getuid(), owner_gid=os.getgid())


def test_anchor_starts_at_zero_then_advances_only_one_step(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    assert anchor.read_head(run_id) == (0, "0" * 64)
    assert anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64) is True
    assert anchor.read_head(run_id) == (1, "1" * 64)
    assert anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "2" * 64) is False


def test_anchor_rejects_skipped_sequence(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    with pytest.raises(ValueError, match="exactly one"):
        anchor.compare_and_swap(run_id, 0, "0" * 64, 2, "2" * 64)


def test_anchor_rejects_untrusted_record_metadata(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    path = tmp_path / f"{run_id}.json"
    # The owner of the anchor store is trusted; a different valid SHA-256
    # cannot be identified as a forgery without a second independent root of
    # trust. The store must, however, reject record metadata it no longer owns.
    path.chmod(0o644)
    with pytest.raises(AnchorBrokerError, match="metadata is not trusted"):
        anchor.read_head(run_id)



def test_anchor_rejects_malformed_digest(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "b" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    path = tmp_path / f"{run_id}.json"
    record = json.loads(path.read_text())
    record["digest"] = "not-a-sha256"
    path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")))
    with pytest.raises(AnchorBrokerError, match="malformed or tampered"):
        anchor.read_head(run_id)


def test_anchor_rejects_symlink_record(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    path = tmp_path / f"{run_id}.json"
    other = tmp_path / "external.json"
    other.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(other)
    with pytest.raises(AnchorBrokerError, match="cannot be opened safely"):
        anchor.read_head(run_id)


def test_only_one_concurrent_anchor_cas_wins(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    results = []
    guard = threading.Lock()

    def attempt(index):
        value = anchor.compare_and_swap(
            run_id, 0, "0" * 64, 1, f"{index + 1:064x}"
        )
        with guard:
            results.append(value)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert anchor.read_head(run_id)[0] == 1


def test_broker_dispatch_read_and_cas_use_exact_shapes(tmp_path):
    anchor = store(tmp_path)
    broker = AnchorBroker(
        {
            "tcb_uid": 1001,
            "tcb_gid": 1002,
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
            "request_timeout_seconds": 1.0,
        },
        store=anchor,
    )
    run_id = "run-" + "a" * 24
    assert broker._dispatch({"op": "read", "run_id": run_id}) == {
        "ok": True, "sequence": 0, "digest": "0" * 64
    }
    result = broker._dispatch({
        "op": "cas",
        "run_id": run_id,
        "expected": {"sequence": 0, "digest": "0" * 64},
        "replacement": {"sequence": 1, "digest": "1" * 64},
    })
    assert result == {"ok": True, "advanced": True}
    assert broker._dispatch({"op": "read", "run_id": run_id}) == {
        "ok": True, "sequence": 1, "digest": "1" * 64
    }
    with pytest.raises(ValueError, match="unknown or malformed"):
        broker._dispatch({"op": "read", "run_id": run_id, "unexpected": True})


def test_anchor_lock_and_record_are_separate_from_tcb_wal(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    assert (tmp_path / ".anchor.lock").is_file()
    assert (tmp_path / f"{run_id}.json").is_file()
    assert not list(tmp_path.glob("*.stop-wal.*"))



def _fake_proc(monkeypatch, *, uid=1001, gid=1002, cgroup="/system.slice/frontier-tcb.service", starttime="777"):
    from pathlib import Path

    original = Path.read_text

    def read_text(path, *args, **kwargs):
        rendered = str(path)
        if rendered == "/proc/321/status":
            return (
                f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
            )
        if rendered == "/proc/321/cgroup":
            return f"0::{cgroup}\n"
        if rendered == "/proc/321/stat":
            return "321 (tcb) " + " ".join(["S"] + ["0"] * 18 + [starttime])
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)


def test_anchor_broker_requires_tcb_service_cgroup_configuration(tmp_path):
    with pytest.raises(ValueError, match="tcb_cgroup"):
        AnchorBroker(
            {"tcb_uid": 1001, "tcb_gid": 1002},
            store=store(tmp_path),
        )


def test_anchor_peer_requires_all_credentials_and_exact_tcb_cgroup(tmp_path, monkeypatch):
    _fake_proc(monkeypatch)
    broker = AnchorBroker(
        {
            "tcb_uid": 1001,
            "tcb_gid": 1002,
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
        },
        store=store(tmp_path),
    )
    assert broker._peer_is_authorized(321, 1001, 1002) == (True, "777")


@pytest.mark.parametrize(
    ("uid", "gid", "cgroup"),
    [
        (1002, 1002, "/system.slice/frontier-tcb.service"),
        (1001, 1003, "/system.slice/frontier-tcb.service"),
        (1001, 1002, "/system.slice/attacker.service"),
        (1001, 1002, "/system.slice/frontier-tcb.service/child"),
    ],
)
def test_anchor_peer_rejects_wrong_uid_gid_or_cgroup(tmp_path, monkeypatch, uid, gid, cgroup):
    _fake_proc(monkeypatch, uid=uid, gid=gid, cgroup=cgroup)
    broker = AnchorBroker(
        {
            "tcb_uid": 1001,
            "tcb_gid": 1002,
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
        },
        store=store(tmp_path),
    )
    assert broker._peer_is_authorized(321, 1001, 1002) == (False, None)

def test_anchor_broker_parses_exact_per_message_credentials():
    if not hasattr(socket, "SCM_CREDENTIALS"):
        pytest.skip("Linux SCM_CREDENTIALS is required")
    credentials = struct.pack("3i", 321, 1001, 1002)
    assert AnchorBroker._message_credentials([
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)
    ]) == (321, 1001, 1002)
    assert AnchorBroker._message_credentials([]) is None
    assert AnchorBroker._message_credentials([
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials),
        (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials),
    ]) is None
    assert AnchorBroker._message_credentials([
        (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", 7))
    ]) is None


@pytest.mark.skipif(
    not hasattr(os, "fork") or not hasattr(socket, "SO_PASSCRED")
    or not hasattr(socket, "SCM_CREDENTIALS"),
    reason="Linux per-message UNIX socket credentials required",
)
def test_anchor_broker_rejects_connected_socket_passed_to_another_process(tmp_path):
    broker = AnchorBroker(
        {
            "tcb_uid": os.getuid(),
            "tcb_gid": os.getgid(),
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
        },
        store=store(tmp_path),
    )
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_PASSCRED, 1)
    pid = os.fork()
    if pid == 0:
        try:
            server.close()
            client.send(json.dumps({
                "op": "read",
                "run_id": "run-" + "a" * 24,
            }).encode("utf-8"))
            response = json.loads(client.recv(4096).decode("utf-8"))
            os._exit(0 if response.get("error") == "MESSAGE_SENDER_IDENTITY_MISMATCH" else 1)
        except BaseException:
            os._exit(2)
    client.close()
    original_authorizer = broker._peer_is_authorized
    broker._peer_is_authorized = lambda peer_pid, peer_uid, peer_gid: (
        peer_pid == os.getpid() and peer_uid == os.getuid() and peer_gid == os.getgid(),
        str(os.getpid()),
    )
    try:
        broker._handle(server)
    finally:
        broker._peer_is_authorized = original_authorizer
        server.close()
    _pid, status = os.waitpid(pid, 0)
    assert os.WIFEXITED(status)
    assert os.WEXITSTATUS(status) == 0




@pytest.mark.skipif(
    not hasattr(socket, "SCM_RIGHTS")
    or not hasattr(socket, "SCM_CREDENTIALS")
    or not hasattr(socket, "MSG_CMSG_CLOEXEC"),
    reason="Linux SCM_RIGHTS, SCM_CREDENTIALS and MSG_CMSG_CLOEXEC are required",
)
@pytest.mark.parametrize(
    ("ancillary_mode", "flags", "expected_error"),
    [
        ("valid_credentials", 0, "UNEXPECTED_SCM_RIGHTS"),
        ("duplicate_credentials", 0, "UNEXPECTED_SCM_RIGHTS"),
        ("missing_credentials", 0, "UNEXPECTED_SCM_RIGHTS"),
        ("unknown_control", 0, "UNEXPECTED_SCM_RIGHTS"),
        ("valid_credentials", getattr(socket, "MSG_CTRUNC", 0), "ANCILLARY_DATA_REJECTED"),
    ],
)
def test_anchor_handler_closes_every_received_rights_fd_on_rejection(
    tmp_path, monkeypatch, ancillary_mode, flags, expected_error
):
    broker = object.__new__(AnchorBroker)
    broker.tcb_uid = os.getuid()
    broker.tcb_gid = os.getgid()
    broker.tcb_cgroup = "/system.slice/frontier-tcb.service"
    broker.timeout_seconds = 1.0
    broker._peer_is_authorized = lambda _pid, _uid, _gid: (True, "777")

    pid, uid, gid = os.getpid(), os.getuid(), os.getgid()
    pidfd = os.open("/dev/null", os.O_RDONLY)
    broker._pidfd_target_pid = lambda _fd: str(pid)
    broker._pidfd_alive = lambda _fd: True
    packet = json.dumps({
        "op": "read",
        "run_id": "run-" + "a" * 24,
    }).encode("utf-8")
    read_a, write_a = os.pipe()
    read_b, write_b = os.pipe()
    credentials = struct.pack("3i", pid, uid, gid)
    rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("2i", read_a, read_b))
    credential = (socket.SOL_SOCKET, socket.SCM_CREDENTIALS, credentials)
    if ancillary_mode == "valid_credentials":
        ancillary = [credential, rights]
    elif ancillary_mode == "duplicate_credentials":
        ancillary = [credential, credential, rights]
    elif ancillary_mode == "missing_credentials":
        ancillary = [rights]
    elif ancillary_mode == "unknown_control":
        ancillary = [credential, (socket.SOL_SOCKET, 0x7FFF, b"unknown"), rights]
    else:
        raise AssertionError("unexpected test ancillary mode")

    class FakeConnection:
        def __init__(self):
            self.response = None
            self.recvmsg_args = None

        def getsockopt(self, _level, option, *_args):
            if option == socket.SO_PEERCRED:
                return struct.pack("3i", pid, uid, gid)
            if option == _SO_PEERPIDFD:
                return struct.pack("i", pidfd)
            if option == socket.SO_PASSCRED:
                return 1
            raise AssertionError(f"unexpected getsockopt option: {option}")

        def setsockopt(self, *_args):
            return None

        def settimeout(self, *_args):
            return None

        def recvmsg(self, *_args):
            self.recvmsg_args = _args
            return packet, ancillary, flags, None

        def send(self, payload):
            self.response = json.loads(payload.decode("utf-8"))
            return len(payload)

    connection = FakeConnection()
    try:
        broker._handle(connection)
        assert connection.response == {"ok": False, "error": expected_error}
        assert connection.recvmsg_args[2] == socket.MSG_CMSG_CLOEXEC
        for descriptor in (read_a, read_b):
            with pytest.raises(OSError):
                os.fstat(descriptor)
    finally:
        for descriptor in (write_a, write_b, read_a, read_b, pidfd):
            try:
                os.close(descriptor)
            except OSError:
                pass



def test_anchor_rejects_noncanonical_or_duplicate_key_record(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    path = tmp_path / f"{run_id}.json"
    valid = json.loads(path.read_text(encoding="utf-8"))
    duplicate_key_record = (
        '{"schema":"' + valid["schema"] + '",'
        + '"run_id":"' + run_id + '",'
        + '"sequence":1,'
        + '"digest":"' + ("f" * 64) + '",'
        + '"digest":"' + ("1" * 64) + '"}'
    )
    path.write_text(duplicate_key_record, encoding="utf-8")
    with pytest.raises(AnchorBrokerError, match="malformed or tampered"):
        anchor.read_head(run_id)


def test_anchor_rejects_noncanonical_whitespace_record(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "b" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "2" * 64)
    path = tmp_path / f"{run_id}.json"
    record = json.loads(path.read_text(encoding="utf-8"))
    path.write_text(json.dumps(record, sort_keys=True, indent=2), encoding="utf-8")
    with pytest.raises(AnchorBrokerError, match="malformed or tampered"):
        anchor.read_head(run_id)

@pytest.mark.skipif(
    not hasattr(socket, "SOCK_SEQPACKET"),
    reason="Linux AF_UNIX SOCK_SEQPACKET is required",
)
def test_anchor_broker_pins_socket_peer_without_pidfd_open_fallback(monkeypatch):
    broker = object.__new__(AnchorBroker)
    server, client = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    peer_pid = struct.unpack(
        "3i", server.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i"))
    )[0]

    def forbidden_pidfd_open(*_args, **_kwargs):
        raise AssertionError("anchor broker must not reopen a numeric peer PID")

    monkeypatch.setattr(os, "pidfd_open", forbidden_pidfd_open, raising=False)
    pidfd = -1
    try:
        pidfd = broker._pin_peer_pidfd(server, peer_pid)
        assert broker._pidfd_target_pid(pidfd) == str(peer_pid)
        assert broker._pidfd_alive(pidfd)
        assert os.get_inheritable(pidfd) is False
    finally:
        if pidfd >= 0:
            os.close(pidfd)
        server.close()
        client.close()


def test_anchor_broker_classifies_invalid_peer_pidfd_option_separately():
    broker = object.__new__(AnchorBroker)

    class InvalidOptionSocket:
        def getsockopt(self, *_args):
            raise OSError(errno.EINVAL, "invalid socket option")

    with pytest.raises(
        AnchorBrokerError, match="SO_PEERPIDFD_INVALID_OPTION_OR_ABI"
    ):
        broker._pin_peer_pidfd(InvalidOptionSocket(), 123)


def test_anchor_broker_closes_peer_pidfd_when_kernel_identity_mismatches():
    broker = object.__new__(AnchorBroker)
    descriptor = os.open("/dev/null", os.O_RDONLY)

    class MismatchedPeerSocket:
        def getsockopt(self, *_args):
            return struct.pack("i", descriptor)

    broker._pidfd_target_pid = lambda _fd: "999999"
    broker._pidfd_alive = lambda _fd: True
    try:
        with pytest.raises(
            AnchorBrokerError, match="SO_PEERPIDFD_PEER_PID_MISMATCH"
        ):
            broker._pin_peer_pidfd(MismatchedPeerSocket(), 123)
        with pytest.raises(OSError):
            os.fstat(descriptor)
    finally:
        try:
            os.close(descriptor)
        except OSError:
            pass



def test_anchor_drains_scm_rights_before_peer_pidfd_lookup():
    broker = object.__new__(AnchorBroker)
    broker.tcb_uid = os.getuid()
    broker.tcb_gid = os.getgid()
    broker.tcb_cgroup = "/system.slice/frontier-tcb.service"
    broker.timeout_seconds = 1.0

    pid, uid, gid = os.getpid(), os.getuid(), os.getgid()
    read_fd, write_fd = os.pipe()
    packet = json.dumps({"op": "read", "run_id": "run-" + "c" * 24}).encode()
    credential = (
        socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", pid, uid, gid)
    )
    rights = (socket.SOL_SOCKET, socket.SCM_RIGHTS, struct.pack("i", read_fd))
    calls = []

    class UnsupportedPidfdSocket:
        def getsockopt(self, _level, option, *_args):
            calls.append(("getsockopt", option))
            if option == socket.SO_PEERCRED:
                return struct.pack("3i", pid, uid, gid)
            if option == _SO_PEERPIDFD:
                raise OSError(errno.ENOPROTOOPT, "SO_PEERPIDFD unavailable")
            raise AssertionError(f"unexpected getsockopt option: {option}")

        def setsockopt(self, *_args):
            return None

        def settimeout(self, *_args):
            return None

        def recvmsg(self, *_args):
            calls.append(("recvmsg", None))
            return packet, [credential, rights], 0, None

        def send(self, payload):
            self.response = json.loads(payload.decode("utf-8"))
            return len(payload)

    conn = UnsupportedPidfdSocket()
    try:
        broker._handle(conn)
        assert calls[-1] == ("recvmsg", None)
        assert ("getsockopt", _SO_PEERPIDFD) not in calls
        assert conn.response == {"ok": False, "error": "UNEXPECTED_SCM_RIGHTS"}
        with pytest.raises(OSError):
            os.fstat(read_fd)
    finally:
        for fd in (read_fd, write_fd):
            try:
                os.close(fd)
            except OSError:
                pass


def test_anchor_checks_unsupported_peer_pidfd_only_after_recvmsg():
    broker = object.__new__(AnchorBroker)
    broker.tcb_uid = os.getuid()
    broker.tcb_gid = os.getgid()
    broker.tcb_cgroup = "/system.slice/frontier-tcb.service"
    broker.timeout_seconds = 1.0

    pid, uid, gid = os.getpid(), os.getuid(), os.getgid()
    packet = json.dumps({"op": "read", "run_id": "run-" + "d" * 24}).encode()
    credential = (
        socket.SOL_SOCKET, socket.SCM_CREDENTIALS, struct.pack("3i", pid, uid, gid)
    )
    calls = []

    class UnsupportedPidfdSocket:
        def getsockopt(self, _level, option, *_args):
            calls.append(("getsockopt", option))
            if option == socket.SO_PEERCRED:
                return struct.pack("3i", pid, uid, gid)
            if option == _SO_PEERPIDFD:
                raise OSError(errno.ENOPROTOOPT, "SO_PEERPIDFD unavailable")
            raise AssertionError(f"unexpected getsockopt option: {option}")

        def setsockopt(self, *_args):
            return None

        def settimeout(self, *_args):
            return None

        def recvmsg(self, *_args):
            calls.append(("recvmsg", None))
            return packet, [credential], 0, None

        def send(self, payload):
            self.response = json.loads(payload.decode("utf-8"))
            return len(payload)

    conn = UnsupportedPidfdSocket()
    broker._handle(conn)
    assert calls.index(("recvmsg", None)) < calls.index(("getsockopt", _SO_PEERPIDFD))
    assert conn.response == {"ok": False, "error": "SO_PEERPIDFD_UNSUPPORTED"}
