from __future__ import annotations

import array
import errno
import fcntl
import os
import socket

from sandbox.fd_hygiene import cmsg_cloexec_flag
from sandbox.systemd_tcb_client import _decode_single_fd_response


def test_scm_rights_cgroup_fd_is_moved_above_native_launcher_reserved_fd3():
    saved_fd3 = None
    try:
        try:
            saved_fd3 = os.dup(3)
            os.close(3)
        except OSError:
            saved_fd3 = None

        sentinel = os.open("/dev/null", os.O_RDONLY)
        assert sentinel == 3
        sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_STREAM)
        source_fd = os.open("/dev/null", os.O_RDONLY)
        try:
            sent = array.array("i", [source_fd])
            sender.sendmsg(
                [b'{"ok":true}'],
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, sent)],
            )
            raw, ancillary, flags, _address = receiver.recvmsg(
                1024,
                socket.CMSG_SPACE(sent.itemsize),
                cmsg_cloexec_flag(),
            )
            os.close(sentinel)

            result, received_fd = _decode_single_fd_response(raw, ancillary, flags)
            try:
                assert result == {"ok": True}
                assert received_fd >= 4
                assert not os.get_inheritable(received_fd)
                assert os.fstat(received_fd).st_mode == os.fstat(source_fd).st_mode
                try:
                    os.fstat(3)
                except OSError as exc:
                    assert exc.errno == errno.EBADF
                else:
                    raise AssertionError("reserved FD 3 remained open after transfer")
            finally:
                os.close(received_fd)
        finally:
            os.close(source_fd)
            sender.close()
            receiver.close()
    finally:
        if saved_fd3 is not None:
            os.dup2(saved_fd3, 3)
            os.close(saved_fd3)
        else:
            try:
                os.close(3)
            except OSError:
                pass
