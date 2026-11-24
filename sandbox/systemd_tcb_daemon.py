"""Unix-socket daemon for the dedicated-UID FRONTIER systemd TCB."""
from __future__ import annotations

import array
import json
import math
import os
import socket
import stat
import struct
import sys
from dataclasses import asdict
from pathlib import Path

from sandbox.run_envelope import evaluate_run_envelope
from sandbox.systemd_tcb_controller import SystemdTcbController
from sandbox.fd_hygiene import close_fds, cmsg_cloexec_flag, extract_scm_rights_fds


def _read_config(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid != os.getuid():
            raise RuntimeError("TCB config must be a regular file owned by the TCB UID")
        if stat.S_IMODE(st.st_mode) not in (0o400, 0o600):
            raise RuntimeError("TCB config mode must be 0400 or 0600")
        chunks = []
        while True:
            block = os.read(fd, 65536)
            if not block:
                break
            chunks.append(block)
        return json.loads(b"".join(chunks).decode("utf-8", "strict"))
    finally:
        os.close(fd)


def _json_safe(value):
    if isinstance(value, bytes):
        import base64
        return {"$bytes_b64": base64.b64encode(value).decode("ascii")}
    if isinstance(value, dict):
        return {str(k): _json_safe(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(v) for v in value]
    return value


def _receive_request_packet(conn: socket.socket, *, timeout_seconds: float = 5.0, max_packet_bytes: int = 1024 * 1024) -> tuple[bytes, list[int]]:
    """Bound seqpacket receive time/size and close descriptors on truncation."""
    if type(timeout_seconds) not in (int, float) or not math.isfinite(timeout_seconds) or timeout_seconds <= 0:
        raise ValueError("request receive timeout must be a finite positive number")
    if type(max_packet_bytes) is not int or max_packet_bytes <= 0:
        raise ValueError("maximum request packet size must be a positive exact integer")
    conn.settimeout(float(timeout_seconds))
    try:
        packet, received_fds = _receive_request_packet(
            conn, timeout_seconds=self.request_timeout_seconds
        )
        try:
            if flags & getattr(socket, "MSG_CTRUNC", 0):
                raise ValueError("request ancillary descriptor data was truncated")
            for level, kind, data in ancillary:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    values = array.array("i")
                    values.frombytes(data[: len(data) - (len(data) % values.itemsize)])
                    received_fds.extend(values.tolist())
            request = json.loads(packet.decode("utf-8", "strict"))
            op = request.get("op")
            if op == "ping":
                if received_fds:
                    raise ValueError("ping request must not carry file descriptors")
                _send(conn, {
                    "ok": True,
                    "tcb_uid": os.getuid(),
                    "tcb_gid": os.getgid(),
                    "tcb_authority_present": self.controller.tcb_authority_present,
                    "startup_recovery_complete": True,
                    "startup_recovery": list(self.startup_recovery),
                    "active_run_ids": sorted(self.controller._runs),
                    "public_key_fingerprint": self.controller.expected_public_key_fingerprint,
                    "policy_binding": self.controller.policy_binding(),
                })
                return
            if op == "enroll":
                if len(received_fds) != 1:
                    raise ValueError("enroll requires exactly one sealed payload memfd")
                handle = self.controller.begin_run(
                    run_id=request["run_id"],
                    policy_manifest=request["policy_manifest"],
                    payload_fd=received_fds[0],
                    peer_pid=peer_pid,
                    peer_uid=peer_uid,
                    peer_gid=peer_gid,
                )
                try:
                    _send(
                        conn,
                        {
                            "ok": True,
                            "identity": asdict(handle.identity),
                            "enrollment_signature": asdict(handle.enrollment_signature),
                            "leaf_path": str(handle.leaf_path),
                            "public_key_fingerprint": self.controller.expected_public_key_fingerprint,
                            "worker_uid": self.controller.worker_uid,
                            "worker_gid": self.controller.worker_gid,
                        },
                        fd=handle.leaf_fd,
                    )
                except Exception:
                    try:
                        self.controller.stop_exact_invocation(handle.identity, 5.0)
                    finally:
                        self.controller.close_run(handle)
                    raise
                return
            if received_fds:
                raise ValueError(f"{op!r} request must not carry file descriptors")
            if op == "verify_prelaunch":
                handle = self.controller._runs.get(request["run_id"])
                if handle is None:
                    _send(conn, {"ok": False, "error": "RUN_NOT_ENROLLED"})
                    return
                result = self.controller.verify_prelaunch_policy(handle)
                _send(conn, {"ok": True, "result": result})
                return
            if op == "finalize":
                run_id = request["run_id"]
                handle = self.controller._runs.get(run_id)
                if handle is None:
                    _send(conn, {"ok": False, "error": "RUN_NOT_ENROLLED"})
                    return
                try:
                    self.controller.stop_exact_invocation(handle.identity, float(request.get("timeout_seconds", 5.0)))
                    observation = self.controller.observe_after_stop(handle.identity)
                    bundle = self.controller.attest_after_stop(handle.identity, observation)
                    verdict = evaluate_run_envelope(
                        handle.identity,
                        observation,
                        enrollment_signature=bundle.enrollment_signature,
                        observation_signature=bundle.observation_signature,
                        attestation_public_key=bundle.public_key,
                        expected_key_id=bundle.key_id,
                        expected_public_key_fingerprint=self.controller.expected_public_key_fingerprint,
                    )
                    _send(conn, {
                        "ok": True,
                        "verdict": asdict(verdict),
                        "observation": asdict(observation),
                        "attestation_bundle": asdict(bundle),
                    })
                finally:
                    self.controller.close_run(handle)
                return
            if op == "abort":
                run_id = request["run_id"]
                handle = self.controller._runs.get(run_id)
                if handle is None:
                    _send(conn, {"ok": True, "already_closed": True})
                    return
                try:
                    self.controller.stop_exact_invocation(handle.identity, float(request.get("timeout_seconds", 5.0)))
                    _send(conn, {"ok": True, "aborted": True})
                finally:
                    self.controller.close_run(handle)
                return
            _send(conn, {"ok": False, "error": "UNKNOWN_OPERATION"})
        finally:
            for received_fd in received_fds:
                try:
                    os.close(received_fd)
                except OSError:
                    pass

    def serve_forever(self) -> None:
        self.socket_path.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
        parent_fd = os.open(
            self.socket_path.parent,
            os.O_RDONLY | getattr(os, "O_DIRECTORY", 0)
            | getattr(os, "O_CLOEXEC", 0) | getattr(os, "O_NOFOLLOW", 0),
        )
        try:
            parent_st = os.fstat(parent_fd)
            if not stat.S_ISDIR(parent_st.st_mode) or parent_st.st_uid != os.getuid():
                raise RuntimeError("TCB runtime directory must be a real directory owned by TCB UID")
            # Backend needs pathname traversal, but not directory listing or
            # mutation. The socket itself is group-backend 0660; other users
            # receive execute-only traversal and still cannot connect.
            os.fchmod(parent_fd, 0o711)
            secured_st = os.fstat(parent_fd)
            if stat.S_IMODE(secured_st.st_mode) != 0o711:
                raise RuntimeError("TCB runtime directory could not be restricted to 0711")
        finally:
            os.close(parent_fd)
        try:
            self.socket_path.unlink()
        except FileNotFoundError:
            pass
        server = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        server.bind(str(self.socket_path))
        os.chown(self.socket_path, os.getuid(), self.backend_gid)
        os.chmod(self.socket_path, 0o660)
        socket_st = self.socket_path.lstat()
        if (
            not stat.S_ISSOCK(socket_st.st_mode)
            or socket_st.st_uid != os.getuid()
            or socket_st.st_gid != self.backend_gid
            or stat.S_IMODE(socket_st.st_mode) != 0o660
        ):
            server.close()
            raise RuntimeError("TCB control socket ownership/mode did not match backend-only policy")
        server.listen(16)
        try:
            while True:
                conn, _ = server.accept()
                with conn:
                    try:
                        self._handle(conn)
                    except Exception as exc:
                        _send(conn, {
                            "ok": False,
                            "error": "TCB_REQUEST_FAILED",
                            "detail": f"{type(exc).__name__}: {exc}",
                        })
        finally:
            server.close()
            try:
                self.socket_path.unlink()
            except FileNotFoundError:
                pass
            self.controller.close()


def main() -> int:
    config_path = Path(os.environ.get("FRONTIER_TCB_CONFIG", "/etc/frontier-tcb/config.json"))
    config = _read_config(config_path)
    daemon = SystemdTcbDaemon(config)
    daemon.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
