from __future__ import annotations

import ctypes
import errno
import os
import platform
import select
import subprocess
import sys
from pathlib import Path

import pytest


def test_dumpability_can_be_set_and_read_back_in_isolated_process():
    repo_root = Path(__file__).resolve().parents[1]
    code = r"""
import sys
sys.path.insert(0, sys.argv[1])
from sandbox.process_hardening import get_dumpable, set_dumpable
assert set_dumpable(0) == 0
assert get_dumpable() == 0
assert set_dumpable(1) == 1
assert get_dumpable() == 1
print("DUMPABILITY_READBACK=PASS")
"""
    result = subprocess.run(
        [sys.executable, "-I", "-S", "-B", "-c", code, str(repo_root)],
        capture_output=True,
        text=True,
        check=False,
        timeout=10,
    )
    assert result.returncode == 0, result.stderr + result.stdout
    assert "DUMPABILITY_READBACK=PASS" in result.stdout


def test_dumpable_zero_blocks_same_uid_parent_from_reading_memory_and_fds():
    if platform.machine() != "x86_64":
        pytest.skip("pidfd_getfd syscall number in this test is x86_64-specific")
    repo_root = Path(__file__).resolve().parents[1]
    child_code = r"""
import ctypes
import os
import sys
import time
sys.path.insert(0, sys.argv[1])
from sandbox.process_hardening import set_dumpable
secret = b"FRONTIER_SUPERVISOR_ONLY_SECRET"
memory_secret = ctypes.create_string_buffer(secret)
secret_read_fd, secret_write_fd = os.pipe()
os.write(secret_write_fd, secret)
os.close(secret_write_fd)
assert set_dumpable(0) == 0
print(os.getpid(), ctypes.addressof(memory_secret), secret_read_fd, flush=True)
time.sleep(30)
"""
    target = subprocess.Popen(
        [sys.executable, "-I", "-S", "-B", "-c", child_code, str(repo_root)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    try:
        assert target.stdout is not None
        readable, _, _ = select.select([target.stdout], [], [], 5)
        assert readable, "dumpable target did not publish its identity"
        pid_text, address_text, target_fd_text = target.stdout.readline().split()
        target_pid = int(pid_text)
        target_address = int(address_text)
        target_secret_fd = int(target_fd_text)

        target_status = Path(f"/proc/{target_pid}/status").read_text()
        target_uid_line = next(
            line for line in target_status.splitlines() if line.startswith("Uid:")
        )
        assert int(target_uid_line.split()[1]) == os.getuid(), "test must use the same host UID"

        self_status = Path("/proc/self/status").read_text()
        cap_eff_line = next(
            line for line in self_status.splitlines() if line.startswith("CapEff:")
        )
        cap_eff = int(cap_eff_line.split()[1], 16)
        if cap_eff & (1 << 19):
            pytest.skip("CAP_SYS_PTRACE would override the dumpability boundary")

        secret = b"FRONTIER_SUPERVISOR_ONLY_SECRET"
        try:
            mem_fd = os.open(f"/proc/{target_pid}/mem", os.O_RDONLY)
        except OSError as exc:
            assert exc.errno in (errno.EPERM, errno.EACCES)
        else:
            try:
                try:
                    leaked = os.pread(mem_fd, len(secret), target_address)
                except OSError as exc:
                    assert exc.errno in (errno.EPERM, errno.EACCES, errno.EIO)
                else:
                    assert leaked == b"", f"same-UID parent read target memory: {leaked!r}"
            finally:
                os.close(mem_fd)

        class IOVec(ctypes.Structure):
            _fields_ = [("iov_base", ctypes.c_void_p), ("iov_len", ctypes.c_size_t)]

        libc = ctypes.CDLL(None, use_errno=True)
        process_vm_readv = libc.process_vm_readv
        process_vm_readv.argtypes = [
            ctypes.c_int,
            ctypes.POINTER(IOVec),
            ctypes.c_ulong,
            ctypes.POINTER(IOVec),
            ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        process_vm_readv.restype = ctypes.c_ssize_t
        local_buffer = ctypes.create_string_buffer(len(secret))
        local_iov = IOVec(ctypes.cast(local_buffer, ctypes.c_void_p), len(local_buffer))
        remote_iov = IOVec(ctypes.c_void_p(target_address), len(local_buffer))
        ctypes.set_errno(0)
        read_result = process_vm_readv(
            target_pid, ctypes.byref(local_iov), 1, ctypes.byref(remote_iov), 1, 0
        )
        assert read_result == -1, "process_vm_readv unexpectedly read supervisor memory"
        assert ctypes.get_errno() in (errno.EPERM, errno.EACCES)

        pidfd = os.pidfd_open(target_pid, 0)
        try:
            ctypes.set_errno(0)
            duplicated_fd = libc.syscall(438, pidfd, target_secret_fd, 0)
            if duplicated_fd >= 0:
                try:
                    leaked_fd_data = os.read(duplicated_fd, len(secret))
                finally:
                    os.close(duplicated_fd)
                pytest.fail(f"pidfd_getfd stole supervisor descriptor data: {leaked_fd_data!r}")
            assert ctypes.get_errno() in (errno.EPERM, errno.EACCES)
        finally:
            os.close(pidfd)
    finally:
        target.terminate()
        try:
            target.wait(timeout=5)
        except subprocess.TimeoutExpired:
            target.kill()
            target.wait(timeout=5)
