"""Trusted Python bootstrap; installs supervisor-compiled seccomp before worker code."""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import sys
from pathlib import Path


class _SockFprog(ctypes.Structure):
    _fields_ = [("length", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def _install_worker_filter_from_fd(
    fd: int,
    *,
    expected_sha256: str,
    expected_size: int,
) -> None:
    """Verify the sealed supervisor BPF bytes, then install before payload access."""
    if type(fd) is not int or fd < 0:
        raise ValueError("worker seccomp descriptor must be a non-negative exact fd")
    if (
        type(expected_sha256) is not str
        or len(expected_sha256) != 64
        or any(ch not in "0123456789abcdef" for ch in expected_sha256)
        or type(expected_size) is not int
        or expected_size <= 0
        or expected_size > 32768
        or expected_size % 8
    ):
        raise ValueError("expected worker seccomp digest/size is malformed")
    raw = bytearray()
    while True:
        block = os.read(fd, 65536)
        if not block:
            break
        raw.extend(block)
        if len(raw) > 32768:
            raise RuntimeError("worker seccomp BPF exceeds the accepted size")
    if not raw or len(raw) % 8:
        raise RuntimeError("worker seccomp BPF is empty or has invalid sock_filter alignment")
    if len(raw) != expected_size:
        raise RuntimeError(
            f"worker seccomp BPF size mismatch: expected={expected_size} actual={len(raw)}"
        )
    actual_sha256 = hashlib.sha256(raw).hexdigest()
    if actual_sha256 != expected_sha256:
        raise RuntimeError("worker seccomp BPF digest differs from trusted supervisor pin")
    count = len(raw) // 8
    if count > 4096:
        raise RuntimeError("worker seccomp BPF instruction count exceeds the limit")

    libc = ctypes.CDLL(None, use_errno=True)
    libc.prctl.argtypes = [
        ctypes.c_int,
        ctypes.c_ulong,
        ctypes.c_void_p,
        ctypes.c_ulong,
        ctypes.c_ulong,
    ]
    libc.prctl.restype = ctypes.c_int
    PR_SET_NO_NEW_PRIVS = 38
    PR_SET_SECCOMP = 22
    SECCOMP_MODE_FILTER = 2
    if libc.prctl(PR_SET_NO_NEW_PRIVS, 1, None, 0, 0) != 0:
        err = ctypes.get_errno()
        raise OSError(err, "PR_SET_NO_NEW_PRIVS failed")
    buffer = ctypes.create_string_buffer(bytes(raw))
    program = _SockFprog(count, ctypes.cast(buffer, ctypes.c_void_p))
    if libc.prctl(
        PR_SET_SECCOMP,
        SECCOMP_MODE_FILTER,
        ctypes.cast(ctypes.byref(program), ctypes.c_void_p),
        0,
        0,
    ) != 0:
        err = ctypes.get_errno()
        raise OSError(err, "PR_SET_SECCOMP failed to install supervisor BPF")

    # Read back kernel state; never rely solely on the return code or on a
    # supervisor-side declaration. The worker payload is evaluated only after
    # both no_new_privs and filter mode are observed in this process.
    PR_GET_SECCOMP = 21
    PR_GET_NO_NEW_PRIVS = 39
    actual_no_new_privs = libc.prctl(PR_GET_NO_NEW_PRIVS, 0, None, 0, 0)
    if actual_no_new_privs != 1:
        err = ctypes.get_errno()
        raise OSError(
            err or 1,
            f"PR_GET_NO_NEW_PRIVS mismatch: expected=1 actual={actual_no_new_privs}",
        )
    actual_seccomp_mode = libc.prctl(PR_GET_SECCOMP, 0, None, 0, 0)
    if actual_seccomp_mode != SECCOMP_MODE_FILTER:
        err = ctypes.get_errno()
        raise OSError(
            err or 1,
            "PR_GET_SECCOMP mismatch: "
            f"expected={SECCOMP_MODE_FILTER} actual={actual_seccomp_mode}",
        )


def _close_inherited_fds() -> tuple[int, ...]:
    """Close every descriptor above stdio before untrusted code runs.

    The worker executes in this interpreter's address space. No supervisor,
    TCB, launcher, cgroup, or policy descriptor is part of the worker API.
    /proc is a mandatory Bubblewrap mount in this execution cell; inability to
    enumerate it is a hard failure rather than permission to run with unknown
    descriptors.
    """
    try:
        names = os.listdir("/proc/self/fd")
    except OSError as exc:
        raise RuntimeError(
            f"cannot enumerate inherited worker descriptors: {exc}"
        ) from exc

    candidates = sorted(
        {
            int(name)
            for name in names
            if name.isascii() and name.isdecimal() and int(name) > 2
        }
    )
    closed: list[int] = []
    for fd in candidates:
        try:
            os.close(fd)
        except OSError as exc:
            # The directory FD used by listdir() is closed before listdir()
            # returns and can therefore appear as a stale entry.
            if exc.errno != errno.EBADF:
                raise RuntimeError(
                    f"cannot close inherited worker descriptor {fd}: {exc}"
                ) from exc
        else:
            closed.append(fd)
    return tuple(closed)



_STACKED_MARKER = "--frontier-worker-stacked"
_EXPECTED_WORKER_LABEL = "frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)"


def _ensure_worker_profile_stacked() -> None:
    """Require an explicit kernel stack transition before bootstrap or payload work."""
    if len(sys.argv) == 6 and sys.argv[-1] == _STACKED_MARKER:
        label = Path("/proc/self/attr/current").read_text(encoding="ascii").strip()
        if label != _EXPECTED_WORKER_LABEL:
            raise RuntimeError(
                "worker bootstrap did not enter the exact stacked AppArmor enforce profile: "
                + repr(label)
            )
        return
    if len(sys.argv) != 5:
        raise SystemExit(
            "bootstrap expects worker.py, input.json, worker BPF SHA-256 and size"
        )
    try:
        library = ctypes.CDLL("libapparmor.so.1", use_errno=True)
        stack_onexec = library.aa_stack_onexec
        stack_onexec.argtypes = [ctypes.c_char_p]
        stack_onexec.restype = ctypes.c_int
    except (OSError, AttributeError) as exc:
        print(
            "FRONTIER_STACK_ONEXEC_ERROR=" + type(exc).__name__,
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(112) from exc
    ctypes.set_errno(0)
    if stack_onexec(b"frontier-ci-bwrap-worker") < 0:
        error_number = ctypes.get_errno() or errno.EIO
        print(
            f"FRONTIER_STACK_ONEXEC_ERRNO={error_number}",
            file=sys.stderr,
            flush=True,
        )
        raise SystemExit(111)
    script = str(Path(__file__).resolve())
    os.execv(
        sys.executable,
        [
            sys.executable, "-I", "-S", "-B", script,
            *sys.argv[1:], _STACKED_MARKER,
        ],
    )
    raise SystemExit(113)


def main() -> int:
    _ensure_worker_profile_stacked()
    if len(sys.argv) != 6 or sys.argv[-1] != _STACKED_MARKER:
        raise SystemExit("worker bootstrap stack-transition marker is missing")
    worker_path = Path(sys.argv[1])
    input_path = Path(sys.argv[2])
    expected_sha256 = sys.argv[3]
    try:
        expected_size = int(sys.argv[4], 10)
    except ValueError as exc:
        raise SystemExit("worker BPF size argument is invalid") from exc

    # The bootstrap itself is supplied from a root-owned, digest-checked FD by
    # the trusted supervisor. Bubblewrap materializes the sealed BPF as a
    # read-only file. Verify its complete size and digest before prctl; a zero
    # length/partial copy must never become an empty/default policy.
    with Path("/run/frontier/worker-seccomp.bpf").open("rb") as filter_file:
        _install_worker_filter_from_fd(
            filter_file.fileno(),
            expected_sha256=expected_sha256,
            expected_size=expected_size,
        )

    # The workspace is read-only and contains only the worker entrypoint and
    # immutable input; expose it for intentional sibling imports without
    # re-enabling site packages or environment-derived import paths.
    sys.path.insert(0, str(worker_path.resolve().parent))

    raw_input = input_path.read_bytes()
    frontier_input = json.loads(raw_input.decode("utf-8", "strict"))
    source = worker_path.read_text(encoding="utf-8", errors="strict")
    # Compile the only worker source after the filter is active. The worker
    # intentionally runs in this interpreter's address space; this bootstrap
    # is not a memory-isolation boundary and must never retain secrets.
    payload_code = compile(source, str(worker_path), "exec")
    payload_namespace = {
        "__name__": "__main__",
        "__file__": str(worker_path),
        "FRONTIER_INPUT": frontier_input,
        "FRONTIER_INPUT_PATH": str(input_path),
    }
    # Drop redundant local references before handing control to untrusted code.
    del raw_input, frontier_input, source, worker_path, input_path
    del expected_sha256, expected_size
    _close_inherited_fds()
    exec(payload_code, payload_namespace, payload_namespace)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
