#!/usr/bin/env python3
"""Disposable-host integration test for the separate FRONTIER TCB service.

Requires root, systemd PID 1, D-Bus, polkit, cgroup v2 and a disposable host.
Creates three distinct host users, installs a temporary TCB service and polkit
rule, exercises enrollment/worker UID separation/daemon restart/adoption, then
removes every resource it created.
"""
from __future__ import annotations

import errno
import grp
import hashlib
import json
import os
import pwd
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import traceback
import uuid
from pathlib import Path

REPO = Path(__file__).resolve().parents[1]
RUNUSER = shutil.which("runuser") or next(
    (candidate for candidate in ("/usr/sbin/runuser", "/sbin/runuser") if Path(candidate).is_file()),
    None,
)
EVIDENCE = Path(os.environ.get(
    "FRONTIER_TCB_RUNTIME_EVIDENCE",
    "evidence/github_actions_tcb_runtime_deployment.json",
))


def run(argv, *, check=True, timeout=30, env=None):
    result = subprocess.run(
        argv, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
        stderr=subprocess.PIPE, text=True, encoding="utf-8",
        errors="replace", timeout=timeout, check=False, env=env,
    )
    if check and result.returncode != 0:
        raise RuntimeError(
            f"command failed rc={result.returncode}: {' '.join(argv)}\n"
            f"stdout={result.stdout[-4000:]}\nstderr={result.stderr[-4000:]}"
        )
    return result


def write(path: Path, data: bytes, mode: int, uid: int, gid: int):
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
    try:
        view = memoryview(data)
        offset = 0
        while offset < len(view):
            count = os.write(fd, view[offset:])
            if count <= 0:
                raise OSError("short write")
            offset += count
        os.fsync(fd)
        os.fchown(fd, uid, gid)
        os.fchmod(fd, mode)
    finally:
        os.close(fd)


def allocate_ids(count=3):
    used = {p.pw_uid for p in pwd.getpwall()}
    used.update(g.gr_gid for g in grp.getgrall())
    chosen = []
    for candidate in range(62000, 65000):
        if candidate not in used:
            chosen.append(candidate)
            used.add(candidate)
            if len(chosen) == count:
                return chosen
    raise RuntimeError("cannot allocate isolated UID/GID test principals")


def account_create(name, uid):
    if run(["getent", "passwd", name], check=False).returncode == 0:
        raise RuntimeError(f"reserved runtime test account already exists: {name}")
    run([
        "useradd", "--system", "--uid", str(uid), "--user-group",
        "--no-create-home", "--shell", "/usr/sbin/nologin", name,
    ])


def account_remove(name):
    if run(["getent", "passwd", name], check=False).returncode == 0:
        run(["userdel", name], check=False)


def wait_socket(socket_path: Path, service: str, timeout=30):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        active = run(["systemctl", "is-active", service], check=False).stdout.strip()
        if active == "active" and socket_path.exists():
            return
        time.sleep(0.1)
    logs = run(["journalctl", "-u", service, "-n", "100", "--no-pager"], check=False).stdout
    raise TimeoutError(f"TCB service/socket did not become ready\n{logs}")


def backend_probe_source(repo_path: Path, runtime: Path, ready: Path,
                         go: Path, final_path: Path, run_id: str) -> str:
    return f'''from __future__ import annotations
import json, os, select, sys, time, hashlib
from pathlib import Path
sys.path.insert(0, {str(repo_path)!r})
from sandbox.execution_backend import SandboxExecutionBackend, CgroupV2Manager
from sandbox.clone3_enrollment import launch_with_native_clone3
from sandbox.payload_binding import create_sealed_payload_memfd

runtime = Path({str(runtime)!r})
backend = SandboxExecutionBackend(
    object(),
    workspace_root=runtime / "workspaces",
    require_external_tcb=True,
)
client = backend.tcb_client
assert client is not None
policy = dict(client.policy_binding())
limits = backend.limits
execution = policy["tcb_execution"]
worker_uid = execution["worker_uid"]
worker_gid = execution["worker_gid"]
policy.update({{
    # This probe exercises the standalone TCB, cgroup delegation and clone3
    # identity boundary directly. It deliberately does not claim that the
    # Bubblewrap/NNP/seccomp worker pipeline ran in this test.
    "schema_version": 1,
    "bwrap_binary_sha256": "UNVERIFIED_PROBE_NOT_BWRAP",
    "bwrap_argv": [],
    "helper_argv": [],
    "worker_interpreter_argv": ["/usr/bin/sleep", "45"],
    "mount_layout": ["UNVERIFIED_PROBE_NOT_BWRAP"],
    "namespace_flags": [],
    "uid": worker_uid,
    "gid": worker_gid,
    "seccomp_bwrap_sha256": "UNVERIFIED_PROBE_NOT_BWRAP",
    "seccomp_worker_sha256": "UNVERIFIED_PROBE_NOT_WORKER_SECCOMP",
    "seccomp_filter_mode": "UNVERIFIED_PROBE_NOT_SECCOMP",
    "seccomp_layers": [],
    "no_new_privs": False,
    "rlimits": {{}},
    "rlimits_inherited": {{}},
    "runtime_limits": {{
        "wall_time_seconds": limits.wall_time_seconds,
        "output_max_bytes_per_stream": limits.output_max_bytes_per_stream,
        "tmpfs_max_bytes": limits.tmpfs_max_bytes,
    }},
    "enforcement_status": {{
        "cgroup_controller_readback": "VERIFIED_AT_CREATE",
        "rlimit_readback": "NOT_APPLIED_IN_DIRECT_CLONE3_PROBE",
        "no_new_privs_and_seccomp": "NOT_APPLIED_IN_DIRECT_CLONE3_PROBE",
        "apparmor": "UNVERIFIED",
        "cgroup_bpf": "UNVERIFIED",
    }},
    "apparmor_profile": "UNVERIFIED_PROBE_NOT_BWRAP",
    "cgroup_bpf_policy_sha256": "UNVERIFIED",
    "helper_sha256": "UNVERIFIED_PROBE_NOT_HELPER",
    "worker_bootstrap_sha256": "UNVERIFIED_PROBE_NOT_BOOTSTRAP",
    "interpreter_sha256": hashlib.sha256(Path("/usr/bin/sleep").read_bytes()).hexdigest(),
    "cgroup_controllers": {{
        "memory.max": limits.memory_max_bytes,
        "pids.max": limits.pids_max,
        "cpu.max": {{"quota_us": limits.cpu_quota_us, "period_us": limits.cpu_period_us}},
        "memory.oom.group": True,
    }},
}})
policy["backend_owner"] = backend._backend_owner_binding()
payload_fd, payload_binding = create_sealed_payload_memfd(
    b"payload-source-v1", b"payload-input-v1"
)
policy["payload_binding"] = payload_binding
run_id = {run_id!r}
remote = client.enroll(
    run_id=run_id, policy_manifest=policy, payload_fd=payload_fd
)
if remote.identity.payload_digest != policy["payload_binding"]["payload_sha256"]:
    raise RuntimeError("RT-64 payload digest is not bound into signed enrollment identity")
os.close(payload_fd)
launcher_fd = executable_fd = None
worker = None
try:
    assert remote.worker_uid != os.getuid()
    assert remote.worker_gid != os.getgid()
    # TCB/systemd applies and verifies resource limits on the pinned unit root.
    # The init FD is used only as the clone3 process-placement target.
    prelaunch = client.verify_prelaunch(remote)
    if prelaunch.get("verified") is not True:
        raise RuntimeError("TCB prelaunch policy verification failed: " + repr(prelaunch))
    observed = prelaunch.get("observed", {{}})

    binding = policy["tcb_execution"]
    launcher_path = Path(binding["launcher_path"])
    launcher_fd, launcher_hash, _size = backend._open_verified_root_owned_file(
        launcher_path, label="runtime setuid clone3 launcher", max_size=4 * 1024 * 1024
    )
    if launcher_hash != binding["launcher_sha256"]:
        raise RuntimeError("runtime launcher hash differs from TCB pin")
    executable_fd = os.open("/usr/bin/sleep", os.O_RDONLY | getattr(os, "O_CLOEXEC", 0))
    worker = launch_with_native_clone3(
        launcher_path=str(launcher_path),
        launcher_fd=launcher_fd,
        cgroup_fd=remote.leaf_fd,
        executable_fd=executable_fd,
        argv=["/usr/bin/sleep", "45"],
        uid=remote.worker_uid,
        gid=remote.worker_gid,
        keep_fds=(),
        env={{"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C"}},
    )
    status = Path(f"/proc/{{worker.pid}}/status").read_text(encoding="ascii")
    uid_line = next(line for line in status.splitlines() if line.startswith("Uid:"))
    observed_host_uid = int(uid_line.split()[1], 10)
    if observed_host_uid != remote.worker_uid:
        raise RuntimeError(
            f"clone3 child host UID mismatch: expected={{remote.worker_uid}} actual={{observed_host_uid}}"
        )
    report = {{
        "backend_pid": os.getpid(),
        "backend_uid": os.getuid(),
        "backend_gid": os.getgid(),
        "leaf_fd": remote.leaf_fd,
        "leaf_path": str(remote.leaf_path),
        "worker_pid": worker.pid,
        "worker_uid": remote.worker_uid,
        "worker_gid": remote.worker_gid,
        "run_id": run_id,
        "payload_digest": remote.identity.payload_digest,
        "payload_identity_match": True,
        "unit_name": remote.identity.unit_name,
        "invocation_id": remote.identity.invocation_id,
        "prelaunch": prelaunch,
        "unit_root_controls": observed,
        "resource_control_root": str(Path("/sys/fs/cgroup") / remote.identity.control_group.lstrip("/")),
        "delegated_parent_path": str(Path("/sys/fs/cgroup") / remote.identity.delegated_parent.lstrip("/")),
        "backend_owner": policy["backend_owner"],
    }}
    Path({str(ready)!r}).write_text(json.dumps(report, sort_keys=True), encoding="utf-8")
    deadline = time.monotonic() + 40
    while not Path({str(go)!r}).exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if not Path({str(go)!r}).exists():
        raise TimeoutError("root test controller did not release backend probe")

    ping = client.ping()
    if run_id not in ping.get("active_run_ids", []):
        raise RuntimeError("TCB did not retain/adopt the live run after daemon restart")
    statuses = [item.get("status") for item in ping.get("startup_recovery", [])]
    if "ADOPTED_LIVE_OWNER" not in statuses:
        raise RuntimeError("TCB restart did not report ADOPTED_LIVE_OWNER: " + repr(statuses))
    poller = select.poll()
    poller.register(worker.pidfd, select.POLLIN)
    if poller.poll(0):
        raise RuntimeError("worker pidfd became readable during TCB daemon restart")

    final = client.finalize(remote, timeout_seconds=8.0)
    worker.wait(timeout=15)
    observation = final.get("observation", {{}})
    verdict = final.get("verdict", {{}})
    if verdict.get("status") != "VERIFIED" or verdict.get("code") != "RUN_ENVELOPE_CLOSED":
        raise RuntimeError("TCB did not close the run envelope: " + repr(verdict))
    for required in (
        "process_enumeration_complete", "process_set_empty",
        "resource_policy_verified", "confinement_policy_preserved",
        "enrollment_record_verified", "cgroup_root_removed",
        "cgroup_root_identity_verified", "subtree_removal_evidence_verified",
        "observer_authoritative",
    ):
        if observation.get(required) is not True:
            raise RuntimeError(f"TCB final observation is not closed for {{required}}: " + repr(observation))
    result = {{
        "ok": final.get("ok"),
        "verdict": final.get("verdict"),
        "observation": observation,
        "attestation_bundle_present": "attestation_bundle" in final,
        "worker_pidfd_closed_after_finalize": worker.pidfd < 0,
        "restart_active_run_ids": ping.get("active_run_ids", []),
        "restart_recovery": ping.get("startup_recovery", []),
    }}
    Path({str(final_path)!r}).write_text(json.dumps(result, sort_keys=True), encoding="utf-8")
finally:
    if worker is not None:
        try:
            if worker.poll() is None:
                worker.kill()
            worker.wait(timeout=5)
        except Exception:
            pass
        worker.close()
    for fd in (launcher_fd, executable_fd):
        if fd is not None:
            try: os.close(fd)
            except OSError: pass
    remote.close()
'''


def worker_attack_source() -> str:
    return r'''
import ctypes, errno, json, os, sys
pid, leaf_fd, leaf_path, resource_root, parent_path = int(sys.argv[1]), int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
result = {
    "uid": os.getuid(), "resource_root": {}, "leaf": {},
    "delegated_parent": {}, "sibling_mkdir": {}, "proc_fd": {}, "pidfd_getfd": {}
}
for name in ("memory.max", "pids.max", "cpu.max"):
    try:
        fd = os.open(os.path.join(resource_root, name), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
        os.close(fd)
        result["resource_root"][name] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
    except OSError as exc:
        result["resource_root"][name] = {
            "status": "DENIED", "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
        }
try:
    fd = os.open(os.path.join(leaf_path, "cgroup.procs"), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
    os.close(fd)
    result["leaf"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
except OSError as exc:
    result["leaf"]["cgroup.procs"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }

# A hostile worker must not write into the delegated parent or create a sibling
# cgroup, even though it is already running inside the enrolled unit subtree.
try:
    fd = os.open(os.path.join(parent_path, "cgroup.procs"), os.O_WRONLY | getattr(os, "O_CLOEXEC", 0))
    os.close(fd)
    result["delegated_parent"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
except OSError as exc:
    result["delegated_parent"]["cgroup.procs"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }
sibling_path = os.path.join(parent_path, f"frontier-worker-sibling-{pid}")
try:
    os.mkdir(sibling_path, mode=0o700)
    result["sibling_mkdir"] = {"status": "CREATED_UNEXPECTED", "errno": 0}
    try:
        os.rmdir(sibling_path)
    except OSError as cleanup_exc:
        result["sibling_mkdir"]["cleanup_errno"] = cleanup_exc.errno
except OSError as exc:
    result["sibling_mkdir"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }

try:
    dfd = os.open(
        f"/proc/{pid}/fd/{leaf_fd}",
        os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_CLOEXEC", 0),
    )
except OSError as exc:
    result["proc_fd"]["directory"] = {
        "status": "DENIED", "errno": exc.errno,
        "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
    }
else:
    result["proc_fd"]["directory"] = {"status": "OPENED", "errno": 0}
    try:
        fd = os.open("cgroup.procs", os.O_WRONLY | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
        os.close(fd)
        result["proc_fd"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
    except OSError as exc:
        result["proc_fd"]["cgroup.procs"] = {
            "status": "DENIED", "errno": exc.errno,
            "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
        }
    os.close(dfd)
pidfd = os.pidfd_open(pid, 0) if hasattr(os, "pidfd_open") else -1
if pidfd < 0:
    result["pidfd_getfd"]["status"] = "UNAVAILABLE"
else:
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        duplicated = libc.syscall(438, pidfd, leaf_fd, 0)
        if duplicated < 0:
            err = ctypes.get_errno()
            result["pidfd_getfd"] = {
                "status": "DENIED", "errno": err,
                "errno_name": errno.errorcode.get(err, "UNKNOWN"),
            }
        else:
            result["pidfd_getfd"]["status"] = "FD_DUPLICATED"
            try:
                fd = os.open("cgroup.procs", os.O_WRONLY | getattr(os, "O_CLOEXEC", 0), dir_fd=duplicated)
                os.close(fd)
                result["pidfd_getfd"]["cgroup.procs"] = {"status": "WRITE_OPEN_ALLOWED", "errno": 0}
            except OSError as exc:
                result["pidfd_getfd"]["cgroup.procs"] = {
                    "status": "DENIED", "errno": exc.errno,
                    "errno_name": errno.errorcode.get(exc.errno, "UNKNOWN"),
                }
            os.close(duplicated)
    finally:
        os.close(pidfd)
print(json.dumps(result, sort_keys=True))
'''

def main():
    # Executed as ci/<script>.py, so the repository root is not on sys.path.
    sys.path.insert(0, str(REPO))
    if os.geteuid() != 0:
        raise RuntimeError("must run as root")
    if RUNUSER is None:
        raise RuntimeError("util-linux runuser is required for distinct-UID runtime probes")
    if not Path("/run/systemd/system").is_dir():
        raise RuntimeError("BLOCKED: systemd is not PID 1 on this runner")
    if not Path("/sys/fs/cgroup/cgroup.controllers").is_file():
        raise RuntimeError("BLOCKED: unified cgroup v2 is unavailable")

    token = uuid.uuid4().hex[:10]
    names = ("frontier-tcb", "frontier-backend", "frontier-worker")
    ids = allocate_ids()
    service = f"frontier-tcb-runtime-{token}.service"
    outside_unit = f"frontier-deny-{token}.service"
    service_path = Path("/etc/systemd/system") / service
    run_template_path = Path("/etc/systemd/system/frontier-run@.service")
    rule_path = Path(f"/etc/polkit-1/rules.d/50-frontier-tcb-runtime-{token}.rules")
    config_dir = Path("/etc/frontier-tcb")
    state_dir = Path("/var/lib/frontier-tcb")
    socket_path = Path("/run/frontier-tcb/control.sock")
    repo_path = Path(f"/opt/frontier-tcb-runtime-{token}")
    venv_path = Path(f"/opt/frontier-tcb-venv-{token}")
    libexec = Path(f"/usr/libexec/frontier-tcb-runtime-{token}")
    runtime = Path(tempfile.mkdtemp(prefix=f"frontier-tcb-runtime-{token}-", dir="/var/tmp"))
    created_accounts = []
    backend_proc = None
    started_units = []
    evidence = {
        "schema": "FRONTIER-TCB-RUNTIME-DEPLOYMENT-2",
        "status": "IN_PROGRESS",
        "service": service,
        "outside_unit": outside_unit,
        "run_id": "run-" + uuid.uuid4().hex[:24],
    }
    try:
        for name, uid in zip(names, ids):
            account_create(name, uid)
            created_accounts.append(name)
        tcb = pwd.getpwnam("frontier-tcb")
        backend = pwd.getpwnam("frontier-backend")
        worker = pwd.getpwnam("frontier-worker")

        if config_dir.exists() or state_dir.exists() or Path("/run/frontier-tcb").exists() or run_template_path.exists():
            raise RuntimeError("pre-existing FRONTIER TCB deployment paths; refusing to overwrite")
        config_dir.mkdir(mode=0o755)
        os.chown(config_dir, 0, 0)
        os.chmod(config_dir, 0o755)
        state_dir.mkdir(mode=0o700)
        os.chown(state_dir, tcb.pw_uid, tcb.pw_gid)
        os.chmod(state_dir, 0o700)

        shutil.copytree(
            REPO, repo_path,
            ignore=shutil.ignore_patterns(
                ".git", ".venv", "evidence", "__pycache__", ".pytest_cache",
                ".mypy_cache", ".ruff_cache",
            ),
        )
        for current, dirs, files in os.walk(repo_path):
            os.chown(current, 0, 0)
            os.chmod(current, 0o755)
            for filename in files:
                path = Path(current) / filename
                os.chown(path, 0, 0)
                os.chmod(path, 0o644)

        run(["python3", "-m", "venv", str(venv_path)])
        python = venv_path / "bin/python"
        run([str(python), "-m", "pip", "install", "--disable-pip-version-check", "cryptography==45.0.7"])

        libexec.mkdir(mode=0o755, parents=True)
        launcher = libexec / "frontier-clone3-launcher"
        run([
            "cc", "-O2", "-Wall", "-Wextra", "-Werror",
            f"-DFRONTIER_BACKEND_UID={backend.pw_uid}",
            f"-DFRONTIER_BACKEND_GID={backend.pw_gid}",
            f"-DFRONTIER_WORKER_UID={worker.pw_uid}",
            f"-DFRONTIER_WORKER_GID={worker.pw_gid}",
            "-o", str(launcher),
            str(repo_path / "sandbox/frontier_clone3_launcher.c"),
        ])
        os.chown(launcher, 0, 0)
        os.chmod(launcher, 0o4755)
        launcher_hash = hashlib.sha256(launcher.read_bytes()).hexdigest()

        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from sandbox.tcb_ed25519 import public_key_fingerprint

        private_key = Ed25519PrivateKey.generate()
        private_raw = private_key.private_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PrivateFormat.Raw,
            encryption_algorithm=serialization.NoEncryption(),
        )
        fingerprint = public_key_fingerprint(private_key.public_key())
        write(
            state_dir / "ed25519-private.raw",
            private_raw, 0o400, tcb.pw_uid, tcb.pw_gid,
        )
        daemon_config = {
            "tcb_uid": tcb.pw_uid,
            "tcb_gid": tcb.pw_gid,
            "backend_uid": backend.pw_uid,
            "backend_gid": backend.pw_gid,
            "worker_uid": worker.pw_uid,
            "worker_gid": worker.pw_gid,
            "allowed_client_uids": [backend.pw_uid],
            "socket_path": str(socket_path),
            "private_key_path": str(state_dir / "ed25519-private.raw"),
            "key_id": f"frontier-rt-{token}",
            "expected_public_key_fingerprint": fingerprint,
            "state_dir": str(state_dir),
            "launcher_path": str(launcher),
            "launcher_sha256": launcher_hash,
            "cgroup_root": "/sys/fs/cgroup",
            "systemctl": "/usr/bin/systemctl",
        }
        write(
            config_dir / "config.json",
            json.dumps(daemon_config, sort_keys=True, separators=(",", ":")).encode(),
            0o400, tcb.pw_uid, tcb.pw_gid,
        )
        backend_config = {
            "schema": "frontier-backend-tcb-config-v1",
            "socket_path": str(socket_path),
            "tcb_uid": tcb.pw_uid,
            "public_key_fingerprint": fingerprint,
        }
        write(
            config_dir / "backend.json",
            json.dumps(backend_config, sort_keys=True, separators=(",", ":")).encode(),
            0o644, 0, 0,
        )

        wrapper = (
            "#!/bin/sh\n"
            f"cd {repo_path}\n"
            f"exec {venv_path}/bin/python -m sandbox.systemd_tcb_daemon\n"
        ).encode()
        wrapper_path = libexec / "daemon-wrapper"
        write(wrapper_path, wrapper, 0o755, 0, 0)
        service_source = (REPO / "systemd/frontier-tcb.service").read_text(encoding="utf-8")
        service_source = service_source.replace(
            "WorkingDirectory=/opt/frontier", f"WorkingDirectory={repo_path}"
        ).replace(
            "ExecStart=/usr/libexec/frontier-tcb-daemon", f"ExecStart={wrapper_path}"
        )
        write(service_path, service_source.encode(), 0o644, 0, 0)
        template_source = (REPO / "systemd/frontier-run@.service").read_bytes()
        write(run_template_path, template_source, 0o644, 0, 0)

        rule_source = (REPO / "polkit/50-frontier-tcb.rules").read_bytes()
        write(rule_path, rule_source, 0o644, 0, 0)

        run(["systemctl", "start", "dbus.service"], check=False)
        run(["systemctl", "start", "polkit.service"], check=False)
        run(["systemctl", "daemon-reload"])
        run(["systemctl", "restart", "polkit.service"])
        run(["systemctl", "start", service], timeout=25)
        started_units.append(service)
        wait_socket(socket_path, service)
        evidence["accounts"] = {
            name: {"uid": pwd.getpwnam(name).pw_uid, "gid": pwd.getpwnam(name).pw_gid}
            for name in names
        }
        evidence["service_active"] = run(["systemctl", "is-active", service]).stdout.strip()
        evidence["root_owned_backend_config"] = {
            "owner_uid": (config_dir / "backend.json").stat().st_uid,
            "mode": oct((config_dir / "backend.json").stat().st_mode & 0o777),
            "sha256": hashlib.sha256((config_dir / "backend.json").read_bytes()).hexdigest(),
        }

        socket_parent_stat = socket_path.parent.stat()
        socket_stat = socket_path.lstat()
        evidence["tcb_socket_permissions"] = {
            "parent_uid": socket_parent_stat.st_uid,
            "parent_mode": oct(socket_parent_stat.st_mode & 0o777),
            "socket_uid": socket_stat.st_uid,
            "socket_gid": socket_stat.st_gid,
            "socket_mode": oct(socket_stat.st_mode & 0o777),
        }
        if (
            socket_parent_stat.st_uid != tcb.pw_uid
            or (socket_parent_stat.st_mode & 0o777) != 0o711
            or socket_stat.st_uid != tcb.pw_uid
            or socket_stat.st_gid != backend.pw_gid
            or (socket_stat.st_mode & 0o777) != 0o660
        ):
            raise RuntimeError("TCB socket directory/socket DAC policy differs from backend-only contract")

        worker_socket_probe = run([
            RUNUSER, "-u", "frontier-worker", "--", str(python), "-c",
            "import errno,socket,sys\n"
            "s=socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET)\n"
            "try:\n s.connect(sys.argv[1])\n"
            "except OSError as e:\n sys.exit(0 if e.errno == errno.EACCES else 4)\n"
            "else:\n sys.exit(5)",
            str(socket_path),
        ], check=False, timeout=8)
        evidence["rt65_worker_tcb_socket_access"] = {
            "returncode": worker_socket_probe.returncode,
            "stderr": worker_socket_probe.stderr[-500:],
        }
        if worker_socket_probe.returncode != 0:
            raise RuntimeError("untrusted worker could access or unexpectedly fail on TCB socket: "
                               + worker_socket_probe.stderr[-1000:])

        os.chown(runtime, backend.pw_uid, backend.pw_gid)
        os.chmod(runtime, 0o755)
        ready = runtime / "ready.json"
        go = runtime / "go"
        final_path = runtime / "final.json"
        backend_script = runtime / "backend_probe.py"
        write(
            backend_script,
            backend_probe_source(repo_path, runtime, ready, go, final_path, evidence["run_id"]).encode(),
            0o644, 0, 0,
        )
        attack_script = runtime / "worker_attack.py"
        write(attack_script, worker_attack_source().encode(), 0o644, 0, 0)

        # RT-67: strict mode must ignore/reject any inherited environment trust anchor.
        override_env = {
            "PATH": "/usr/bin:/bin",
            "FRONTIER_TCB_SOCKET": "/run/attacker/control.sock",
        }
        override_script = runtime / "rt67_override_probe.py"
        override_source = (
            "import sys\n"
            f"sys.path.insert(0, {str(repo_path)!r})\n"
            "from sandbox.execution_backend import SandboxExecutionBackend, SandboxUnavailable\n"
            "try:\n"
            "    SandboxExecutionBackend(object(), require_external_tcb=True)\n"
            "except SandboxUnavailable as exc:\n"
            "    raise SystemExit(0 if 'environment-based TCB trust-anchor override' in str(exc) else 4)\n"
            "raise SystemExit(5)\n"
        )
        write(override_script, override_source.encode(), 0o644, 0, 0)
        override = run([
            RUNUSER, "-u", "frontier-backend", "--", str(python), str(override_script),
        ], check=False, env=override_env)
        if override.returncode != 0:
            raise RuntimeError("RT-67 environment trust-anchor override was not blocked: " + override.stderr[-2000:])
        evidence["rt67_env_override"] = "BLOCKED_AS_EXPECTED"

        backend_env = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C"}
        backend_proc = subprocess.Popen(
            [RUNUSER, "-u", "frontier-backend", "--", str(python), str(backend_script)],
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, encoding="utf-8", errors="replace", env=backend_env,
        )
        deadline = time.monotonic() + 45
        while time.monotonic() < deadline and not ready.is_file():
            if backend_proc.poll() is not None:
                out, err = backend_proc.communicate()
                raise RuntimeError(f"backend enrollment/clone3 probe exited early\n{out}\n{err}")
            time.sleep(0.1)
        if not ready.is_file():
            raise TimeoutError("backend did not publish live run/worker probe")
        report = json.loads(ready.read_text(encoding="utf-8"))
        evidence["backend_enrollment"] = {
            "backend_pid": report["backend_pid"],
            "backend_uid": report["backend_uid"],
            "backend_gid": report["backend_gid"],
            "worker_pid": report["worker_pid"],
            "worker_uid": report["worker_uid"],
            "worker_gid": report["worker_gid"],
            "run_id": report["run_id"],
            "unit_name": report["unit_name"],
            "payload_digest": report["payload_digest"],
            "payload_identity_match": report["payload_identity_match"],
            "prelaunch": report["prelaunch"],
            "unit_root_controls": report["unit_root_controls"],
        }
        if report["prelaunch"].get("verified") is not True:
            raise RuntimeError("TCB policy readback did not pass: " + json.dumps(report["prelaunch"]))

        # RT-65: as the distinct worker UID, write-open attempts must fail both
        # directly and through /proc/<backend-pid>/fd/<leaf-fd>.
        attack = run([
            RUNUSER, "-u", "frontier-worker", "--", str(python),
            str(attack_script), str(report["backend_pid"]),
            str(report["leaf_fd"]), report["leaf_path"], report["resource_control_root"],
            report["delegated_parent_path"],
        ])
        attack_result = json.loads(attack.stdout.strip())
        evidence["rt65_worker_dac_probe"] = attack_result
        for name in ("memory.max", "pids.max", "cpu.max"):
            item = attack_result.get("resource_root", {}).get(name)
            if (
                not isinstance(item, dict)
                or item.get("status") != "DENIED"
                or item.get("errno") not in (errno.EACCES, errno.EPERM)
            ):
                raise RuntimeError(f"direct worker write-open was not denied for unit-root {name}: {item}")
        leaf_direct = attack_result.get("leaf", {}).get("cgroup.procs")
        if (
            not isinstance(leaf_direct, dict)
            or leaf_direct.get("status") != "DENIED"
            or leaf_direct.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker could write backend-owned init cgroup.procs: " + repr(leaf_direct))

        parent_procs = attack_result.get("delegated_parent", {}).get("cgroup.procs")
        if (
            not isinstance(parent_procs, dict)
            or parent_procs.get("status") != "DENIED"
            or parent_procs.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker could write delegated-parent cgroup.procs: " + repr(parent_procs))
        sibling_mkdir = attack_result.get("sibling_mkdir", {})
        if (
            not isinstance(sibling_mkdir, dict)
            or sibling_mkdir.get("status") != "DENIED"
            or sibling_mkdir.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker could create a sibling cgroup: " + repr(sibling_mkdir))

        proc_directory = attack_result.get("proc_fd", {}).get("directory", {})
        if proc_directory.get("status") == "OPENED":
            for name in ("cgroup.procs",):
                item = attack_result.get("proc_fd", {}).get(name)
                if (
                    not isinstance(item, dict)
                    or item.get("status") != "DENIED"
                    or item.get("errno") not in (errno.EACCES, errno.EPERM)
                ):
                    raise RuntimeError(
                        f"worker write-open through /proc FD was not denied for {name}: {item}"
                    )
        elif (
            proc_directory.get("status") != "DENIED"
            or proc_directory.get("errno") not in (errno.EACCES, errno.EPERM)
        ):
            raise RuntimeError("worker /proc FD directory access was not explicitly denied")

        pidfd_result = attack_result.get("pidfd_getfd", {})
        if pidfd_result.get("status") == "DENIED":
            if pidfd_result.get("errno") not in (errno.EACCES, errno.EPERM):
                raise RuntimeError("pidfd_getfd failed with an unexpected errno: " + repr(pidfd_result))
        elif pidfd_result.get("status") == "FD_DUPLICATED":
            for name in ("cgroup.procs",):
                item = pidfd_result.get(name)
                if (
                    not isinstance(item, dict)
                    or item.get("status") != "DENIED"
                    or item.get("errno") not in (errno.EACCES, errno.EPERM)
                ):
                    raise RuntimeError(
                        f"worker write-open through pidfd_getfd was not denied for {name}: {item}"
                    )
        else:
            raise RuntimeError("pidfd_getfd path was not actually exercised: " + repr(pidfd_result))

        # Backend is not authorized to change the TCB-owned transient unit properties.
        change = run([
            RUNUSER, "-u", "frontier-backend", "--", "/usr/bin/systemctl",
            "set-property", report["unit_name"], "MemoryMax=268435456",
        ], check=False, timeout=10)
        evidence["rt65_backend_unit_property_change"] = {
            "returncode": change.returncode,
            "stderr": change.stderr[-1000:],
        }
        if change.returncode == 0:
            raise RuntimeError("backend unexpectedly changed TCB-owned systemd unit MemoryMax")

        # Polkit negative control: TCB is not allowed to stop an unrelated unit.
        run([
            "systemd-run", "--quiet", "--no-block", "--collect",
            f"--unit={outside_unit}", "--property=Type=exec",
            "--property=User=nobody", "/usr/bin/sleep", "infinity",
        ])
        started_units.append(outside_unit)
        denied = run([
            RUNUSER, "-u", "frontier-tcb", "--",
            "/usr/bin/systemctl", "stop", outside_unit,
        ], check=False, timeout=10)
        outside_state = run(["systemctl", "is-active", outside_unit], check=False).stdout.strip()
        evidence["polkit_outside_prefix_negative_control"] = {
            "returncode": denied.returncode,
            "stderr": denied.stderr[-1000:],
            "unit_state": outside_state,
        }
        if denied.returncode == 0 or outside_state != "active":
            raise RuntimeError("polkit did not deny TCB stop outside reserved run-unit prefix")

        # RT-66: restart the daemon while its backend owner and worker are live.
        run(["systemctl", "restart", service], timeout=30)
        wait_socket(socket_path, service, timeout=30)
        go.touch(mode=0o444)
        out, err = backend_proc.communicate(timeout=45)
        if backend_proc.returncode != 0:
            raise RuntimeError(f"backend post-restart/finalize failed\n{out}\n{err}")
        if not final_path.is_file():
            raise RuntimeError("backend did not persist final TCB attestation")
        final = json.loads(final_path.read_text(encoding="utf-8"))
        evidence["rt66_daemon_restart_adoption"] = {
            "active_run_ids": final.get("restart_active_run_ids"),
            "startup_recovery": final.get("restart_recovery"),
            "worker_pidfd_closed_after_finalize": final.get("worker_pidfd_closed_after_finalize"),
        }
        evidence["final_observation"] = final.get("observation", {})
        evidence["final_verdict"] = final.get("verdict", {})
        if final.get("ok") is not True or final.get("attestation_bundle_present") is not True:
            raise RuntimeError("TCB did not return a signed finalization bundle")
        verdict = final.get("verdict", {})
        if verdict.get("status") != "VERIFIED" or verdict.get("code") != "RUN_ENVELOPE_CLOSED":
            raise RuntimeError("TCB attestation verdict is not VERIFIED: " + repr(verdict))
        observation = final.get("observation", {})
        if observation.get("cgroup_root_removed") is not True:
            raise RuntimeError("TCB did not prove run cgroup root removal")
        if observation.get("resource_policy_verified") is not True:
            raise RuntimeError("TCB did not preserve resource-policy verification through restart")
        if observation.get("confinement_policy_preserved") is not True:
            raise RuntimeError("TCB did not prove confinement policy was preserved")
        if observation.get("enrollment_record_verified") is not True:
            raise RuntimeError("TCB did not authenticate persisted enrollment evidence")
        if observation.get("enrollment_record_verified") is not True:
            raise RuntimeError("TCB did not verify persisted enrollment record")
        if not any(
            item.get("status") == "ADOPTED_LIVE_OWNER"
            for item in final.get("restart_recovery", [])
        ):
            raise RuntimeError("live backend run was not adopted during daemon restart")
        evidence["status"] = "PASS"
    finally:
        if backend_proc is not None and backend_proc.poll() is None:
            backend_proc.terminate()
            try:
                backend_proc.wait(timeout=5)
            except Exception:
                backend_proc.kill()
        for unit in (evidence.get("run_id") and f"frontier-run@{evidence['run_id']}.service", outside_unit, service):
            if unit:
                run(["systemctl", "stop", unit], check=False, timeout=12)
        rule_path.unlink(missing_ok=True)
        service_path.unlink(missing_ok=True)
        run_template_path.unlink(missing_ok=True)
        run(["systemctl", "daemon-reload"], check=False)
        wrapper_path = libexec / "daemon-wrapper"
        wrapper_path.unlink(missing_ok=True)
        shutil.rmtree(libexec, ignore_errors=True)
        shutil.rmtree(repo_path, ignore_errors=True)
        shutil.rmtree(venv_path, ignore_errors=True)
        shutil.rmtree(state_dir, ignore_errors=True)
        shutil.rmtree(config_dir, ignore_errors=True)
        shutil.rmtree(runtime, ignore_errors=True)
        for name in reversed(created_accounts):
            account_remove(name)
        run(["systemctl", "restart", "polkit.service"], check=False, timeout=15)
        evidence["cleanup_complete"] = True
        EVIDENCE.parent.mkdir(parents=True, exist_ok=True)
        EVIDENCE.write_text(json.dumps(evidence, sort_keys=True, indent=2) + "\n", encoding="utf-8")
        print(json.dumps(evidence, sort_keys=True, indent=2))


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print(f"FRONTIER_TCB_RUNTIME_DEPLOYMENT=BLOCKED {type(exc).__name__}: {exc}", file=sys.stderr)
        traceback.print_exc()
        raise SystemExit(2)
