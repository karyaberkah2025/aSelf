from __future__ import annotations

import os

import pytest

from sandbox.systemd_tcb_controller import (
    SystemdTcbController,
    SystemdTcbLimits,
    TcbBlocked,
)
from sandbox.execution_backend import SandboxLimits


def test_tcb_limits_reject_nonpositive_and_non_integer_values():
    with pytest.raises(ValueError):
        SystemdTcbLimits(tasks_max=0).validate()
    with pytest.raises(ValueError):
        SystemdTcbLimits(memory_max_bytes=True).validate()


def test_worker_must_not_share_tcb_uid_or_gid():
    with pytest.raises(ValueError, match="distinct UID and GID"):
        SystemdTcbController(
            tcb_uid=os.getuid(),
            tcb_gid=os.getgid(),
            worker_uid=os.getuid(),
            worker_gid=os.getgid() + 1,
            backend_uid=os.getuid() + 2,
            backend_gid=os.getgid() + 2,
            private_key_path="/not/opened",
            key_id="tcb-test",
            expected_public_key_fingerprint="a" * 64,
            state_dir="/not/opened",
            launcher_path="/not/opened",
            launcher_sha256="b" * 64,
        )


def test_run_unit_name_is_strictly_scoped():
    controller = object.__new__(SystemdTcbController)
    assert controller._unit_name("run-" + "a" * 24) == (
        "frontier-run@run-" + "a" * 24 + ".service"
    )
    with pytest.raises(ValueError):
        controller._unit_name("attacker.service")


def test_tcb_policy_digest_binds_unit_policy_worker_and_launcher():
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001
    controller.launcher_sha256 = "c" * 64
    controller.launcher_path = "/usr/libexec/frontier/frontier-clone3-launcher"
    manifest = {
        "schema_version": 1,
        "bwrap_binary_sha256": "a" * 64,
        "bwrap_argv": [],
        "helper_argv": [],
        "worker_interpreter_argv": [],
        "mount_layout": [],
        "namespace_flags": [],
        "uid": 65534,
        "gid": 65534,
        "seccomp_bwrap_sha256": "b" * 64,
        "seccomp_worker_sha256": "c" * 64,
        "seccomp_filter_mode": "strict",
        "seccomp_layers": [],
        "no_new_privs": True,
        "cgroup_controllers": {},
        "rlimits": {},
        "rlimits_inherited": {},
        "runtime_limits": {},
        "enforcement_status": {},
        "apparmor_profile": "UNVERIFIED",
        "cgroup_bpf_policy_sha256": "UNVERIFIED",
        "helper_sha256": "d" * 64,
        "worker_bootstrap_sha256": "e" * 64,
        "interpreter_sha256": "f" * 64,
        "payload_binding": {
            "schema": "frontier-payload-binding-v1",
            "source_sha256": "1" * 64,
            "source_size": 7,
            "input_sha256": "2" * 64,
            "input_size": 2,
            "payload_sha256": "3" * 64,
            "payload_size": 64,
        },
        "backend_owner": {
            "pid": 12345,
            "uid": 1001,
            "gid": 1001,
            "process_start_time": "123",
            "boot_id": "11111111-2222-3333-4444-555555555555",
        },
        **controller.policy_binding(),
    }
    first, policy = controller._canonical_policy_digest(manifest)
    changed = dict(manifest)
    changed["uid"] = 65533
    second, _ = controller._canonical_policy_digest(changed)
    assert first != second
    assert policy["Type"] == "exec"
    assert policy["Restart"] == "no"
    assert policy["Delegate"] == "yes"
    assert policy["DelegateSubgroup"] == "init"
    assert policy["KillMode"] == "control-group"
    assert manifest["systemd_unit_policy"]["User"] == "frontier-backend"


def test_run_template_pins_one_shot_control_group_lifecycle():
    from pathlib import Path

    unit = (Path(__file__).resolve().parents[1] / "systemd/frontier-run@.service").read_text(
        encoding="utf-8"
    )
    assert "Type=exec" in unit
    assert "Restart=no" in unit
    assert "KillMode=control-group" in unit
    assert "OOMPolicy=kill" in unit
    assert "ExecStart=/usr/bin/sleep infinity" in unit
    assert "MainPID must never be treated as worker identity" in unit


def test_host_cgroup_tree_proves_worker_cannot_write_outside_envelope():
    from pathlib import Path

    cgroup_root = Path("/sys/fs/cgroup")
    if not (cgroup_root / "system.slice").is_dir():
        pytest.skip("host does not expose the expected system.slice cgroup tree")
    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001
    assert controller._verify_worker_dac_containment(
        cgroup_root / "system.slice"
    ) is True


def test_worker_dac_closure_premise_rejects_writable_sibling_cgroup(tmp_path):
    from pathlib import Path

    cgroup_root = tmp_path / "cgroup"
    parent = cgroup_root / "system.slice"
    root = parent / ("frontier-run@run-" + "a" * 24 + ".service")
    leaf = root / "init"
    sibling = parent / "other.service"
    for directory in (cgroup_root, parent, root, leaf, sibling):
        directory.mkdir(parents=True, exist_ok=True, mode=0o755)
        (directory / "cgroup.procs").write_text("", encoding="ascii")
        (directory / "cgroup.procs").chmod(0o644)

    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001

    assert controller._verify_worker_dac_containment(parent, root, leaf) is True
    (sibling / "cgroup.procs").chmod(0o666)
    assert controller._verify_worker_dac_containment(parent, root, leaf) is False


def test_worker_dac_closure_premise_rejects_writable_ancestor_directory(tmp_path):
    cgroup_root = tmp_path / "cgroup"
    parent = cgroup_root / "system.slice"
    root = parent / ("frontier-run@run-" + "b" * 24 + ".service")
    leaf = root / "init"
    for directory in (cgroup_root, parent, root, leaf):
        directory.mkdir(parents=True, exist_ok=True, mode=0o755)
        (directory / "cgroup.procs").write_text("", encoding="ascii")
        (directory / "cgroup.procs").chmod(0o644)

    controller = object.__new__(SystemdTcbController)
    controller.cgroup_root = cgroup_root
    controller.worker_uid = 65534
    controller.worker_gid = 65534
    controller.backend_uid = 1001
    controller.backend_gid = 1001

    assert controller._verify_worker_dac_containment(parent, root, leaf) is True
    parent.chmod(0o777)
    assert controller._verify_worker_dac_containment(parent, root, leaf) is False


def test_tcb_owns_resource_controls_at_unit_root_not_init_leaf(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "a" * 24
    root = tmp_path / "frontier-run@unit.service"
    leaf = root / "init"
    root.mkdir()
    leaf.mkdir()
    root_values = {
        "memory.max": str(SandboxLimits().memory_max_bytes),
        "pids.max": str(SandboxLimits().pids_max),
        "cpu.max": f"{SandboxLimits().cpu_quota_us} {SandboxLimits().cpu_period_us}",
        "memory.oom.group": "1",
    }
    for name, value in root_values.items():
        (root / name).write_text(value + "\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")

    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(run_id=run_id),
        root_pin=pin,
        leaf_fd=leaf_fd,
        leaf_path=leaf,
        policy_manifest={"cgroup_controllers": {
            "memory.max": SandboxLimits().memory_max_bytes,
            "pids.max": SandboxLimits().pids_max,
            "cpu.max": {"quota_us": SandboxLimits().cpu_quota_us,
                        "period_us": SandboxLimits().cpu_period_us},
            "memory.oom.group": True,
        }},
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits(
        tasks_max=SandboxLimits().pids_max,
        memory_max_bytes=SandboxLimits().memory_max_bytes,
    )
    controller._runs = {run_id: handle}
    handle.identity.unit_name = "frontier-run@unit.service"
    handle.unit_policy = {
        "Type": "exec",
        "Restart": "no",
        "User": "frontier-backend",
        "Slice": "system.slice",
        "Group": "frontier-backend",
        "Delegate": "yes",
        "DelegateSubgroup": "init",
        "KillMode": "control-group",
        "TimeoutStopUSec": "5s",
        "TasksMax": str(SandboxLimits().pids_max),
        "MemoryMax": str(SandboxLimits().memory_max_bytes),
        "RuntimeMaxUSec": "2min",
        "OOMPolicy": "kill",
    }
    controller._show = lambda unit, name, check=False: handle.unit_policy[name]
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is True
        assert result["authority"] == "systemd-unit-cgroup-root"
        assert result["observed"] == root_values
        assert not (leaf / "memory.max").exists()
        assert handle.resource_policy_verified is True
    finally:
        os.close(leaf_fd)
        os.close(root_fd)


def test_tcb_rejects_unit_root_limits_more_permissive_than_manifest(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "b" * 24
    root = tmp_path / "root"
    leaf = root / "init"
    root.mkdir()
    leaf.mkdir()
    root_values = {
        "memory.max": str(2 * SandboxLimits().memory_max_bytes),
        "pids.max": str(SandboxLimits().pids_max),
        "cpu.max": f"{SandboxLimits().cpu_quota_us} {SandboxLimits().cpu_period_us}",
        "memory.oom.group": "1",
    }
    for name, value in root_values.items():
        (root / name).write_text(value + "\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")

    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(run_id=run_id),
        root_pin=pin,
        leaf_fd=leaf_fd,
        leaf_path=leaf,
        policy_manifest={"cgroup_controllers": {
            "memory.max": SandboxLimits().memory_max_bytes,
            "pids.max": SandboxLimits().pids_max,
            "cpu.max": {"quota_us": SandboxLimits().cpu_quota_us,
                        "period_us": SandboxLimits().cpu_period_us},
            "memory.oom.group": True,
        }},
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller._runs = {run_id: handle}
    handle.identity.unit_name = "frontier-run@unit.service"
    handle.unit_policy = {
        "User": "frontier-backend",
        "Slice": "system.slice",
        "Group": "frontier-backend",
        "Delegate": "yes",
        "DelegateSubgroup": "init",
        "KillMode": "control-group",
        "TimeoutStopUSec": "5s",
        "TasksMax": str(SandboxLimits().pids_max),
        "MemoryMax": str(SandboxLimits().memory_max_bytes),
        "RuntimeMaxUSec": "2min",
        "OOMPolicy": "kill",
    }
    controller._show = lambda unit, name, check=False: handle.unit_policy[name]
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is False
        assert result["no_more_permissive_than_requested"] is False
        assert handle.resource_policy_verified is False
    finally:
        os.close(leaf_fd)
        os.close(root_fd)



def test_tcb_rejects_systemd_unit_policy_drift_even_when_cgroup_files_match(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "c" * 24
    root = tmp_path / "root"
    leaf = root / "init"
    root.mkdir()
    leaf.mkdir()
    root_values = {
        "memory.max": str(SandboxLimits().memory_max_bytes),
        "pids.max": str(SandboxLimits().pids_max),
        "cpu.max": f"{SandboxLimits().cpu_quota_us} {SandboxLimits().cpu_period_us}",
        "memory.oom.group": "1",
    }
    for name, value in root_values.items():
        (root / name).write_text(value + "\\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    unit_policy = {"TasksMax": str(SandboxLimits().pids_max), "MemoryMax": str(SandboxLimits().memory_max_bytes)}
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(
            run_id=run_id, unit_name="frontier-run@unit.service"
        ),
        root_pin=pin,
        leaf_fd=leaf_fd,
        leaf_path=leaf,
        policy_manifest={"cgroup_controllers": {
            "memory.max": SandboxLimits().memory_max_bytes,
            "pids.max": SandboxLimits().pids_max,
            "cpu.max": {"quota_us": SandboxLimits().cpu_quota_us,
                        "period_us": SandboxLimits().cpu_period_us},
            "memory.oom.group": True,
        }},
        unit_policy=unit_policy,
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller._runs = {run_id: handle}
    controller._show = lambda unit, name, check=False: (
        "999" if name == "TasksMax" else unit_policy[name]
    )
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is False
        assert result["systemd_unit_policy_verified"] is False
        assert handle.resource_policy_verified is False
    finally:
        os.close(leaf_fd)
        os.close(root_fd)


def test_observe_after_stop_requires_job_ref_and_independent_cgroup_proof(tmp_path):
    from types import SimpleNamespace

    root = tmp_path / "run"
    root.mkdir()
    (root / "cgroup.events").write_text("populated 0\n", encoding="ascii")
    (root / "cgroup.procs").write_text("", encoding="ascii")
    (root / "pids.current").write_text("0\n", encoding="ascii")
    parent_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    proof_fds = {}
    for name in ("cgroup.events", "cgroup.procs", "pids.current"):
        fd = os.open(root / name, os.O_RDONLY)
        st = os.fstat(fd)
        proof_fds[name] = (fd, st.st_dev, st.st_ino)
    root_stat = os.fstat(root_fd)
    parent_stat = os.fstat(parent_fd)
    identity = SimpleNamespace(
        run_id="run-" + "d" * 24,
        unit_name="frontier-run@run-" + "d" * 24 + ".service",
        invocation_id="a" * 32,
        control_group="/system.slice/frontier-run@run-" + "d" * 24 + ".service",
        cgroup_dev=root_stat.st_dev, cgroup_ino=root_stat.st_ino,
        delegated_parent="/system.slice",
        parent_dev=parent_stat.st_dev, parent_ino=parent_stat.st_ino,
        policy_digest="b" * 64, enrollment_record_digest="c" * 64,
        cgroup_type="domain",
    )
    class FakeUnitPin:
        def __init__(self):
            self.closed = False
        def close(self):
            self.closed = True
    unit_pin = FakeUnitPin()
    handle = SimpleNamespace(
        identity=identity, root_pin=SimpleNamespace(fd=root_fd),
        parent_pin=SimpleNamespace(fd=parent_fd, path=tmp_path),
        root_path=root, leaf_path=root / "init",
        resource_policy_verified=True, leaf_policy_verified=True,
        closure_premise_verified=True, restart_policy="no", n_restarts=0,
        pre_stop_n_restarts=0, unit_result="success", oom_kill_count=0,
        finalizer_kill_attributed=False, unit_lease_digest="d" * 64,
        start_intent_digest="e" * 64, pre_stop_wal_digest="f" * 64,
        pre_stop_wal_sealed=True, job_result="done", unit_pin=unit_pin,
        stop_job_path="/org/freedesktop/systemd1/job/77",
        stop_job_unit=identity.unit_name, stop_job_sender=":1.42",
        stop_manager_owner=":1.42",
        cgroup_proof_fds=proof_fds, post_properties={
            "ActiveState": "inactive", "SubState": "dead",
            "InvocationID": "", "ControlGroup": "",
            "Restart": "no", "NRestarts": "0", "Result": "success",
        },
    )
    controller = SimpleNamespace(
        tcb_authority_present=True, _runs={identity.run_id: handle},
        _read_cgroup_fd_state=SystemdTcbController._read_cgroup_fd_state,
        _verify_enrollment_record=lambda _handle: True,
        _verify_handle_intent=lambda _handle: True,
        _verify_pre_stop_wal=lambda _handle: True,
        _verify_worker_dac_containment=lambda *_args: True,
    )
    try:
        complete_properties = dict(handle.post_properties)
        for missing_property in ("InvocationID", "ControlGroup"):
            handle.post_properties = dict(complete_properties)
            del handle.post_properties[missing_property]
            with pytest.raises(TcbBlocked, match="property snapshot is incomplete"):
                SystemdTcbController.observe_after_stop(controller, identity)
        handle.post_properties = complete_properties
        observation = SystemdTcbController.observe_after_stop(controller, identity)
        assert observation.termination_mode == "DIRECT"
        assert observation.invocation_id_read_status == "EMPTY"
        assert observation.cgroup_fd_state == "empty"
        assert observation.cgroup_procs_empty is True
        assert observation.pids_current == 0
        assert observation.cgroup_children_empty is True
        assert observation.systemd_job_result == "done"
        assert observation.pre_stop_wal_sealed is True
        assert observation.unit_name_single_use is True
        assert unit_pin.closed is True

        # Missing recursive/child evidence is not upgraded to DIRECT.
        handle.cgroup_proof_fds = {}
        handle.unit_pin = FakeUnitPin()
        blocked = SystemdTcbController.observe_after_stop(controller, identity)
        assert blocked.termination_mode == ""
        assert blocked.confinement_policy_preserved is False
    finally:
        for fd, _dev, _ino in proof_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        for fd in (root_fd, parent_fd):
            os.close(fd)


def test_closed_cgroup_proof_fd_is_unknown_not_dead(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    proof = root / "cgroup.events"
    proof.write_text("populated 0\\n", encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    proof_fd = os.open(proof, os.O_RDONLY)
    st = os.fstat(proof_fd)
    os.close(proof_fd)
    try:
        state, procs_empty, pids_current, children_empty = (
            SystemdTcbController._read_cgroup_fd_state(
                root_fd, {"cgroup.events": (proof_fd, st.st_dev, st.st_ino)}
            )
        )
        assert state == "unknown"
        assert procs_empty is None
        assert pids_current is None
        assert children_empty is None
    finally:
        os.close(root_fd)


def test_durable_start_intent_and_single_use_lease_precede_systemd_side_effects(tmp_path):
    import json
    import os

    state_dir = tmp_path / "tcb-state"
    state_dir.mkdir(mode=0o700)
    state_dir.chmod(0o700)
    controller = object.__new__(SystemdTcbController)
    controller.state_dir = state_dir
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._current_boot_id = lambda: "11111111-2222-3333-4444-555555555555"
    run_id = "run-" + "a" * 24
    unit = controller._unit_name(run_id)
    owner = {
        "pid": 1234, "uid": 1001, "gid": 1001,
        "process_start_time": "12345",
        "boot_id": "11111111-2222-3333-4444-555555555555",
    }
    lease_digest, intent_digest = controller._reserve_unit_name(
        run_id, unit, policy_digest="b" * 64, payload_digest="c" * 64,
        owner=owner, systemd_owner=":1.7",
    )
    assert controller._verify_unit_lease(run_id, unit, lease_digest) is True
    assert controller._verify_start_intent(
        run_id, unit, lease_digest=lease_digest, policy_digest="b" * 64,
        payload_digest="c" * 64, owner=owner, systemd_owner=":1.7",
        expected_digest=intent_digest,
    ) is True
    for suffix in ("lease.json", "start-intent.json"):
        envelope = json.loads((state_dir / f"{run_id}.{suffix}").read_text())
        record = envelope["record"]
        assert record["state"] in {"RESERVED", "START_INTENT_DURABLE"}
        st = (state_dir / f"{run_id}.{suffix}").stat(follow_symlinks=False)
        assert st.st_uid == os.getuid() and st.st_gid == os.getgid()
    with pytest.raises(Exception, match="already has durable state"):
        controller._reserve_unit_name(
            run_id, unit, policy_digest="b" * 64, payload_digest="c" * 64,
            owner=owner, systemd_owner=":1.7",
        )


def test_start_intent_tamper_is_fail_closed(tmp_path):
    import os

    state_dir = tmp_path / "tcb-state"
    state_dir.mkdir(mode=0o700)
    state_dir.chmod(0o700)
    controller = object.__new__(SystemdTcbController)
    controller.state_dir = state_dir
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._current_boot_id = lambda: "11111111-2222-3333-4444-555555555555"
    run_id = "run-" + "b" * 24
    unit = controller._unit_name(run_id)
    owner = {
        "pid": 1234, "uid": 1001, "gid": 1001,
        "process_start_time": "12345",
        "boot_id": "11111111-2222-3333-4444-555555555555",
    }
    lease_digest, intent_digest = controller._reserve_unit_name(
        run_id, unit, policy_digest="b" * 64, payload_digest="c" * 64,
        owner=owner, systemd_owner=":1.7",
    )
    path = state_dir / f"{run_id}.start-intent.json"
    raw = path.read_bytes().replace(b"START_INTENT_DURABLE", b"START_INTENT_TAMPERED")
    path.chmod(0o600)
    path.write_bytes(raw)
    with pytest.raises(Exception, match="digest mismatch|tampered"):
        controller._verify_start_intent(
            run_id, unit, lease_digest=lease_digest, policy_digest="b" * 64,
            payload_digest="c" * 64, owner=owner, systemd_owner=":1.7",
            expected_digest=intent_digest,
        )



def test_tcb_and_backend_default_resource_limits_are_aligned():
    backend_limits = SandboxLimits()
    tcb_limits = SystemdTcbLimits()
    assert tcb_limits.tasks_max == backend_limits.pids_max
    assert tcb_limits.memory_max_bytes == backend_limits.memory_max_bytes
    assert tcb_limits.cpu_quota_percent == 100


def test_invocation_read_status_distinguishes_empty_from_command_failure():
    from types import SimpleNamespace

    controller = object.__new__(SystemdTcbController)
    controller.systemctl = "/usr/bin/systemctl"
    results = [
        SimpleNamespace(returncode=0, stdout="\n", stderr=""),
        SimpleNamespace(returncode=4, stdout="", stderr="Unit not found"),
        SimpleNamespace(returncode=0, stdout="b" * 32 + "\n", stderr=""),
    ]
    controller._runner = lambda *args, **kwargs: results.pop(0)

    assert controller._show_invocation_observation("frontier-run@run-" + "a" * 24 + ".service") == ("", "EMPTY")
    assert controller._show_invocation_observation("frontier-run@run-" + "a" * 24 + ".service") == ("", "UNAVAILABLE")
    assert controller._show_invocation_observation("frontier-run@run-" + "a" * 24 + ".service") == ("b" * 32, "PRESENT")


def _make_fake_begin_run_environment(tmp_path, monkeypatch, *, fail_enrollment=False):
    """Build a file-backed cgroup fixture and a deterministic systemd observer."""
    from pathlib import Path
    from types import SimpleNamespace

    import sandbox.systemd_tcb_controller as tcb_module
    from sandbox.tcb_ed25519 import Ed25519Attestation

    uid = os.getuid()
    gid = os.getgid()
    run_id = "run-" + "9" * 24
    unit = f"frontier-run@{run_id}.service"
    boot_id = "11111111-2222-3333-4444-555555555555"
    invocation_id = "a" * 32
    control_group = f"/system.slice/{unit}"
    manager_owner = ":1.77"
    state_dir = tmp_path / "tcb-state"
    state_dir.mkdir(mode=0o700)
    state_dir.chmod(0o700)

    cgroup_root = tmp_path / "cgroup"
    system_slice = cgroup_root / "system.slice"
    unit_root = system_slice / unit
    leaf = unit_root / "init"
    leaf.mkdir(parents=True, mode=0o755)

    def write_cgroup(directory, *, populated="0", procs="", pids="0"):
        (directory / "cgroup.events").write_text(f"populated {populated}\n", encoding="ascii")
        (directory / "cgroup.procs").write_text(procs, encoding="ascii")
        (directory / "pids.current").write_text(pids + "\n", encoding="ascii")

    write_cgroup(unit_root)
    (unit_root / "cgroup.type").write_text("domain\n", encoding="ascii")
    (unit_root / "memory.events").write_text("oom_kill 0\n", encoding="ascii")
    write_cgroup(leaf)
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("\n", encoding="ascii")
    (leaf / "cgroup.procs").chmod(0o600)

    controller = object.__new__(SystemdTcbController)
    controller.tcb_uid = uid
    controller.tcb_gid = gid
    controller.worker_uid = uid + 10
    controller.worker_gid = gid + 10
    controller.backend_uid = uid
    controller.backend_gid = gid
    controller.launcher_path = "/usr/libexec/frontier/frontier-clone3-launcher"
    controller.launcher_sha256 = "d" * 64
    controller.key_id = "tcb-test"
    controller.expected_public_key_fingerprint = "b" * 64
    controller.private_key = SimpleNamespace(public_key=lambda: object())
    controller.state_dir = state_dir
    controller.cgroup_root = cgroup_root
    controller.systemctl = "/usr/bin/systemctl"
    controller.limits = SystemdTcbLimits()
    controller._runs = {}
    controller._current_boot_id = lambda: boot_id
    controller._proc_start_time = lambda _pid: "12345"
    controller._verify_worker_dac_containment = lambda *_args: True
    controller._show = lambda _unit, name, check=False: controller.policy_binding()["systemd_unit_policy"][name]
    controller._run = lambda *_args, **_kwargs: (_ for _ in ()).throw(
        AssertionError("raw systemctl fallback must not be used")
    )

    monkeypatch.setattr(
        SystemdTcbController,
        "tcb_authority_present",
        property(lambda _self: True),
    )
    monkeypatch.setattr(
        "sandbox.clone3_enrollment.validate_clone3_target",
        lambda _fd: None,
    )
    monkeypatch.setattr(
        tcb_module,
        "inspect_sealed_payload_fd",
        lambda _fd, _binding: {"payload_digest": "c" * 64},
    )
    monkeypatch.setattr(
        tcb_module,
        "create_enrollment_signature",
        lambda *_args, **_kwargs: Ed25519Attestation(
            algorithm="Ed25519", key_id="tcb-test", signature_b64="AA=="
        ),
    )
    monkeypatch.setattr(tcb_module, "verify_enrollment_signature", lambda *_args, **_kwargs: True)

    class FakeUnitPin:
        events = []

        @classmethod
        def get_manager_owner(cls, *, timeout=5.0):
            cls.events.append(("get_manager_owner", timeout))
            return manager_owner

        @classmethod
        def start_unit_and_wait(cls, observed_unit, *, timeout, mode, expected_owner):
            assert observed_unit == unit
            assert expected_owner == manager_owner
            assert (state_dir / f"{run_id}.lease.json").is_file()
            assert (state_dir / f"{run_id}.start-intent.json").is_file()
            cls.events.append(("start", mode))
            return {
                "sender": manager_owner,
                "job_path": "/org/freedesktop/systemd1/job/77",
                "unit_name": unit,
                "result": "done",
            }

        def __init__(self, observed_unit, *, timeout, hold_ref, expected_owner):
            assert observed_unit == unit
            assert hold_ref is True
            assert expected_owner == manager_owner
            self.closed = False
            self.stop_called = False
            FakeUnitPin.events.append(("ref", expected_owner))

        def read_properties(self, names, *, interfaces=None):
            if "InvocationID" in names:
                return {
                    "InvocationID": invocation_id,
                    "ControlGroup": control_group,
                    "ActiveState": "active",
                }
            if "SubState" in names:
                return {
                    "ActiveState": "inactive",
                    "SubState": "dead",
                    "ControlGroup": control_group,
                }
            return {name: "" for name in names}

        def stop_and_wait(self, *, timeout=None):
            self.stop_called = True
            FakeUnitPin.events.append(("stop", "done"))
            return "done"

        def close(self):
            self.closed = True
            FakeUnitPin.events.append(("close", None))

    monkeypatch.setattr(SystemdTcbController, "_unit_pin_class", staticmethod(lambda: FakeUnitPin))
    original_persist = controller._persist_enrollment
    if fail_enrollment:
        controller._persist_enrollment = lambda *_args, **_kwargs: (_ for _ in ()).throw(
            OSError("injected enrollment persistence failure")
        )

    manifest = {
        "schema_version": 1,
        "bwrap_binary_sha256": "a" * 64,
        "bwrap_argv": [],
        "helper_argv": [],
        "worker_interpreter_argv": [],
        "mount_layout": [],
        "namespace_flags": [],
        "uid": controller.worker_uid,
        "gid": controller.worker_gid,
        "seccomp_bwrap_sha256": "b" * 64,
        "seccomp_worker_sha256": "c" * 64,
        "seccomp_filter_mode": "strict",
        "seccomp_layers": [],
        "no_new_privs": True,
        "rlimits": {},
        "rlimits_inherited": {},
        "runtime_limits": {},
        "enforcement_status": {},
        "apparmor_profile": "frontier-test (enforce)",
        "cgroup_bpf_policy_sha256": "e" * 64,
        "helper_sha256": "f" * 64,
        "worker_bootstrap_sha256": "1" * 64,
        "interpreter_sha256": "2" * 64,
        "payload_binding": {
            "schema": "frontier-payload-binding-v1",
            "source_sha256": "1" * 64,
            "source_size": 1,
            "input_sha256": "2" * 64,
            "input_size": 1,
            "payload_sha256": "c" * 64,
            "payload_size": 1,
        },
        "backend_owner": {
            "pid": 1234,
            "uid": uid,
            "gid": gid,
            "process_start_time": "12345",
            "boot_id": boot_id,
        },
        **controller.policy_binding(),
        "cgroup_controllers": {
            "memory.max": 268435456,
            "pids.max": 16,
            "cpu.max": {"quota_us": 100000, "period_us": 100000},
            "memory.oom.group": True,
        },
    }
    return controller, FakeUnitPin, manifest, run_id, unit, unit_root, leaf, original_persist


def test_begin_run_fsyncs_intent_before_correlated_start_and_persists_enrollment(tmp_path, monkeypatch):
    controller, FakeUnitPin, manifest, run_id, unit, unit_root, leaf, _persist = (
        _make_fake_begin_run_environment(tmp_path, monkeypatch)
    )
    handle = controller.begin_run(
        run_id=run_id,
        policy_manifest=manifest,
        payload_fd=123,
        peer_pid=1234,
        peer_uid=controller.backend_uid,
        peer_gid=controller.backend_gid,
    )
    try:
        assert handle.identity.unit_name == unit
        assert handle.unit_lease_digest
        assert handle.start_intent_digest
        assert handle.systemd_owner == ":1.77"
        assert handle.start_job_path == "/org/freedesktop/systemd1/job/77"
        assert handle.start_job_result == "done"
        assert handle.unit_pin is not None
        assert handle.closure_premise_verified is True
        assert controller._verify_enrollment_record(handle) is True
        assert [item[0] for item in FakeUnitPin.events] == [
            "get_manager_owner", "start", "ref"
        ]
    finally:
        controller.close_run(handle)


def test_begin_run_failure_after_start_performs_exact_stop_and_retains_tombstones(
    tmp_path, monkeypatch
):
    controller, FakeUnitPin, _manifest, run_id, unit, unit_root, leaf, _persist = (
        _make_fake_begin_run_environment(tmp_path, monkeypatch, fail_enrollment=True)
    )
    with pytest.raises(OSError, match="injected enrollment persistence failure"):
        controller.begin_run(
            run_id=run_id,
            policy_manifest=_manifest,
            payload_fd=123,
            peer_pid=1234,
            peer_uid=controller.backend_uid,
            peer_gid=controller.backend_gid,
        )
    assert (controller.state_dir / f"{run_id}.lease.json").is_file()
    assert (controller.state_dir / f"{run_id}.start-intent.json").is_file()
    assert not (controller.state_dir / f"{run_id}.enrollment.json").exists()
    assert ("stop", "done") in FakeUnitPin.events
    assert any(item[0] == "close" for item in FakeUnitPin.events)
    assert not controller._runs
