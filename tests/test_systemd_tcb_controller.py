from __future__ import annotations

import os
from pathlib import Path
from types import SimpleNamespace

import pytest

from sandbox.systemd_tcb_controller import (
    SystemdTcbController,
    SystemdTcbLimits,
    TcbBlocked,
    _acquire_unit_pin,
    _normalize_invocation_id,
)
from sandbox.execution_backend import SandboxLimits


def test_acquire_unit_pin_replaces_closed_handle_and_removes_stale_pending_alias():
    controller = object.__new__(SystemdTcbController)
    run_id = "run-" + "a" * 24
    closed_pin = SimpleNamespace(_closed=True)
    new_pin = SimpleNamespace(_closed=False)
    handle = SimpleNamespace(systemd_pin=closed_pin)
    controller._pending_unit_pins = {run_id: closed_pin}
    created = []

    def factory(unit_name, *, timeout):
        created.append((unit_name, timeout))
        return new_pin

    result = _acquire_unit_pin(
        handle,
        controller._pending_unit_pins,
        run_id,
        f"frontier-run@{run_id}.service",
        3.0,
        factory,
    )

    assert result is new_pin
    assert handle.systemd_pin is new_pin
    assert run_id not in controller._pending_unit_pins
    assert created == [(f"frontier-run@{run_id}.service", 3.0)]

def test_acquire_unit_pin_retries_gc_unproven_close_before_replacing_owner():
    run_id = "run-" + "d" * 24
    attempts = []

    class UncertainPin:
        _closed = False
        _close_state = "GC_UNPROVEN"

        def close(self):
            attempts.append("close")
            self._closed = True
            self._close_state = "RELEASED"

    old_pin = UncertainPin()
    new_pin = SimpleNamespace(_closed=False)
    handle = SimpleNamespace(systemd_pin=old_pin)
    pending = {run_id: old_pin}

    result = _acquire_unit_pin(
        handle,
        pending,
        run_id,
        f"frontier-run@{run_id}.service",
        2.0,
        lambda *_args, **_kwargs: new_pin,
    )

    assert attempts == ["close"]
    assert result is new_pin
    assert handle.systemd_pin is new_pin
    assert run_id not in pending

def test_acquire_unit_pin_transfers_same_live_pin_out_of_pending_map():
    run_id = "run-" + "b" * 24
    pin = SimpleNamespace(_closed=False)
    handle = SimpleNamespace(systemd_pin=pin)
    pending = {run_id: pin}

    def must_not_create(*_args, **_kwargs):
        raise AssertionError("an already-live exact UnitPin must be reused")

    result = _acquire_unit_pin(
        handle, pending, run_id, f"frontier-run@{run_id}.service", 2.0,
        must_not_create,
    )

    assert result is pin
    assert handle.systemd_pin is pin
    assert run_id not in pending

def test_acquire_unit_pin_rejects_two_distinct_live_owners():
    run_id = "run-" + "c" * 24
    active = SimpleNamespace(_closed=False)
    pending_pin = SimpleNamespace(_closed=False)
    handle = SimpleNamespace(systemd_pin=active)
    pending = {run_id: pending_pin}

    with pytest.raises(TcbBlocked, match="two distinct live UnitPin owners"):
        _acquire_unit_pin(
            handle,
            pending,
            run_id,
            f"frontier-run@{run_id}.service",
            2.0,
            lambda *_args, **_kwargs: pytest.fail("factory must not run"),
        )

    assert handle.systemd_pin is active
    assert pending[run_id] is pending_pin


def _attach_fake_systemd_pin(handle, *, overrides=None):
    values = dict(handle.unit_policy)
    identity = handle.identity
    if hasattr(identity, "invocation_id") and hasattr(identity, "control_group"):
        values["InvocationID"] = identity.invocation_id
        values["ControlGroup"] = identity.control_group
    values.update(overrides or {})

    def read_properties(names, interfaces=None):
        return {name: values[name] for name in names if name in values}

    handle.systemd_pin = SimpleNamespace(
        _closed=False,
        read_properties=read_properties,
    )
    return handle


@pytest.mark.parametrize(
    "value",
    [
        bytes.fromhex("0123456789abcdef0123456789abcdef"),
        list(bytes.fromhex("0123456789abcdef0123456789abcdef")),
        tuple(bytes.fromhex("0123456789abcdef0123456789abcdef")),
        "0123456789abcdef0123456789abcdef",
    ],
)
def test_systemd_invocation_id_normalizes_dbus_byte_array(value):
    assert _normalize_invocation_id(value) == "0123456789abcdef0123456789abcdef"


@pytest.mark.parametrize(
    "value",
    [
        None,
        b"short",
        bytes(range(15)),
        [0] * 15,
        [0] * 15 + [256],
        "not-a-systemd-invocation-id",
        "0" * 32,
        bytes(16),
        [0] * 16,
    ],
)
def test_systemd_invocation_id_rejects_malformed_dbus_values(value):
    assert _normalize_invocation_id(value) is None


def test_closed_cgroup_proof_fd_is_unknown_not_dead(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    parent = tmp_path
    contents = {
        "cgroup.events": "populated 0\n",
        "cgroup.procs": "",
        "pids.current": "0\n",
        "memory.events": "oom_kill 0\n",
    }
    for name, value in contents.items():
        (root / name).write_text(value, encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    parent_fd = os.open(parent, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_st = os.fstat(root_fd)
    parent_st = os.fstat(parent_fd)
    proof_fds = {}
    try:
        for name in contents:
            fd = os.open(root / name, os.O_RDONLY)
            st = os.fstat(fd)
            proof_fds[name] = (fd, st.st_dev, st.st_ino)
        os.close(proof_fds["cgroup.events"][0])
        handle = SimpleNamespace(
            root_pin=SimpleNamespace(fd=root_fd),
            parent_pin=SimpleNamespace(fd=parent_fd),
            identity=SimpleNamespace(
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
            ),
            cgroup_proof_fds=proof_fds,
        )
        controller = object.__new__(SystemdTcbController)
        snapshot = controller._read_cgroup_proof_snapshot(handle)
        assert snapshot["state"] == "unknown"
        assert snapshot["populated"] is None
        assert snapshot["procs_empty"] is None
        assert snapshot["pids_current"] is None
    finally:
        for name, (fd, _dev, _ino) in proof_fds.items():
            if name == "cgroup.events":
                continue
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(root_fd)
        os.close(parent_fd)




def test_delegated_leaf_snapshot_lists_direct_processes_and_marks_diagnostic_only(tmp_path):
    leaf = tmp_path / "init"
    leaf.mkdir()
    (leaf / "cgroup.events").write_text("populated 1\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("1201\n1202\n", encoding="ascii")
    (leaf / "pids.current").write_text("3\n", encoding="ascii")

    proc_root = tmp_path / "proc"
    (proc_root / "1201").mkdir(parents=True)
    (proc_root / "1202").mkdir(parents=True)
    # /proc/<pid>/stat fields after the closing comm parenthesis:
    # state, ppid, ... field 22 (starttime).
    stat_fields = ["S", "1"] + ["0"] * 17 + ["9876"]
    (proc_root / "1201" / "stat").write_text(
        "1201 (sleep worker) " + " ".join(stat_fields) + "\n",
        encoding="ascii",
    )
    stat_fields_2 = ["R", "1201"] + ["0"] * 17 + ["9877"]
    (proc_root / "1202" / "stat").write_text(
        "1202 (python worker) " + " ".join(stat_fields_2) + "\n",
        encoding="ascii",
    )

    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        handle = SimpleNamespace(leaf_fd=leaf_fd)
        snapshot = SystemdTcbController._read_leaf_cgroup_diagnostic(
            handle, proc_root=proc_root
        )
        assert snapshot["populated"] == 1
        assert snapshot["pids_current"] == 3
        assert snapshot["direct_pids"] == [1201, 1202]
        assert [p["state"] for p in snapshot["processes"]] == ["S", "R"]
        assert snapshot["meaning"] == "DIAGNOSTIC_ONLY_NOT_CLEANUP_EVIDENCE"
    finally:
        os.close(leaf_fd)




def test_delegated_leaf_snapshot_preserves_cgroup_procs_when_pids_controller_file_is_absent(tmp_path):
    leaf = tmp_path / "init"
    leaf.mkdir()
    (leaf / "cgroup.events").write_text("populated 1\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("1201\n1202\n", encoding="ascii")
    # pids.current may be absent when the pids controller is not enabled below
    # the delegated unit root. Its absence must not discard readable membership.
    proc_root = tmp_path / "proc"
    for pid, state, ppid, start in (
        (1201, "S", 1, 9876),
        (1202, "R", 1201, 9877),
    ):
        proc = proc_root / str(pid)
        proc.mkdir(parents=True)
        fields = [state, str(ppid)] + ["0"] * 17 + [str(start)]
        (proc / "stat").write_text(
            f"{pid} (worker {pid}) " + " ".join(fields) + "\n",
            encoding="ascii",
        )
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        snapshot = SystemdTcbController._read_leaf_cgroup_diagnostic(
            SimpleNamespace(leaf_fd=leaf_fd), proc_root=proc_root
        )
        assert snapshot["populated"] == 1
        assert snapshot["pids_current"] is None
        assert snapshot["direct_pids"] == [1201, 1202]
        assert [item["state"] for item in snapshot["processes"]] == ["S", "R"]
        assert "pids.current" in snapshot["file_errors"]
        assert snapshot["snapshot_complete"] is False
        assert snapshot["meaning"] == "DIAGNOSTIC_ONLY_NOT_CLEANUP_EVIDENCE"
    finally:
        os.close(leaf_fd)



def test_delegated_leaf_snapshot_fails_closed_as_diagnostic_on_malformed_files(tmp_path):
    leaf = tmp_path / "init"
    leaf.mkdir()
    (leaf / "cgroup.events").write_text("populated maybe\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("", encoding="ascii")
    (leaf / "pids.current").write_text("0\n", encoding="ascii")
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        snapshot = SystemdTcbController._read_leaf_cgroup_diagnostic(
            SimpleNamespace(leaf_fd=leaf_fd), proc_root=tmp_path / "proc"
        )
        assert snapshot["meaning"] == "DIAGNOSTIC_ONLY_NOT_CLEANUP_EVIDENCE"
        assert "cgroup.events:parse" in snapshot["file_errors"]
        assert snapshot["populated"] is None
        assert snapshot["pids_current"] == 0
        assert snapshot["direct_pids"] == []
    finally:
        os.close(leaf_fd)


def test_cgroup_proof_snapshot_reads_pinned_memory_events(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    contents = {
        "cgroup.events": "populated 0\n",
        "cgroup.procs": "",
        "pids.current": "0\n",
        "memory.events": "low 0\nhigh 0\nmax 0\noom 0\noom_kill 3\n",
    }
    for name, value in contents.items():
        (root / name).write_text(value, encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    parent_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    proof_fds = {}
    try:
        root_st = os.fstat(root_fd)
        parent_st = os.fstat(parent_fd)
        for name in contents:
            fd = os.open(root / name, os.O_RDONLY)
            st = os.fstat(fd)
            proof_fds[name] = (fd, st.st_dev, st.st_ino)
        handle = SimpleNamespace(
            root_pin=SimpleNamespace(fd=root_fd),
            parent_pin=SimpleNamespace(fd=parent_fd),
            identity=SimpleNamespace(
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
            ),
            cgroup_proof_fds=proof_fds,
        )
        controller = object.__new__(SystemdTcbController)
        snapshot = controller._read_cgroup_proof_snapshot(handle)
        assert snapshot["state"] == "empty"
        assert snapshot["oom_kill_count"] == 3
    finally:
        for fd, _dev, _ino in proof_fds.values():
            try:
                os.close(fd)
            except OSError:
                pass
        os.close(root_fd)
        os.close(parent_fd)


def test_oom_counter_uses_the_enrollment_pinned_memory_events_fd(tmp_path):
    root = tmp_path / "run"
    root.mkdir()
    memory_events = root / "memory.events"
    memory_events.write_text("low 0\nhigh 0\noom 0\noom_kill 4\n", encoding="ascii")
    fd = os.open(memory_events, os.O_RDONLY)
    st = os.fstat(fd)
    handle = SimpleNamespace(
        cgroup_proof_fds={"memory.events": (fd, st.st_dev, st.st_ino)},
        root_pin=SimpleNamespace(
            open_child=lambda *_args, **_kwargs: (_ for _ in ()).throw(
                AssertionError("must not reopen memory.events by pathname")
            )
        ),
    )
    try:
        assert SystemdTcbController._read_oom_kill_count(handle) == 4
    finally:
        os.close(fd)


def test_oom_counter_fails_closed_when_pinned_memory_events_is_unavailable():
    handle = SimpleNamespace(cgroup_proof_fds={})
    with pytest.raises(TcbBlocked, match="pinned memory.events"):
        SystemdTcbController._read_oom_kill_count(handle)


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
    run_id = "run-" + "a" * 24
    assert controller._unit_name(run_id) == f"frontier-run@{run_id}.service"


def test_delegated_parent_must_be_a_dedicated_direct_child_slice():
    assert SystemdTcbController._validate_delegated_parent(
        "/system.slice/system-frontiertest.slice"
    ) == "/system.slice/system-frontiertest.slice"
    with pytest.raises(ValueError, match="dedicated direct child slice"):
        SystemdTcbController._validate_delegated_parent("/system.slice")
    with pytest.raises(ValueError, match="system-<name>.slice"):
        SystemdTcbController._validate_delegated_parent(
            "/system.slice/frontier-runtime.slice"
        )
    with pytest.raises(ValueError, match="dedicated direct child slice"):
        SystemdTcbController._validate_delegated_parent(
            "/system.slice/frontier.slice/nested.slice"
        )
    with pytest.raises(ValueError, match="canonical"):
        SystemdTcbController._validate_delegated_parent(
            "/system.slice/../frontier-runtime.slice"
        )


def test_process_cgroup_path_reads_exact_unified_membership(monkeypatch):
    original = Path.read_text

    def fake_read_text(path, *args, **kwargs):
        if path == Path("/proc/4242/cgroup"):
            return "0::/system.slice/system-frontiertest.slice/backend.service\n"
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", fake_read_text)
    assert SystemdTcbController._read_process_cgroup_path(4242).as_posix() == (
        "/system.slice/system-frontiertest.slice/backend.service"
    )


@pytest.mark.parametrize(
    "run_id",
    [
        "attacker.service",
        "../run-" + "a" * 24,
        "run-" + "a" * 23,
        "run-" + "a" * 25,
        "RUN-" + "a" * 24,
        "run-" + "A" * 24,
        "run-" + "a" * 23 + "/",
        "run-" + "a" * 23 + "@",
        "run-" + "a" * 23 + "\\",
        "run-" + "a" * 23 + "é",
        "run-" + "a" * 24 + ".service",
    ],
)
def test_run_unit_name_rejects_systemd_escape_and_path_metacharacters(run_id):
    controller = object.__new__(SystemdTcbController)
    with pytest.raises(ValueError):
        controller._unit_name(run_id)


def test_systemd_run_template_uses_no_unescaped_instance_specifier():
    template = Path(__file__).resolve().parents[1] / "systemd/frontier-run@.service"
    lines = template.read_text(encoding="utf-8").splitlines()
    specifier_lines = [line for line in lines if "%i" in line or "%I" in line]
    assert specifier_lines == ["Description=FRONTIER isolated run envelope %i"]
    assert "Slice=system-frontierruntime.slice" in lines


def test_tcb_policy_digest_binds_unit_policy_worker_and_launcher():
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller.delegated_parent = "/system.slice/system-frontiertest.slice"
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
    assert policy["ExitType"] == "cgroup"
    assert policy["Restart"] == "no"
    assert policy["Slice"] == "system-frontiertest.slice"
    assert policy["Delegate"] is True
    assert policy["DelegateSubgroup"] == "keeper"
    assert policy["KillMode"] == "control-group"
    assert policy["KillSignal"] == 15
    assert policy["FinalKillSignal"] == 9
    assert policy["SendSIGKILL"] is True
    assert policy["TimeoutStopUSec"] == 5_000_000
    assert policy["TimeoutStopFailureMode"] == "terminate"
    assert policy["DropInPaths"] == []
    assert policy["NeedDaemonReload"] is False
    assert manifest["systemd_unit_policy"]["User"] == "frontier-backend"


def test_run_template_pins_one_shot_control_group_lifecycle():

    unit = (Path(__file__).resolve().parents[1] / "systemd/frontier-run@.service").read_text(
        encoding="utf-8"
    )
    assert "Type=exec" in unit
    assert "DelegateSubgroup=keeper" in unit
    assert "ExecStartPost=/usr/bin/mkdir -m 0700 /sys/fs/cgroup/system.slice/system-frontierruntime.slice/%n/init" in unit
    assert "ProtectControlGroups=no" in unit
    assert "ExitType=cgroup" in unit
    assert "Restart=no" in unit
    assert "KillMode=control-group" in unit
    assert "KillSignal=SIGTERM" in unit
    assert "FinalKillSignal=SIGKILL" in unit
    assert "SendSIGKILL=yes" in unit
    assert "TimeoutStopFailureMode=terminate" in unit
    assert "OOMPolicy=kill" in unit
    assert "ExecStart=/usr/bin/sleep infinity" in unit
    assert "MainPID must never be treated as worker identity" in unit



def test_pinned_dbus_policy_rejects_dropins_and_daemon_reload_drift():
    controller = object.__new__(SystemdTcbController)
    policy = {
        "Type": "exec",
        "ExitType": "cgroup",
        "Delegate": True,
        "DelegateSubgroup": "keeper",
        "Slice": "system-frontiertest.slice",
        "SendSIGKILL": True,
        "KillSignal": 15,
        "FinalKillSignal": 9,
        "DropInPaths": [],
        "NeedDaemonReload": False,
    }
    seen = {}

    invocation_id = "a" * 32
    control_group = (
        "/system.slice/system-frontiertest.slice/"
        "frontier-run@unit.service"
    )

    class FakePin:
        _closed = False

        def read_properties(self, names, *, interfaces=None):
            seen["names"] = names
            seen["interfaces"] = dict(interfaces or {})
            return {
                **policy,
                "InvocationID": bytes.fromhex(invocation_id),
                "ControlGroup": control_group,
            }

    handle = SimpleNamespace(
        systemd_pin=FakePin(),
        identity=SimpleNamespace(
            invocation_id=invocation_id,
            control_group=control_group,
        ),
    )
    observed = controller._read_pinned_unit_policy(handle, policy)
    assert observed == policy
    assert seen["interfaces"]["ExitType"] == "org.freedesktop.systemd1.Service"
    assert seen["interfaces"]["Delegate"] == "org.freedesktop.systemd1.Service"
    assert seen["interfaces"]["Slice"] == "org.freedesktop.systemd1.Service"
    assert seen["interfaces"]["DropInPaths"] == "org.freedesktop.systemd1.Unit"
    assert seen["interfaces"]["NeedDaemonReload"] == "org.freedesktop.systemd1.Unit"

    policy["DropInPaths"] = ["/etc/systemd/system/frontier-run@.service.d/override.conf"]
    observed = controller._read_pinned_unit_policy(handle, {
        **policy, "DropInPaths": []
    })
    assert observed["DropInPaths"] == [
        "/etc/systemd/system/frontier-run@.service.d/override.conf"
    ]
    assert observed != {**policy, "DropInPaths": []}

    policy["DropInPaths"] = []
    policy["NeedDaemonReload"] = True
    observed = controller._read_pinned_unit_policy(handle, {
        **policy, "NeedDaemonReload": False
    })
    assert observed["NeedDaemonReload"] is True
    assert observed != {**policy, "NeedDaemonReload": False}





@pytest.mark.parametrize(
    ("property_name", "bad_value"),
    [
        ("Delegate", "yes"),
        ("SendSIGKILL", "yes"),
        ("NeedDaemonReload", "no"),
        ("KillSignal", "SIGTERM"),
        ("TimeoutStopUSec", "5s"),
        ("DropInPaths", "not-an-array"),
    ],
)
def test_pinned_dbus_policy_rejects_wrong_wire_types(property_name, bad_value):
    controller = object.__new__(SystemdTcbController)

    invocation_id = "a" * 32
    control_group = (
        "/system.slice/system-frontiertest.slice/"
        "frontier-run@unit.service"
    )

    class FakePin:
        _closed = False

        def read_properties(self, names, *, interfaces=None):
            values = {name: bad_value if name == property_name else (
                [] if name == "DropInPaths" else (
                    False if name == "NeedDaemonReload" else (
                        True if name in {"Delegate", "SendSIGKILL"} else (
                            15 if name == "KillSignal" else (
                                5_000_000 if name == "TimeoutStopUSec" else "cgroup"
                            )
                        )
                    )
                )
            ) for name in names}
            values["InvocationID"] = bytes.fromhex(invocation_id)
            values["ControlGroup"] = control_group
            return values

    with pytest.raises(TcbBlocked):
        controller._read_pinned_unit_policy(
            SimpleNamespace(
                systemd_pin=FakePin(),
                identity=SimpleNamespace(
                    invocation_id=invocation_id,
                    control_group=control_group,
                ),
            ),
            {
                "Delegate": True,
                "SendSIGKILL": True,
                "NeedDaemonReload": False,
                "KillSignal": 15,
                "TimeoutStopUSec": 5_000_000,
                "DropInPaths": [],
            },
        )




def test_initial_systemd_policy_read_uses_typed_properties_and_exact_invocation():
    controller = object.__new__(SystemdTcbController)
    policy = {
        "Type": "exec",
        "ExitType": "cgroup",
        "Delegate": True,
        "DelegateSubgroup": "keeper",
        "Slice": "system-frontiertest.slice",
        "DropInPaths": [],
        "NeedDaemonReload": False,
    }
    invocation_id = "a" * 32
    control_group = (
        "/system.slice/system-frontiertest.slice/"
        "frontier-run@unit.service"
    )
    seen = {}

    class FakePin:
        _closed = False

        def read_properties(self, names, *, interfaces=None):
            seen["interfaces"] = dict(interfaces or {})
            return {
                **policy,
                "InvocationID": bytes.fromhex(invocation_id),
                "ControlGroup": control_group,
            }

    observed = controller._read_unit_policy_from_pin(
        FakePin(),
        policy,
        expected_invocation_id=invocation_id,
        expected_control_group=control_group,
    )
    assert observed == policy
    assert seen["interfaces"]["InvocationID"] == "org.freedesktop.systemd1.Unit"
    assert seen["interfaces"]["ControlGroup"] == "org.freedesktop.systemd1.Service"


def test_pinned_policy_read_rejects_same_name_replacement_invocation():
    controller = object.__new__(SystemdTcbController)
    policy = {"Type": "exec", "ExitType": "cgroup"}
    control_group = (
        "/system.slice/system-frontiertest.slice/"
        "frontier-run@unit.service"
    )

    class ReplacementPin:
        _closed = False

        def read_properties(self, names, *, interfaces=None):
            return {
                "Type": "exec",
                "ExitType": "cgroup",
                "InvocationID": bytes.fromhex("b" * 32),
                "ControlGroup": control_group,
            }

    with pytest.raises(TcbBlocked, match="pinned Unit.Ref invocation identity mismatch"):
        controller._read_unit_policy_from_pin(
            ReplacementPin(),
            policy,
            expected_invocation_id="a" * 32,
            expected_control_group=control_group,
        )




def test_pinned_dbus_policy_fails_closed_without_live_unit_reference():
    controller = object.__new__(SystemdTcbController)
    with pytest.raises(TcbBlocked, match="live pinned systemd Unit.Ref"):
        controller._read_pinned_unit_policy(
            SimpleNamespace(
                systemd_pin=None,
                identity=SimpleNamespace(
                    invocation_id="a" * 32,
                    control_group=(
                        "/system.slice/system-frontiertest.slice/"
                        "frontier-run@unit.service"
                    ),
                ),
            ),
            {"ExitType": "cgroup"},
        )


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
        identity=SimpleNamespace(
            run_id=run_id, backend_pid=4242,
            invocation_id="a" * 32,
            control_group="/system.slice/system-frontiertest.slice/frontier-run@unit.service",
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
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits(
        tasks_max=SandboxLimits().pids_max,
        memory_max_bytes=SandboxLimits().memory_max_bytes,
    )
    controller._runs = {run_id: handle}
    controller._assert_backend_cgroup_placement = lambda _pid: None
    handle.identity.unit_name = "frontier-run@unit.service"
    handle.unit_policy = {
        "Type": "exec",
        "ExitType": "cgroup",
        "Restart": "no",
        "User": "frontier-backend",
        "Slice": "system-frontiertest.slice",
        "Group": "frontier-backend",
        "Delegate": True,
        "DelegateSubgroup": "keeper",
        "KillMode": "control-group",
        "KillSignal": 15,
        "FinalKillSignal": 9,
        "SendSIGKILL": True,
        "TimeoutStopUSec": 5_000_000,
        "TimeoutStopFailureMode": "terminate",
        "TasksMax": SandboxLimits().pids_max,
        "MemoryMax": SandboxLimits().memory_max_bytes,
        "RuntimeMaxUSec": 120_000_000,
        "OOMPolicy": "kill",
        "DropInPaths": [],
        "NeedDaemonReload": False,
    }
    _attach_fake_systemd_pin(handle)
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




def test_runtime_escalation_probe_run_unit_name_pattern_is_exact():
    import re

    pattern = re.compile(r"frontier-run@run-[0-9a-f]{24}[.]service")
    valid = "frontier-run@run-" + "a" * 24 + ".service"
    assert pattern.fullmatch(valid) is not None
    assert pattern.fullmatch(valid + ".d") is None
    assert pattern.fullmatch("frontier-run@run-" + "a" * 23 + ".service") is None
    assert pattern.fullmatch("frontier-run@run-" + "g" * 24 + ".service") is None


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
        identity=SimpleNamespace(
            run_id=run_id, backend_pid=4242,
            invocation_id="a" * 32,
            control_group="/system.slice/system-frontiertest.slice/frontier-run@unit.service",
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
        leaf_policy_verified=False,
        resource_policy_verified=True,
    )
    controller = object.__new__(SystemdTcbController)
    controller.limits = SystemdTcbLimits()
    controller._runs = {run_id: handle}
    controller._assert_backend_cgroup_placement = lambda _pid: None
    handle.identity.unit_name = "frontier-run@unit.service"
    handle.unit_policy = {
        "User": "frontier-backend",
        "Slice": "system-frontiertest.slice",
        "Group": "frontier-backend",
        "Delegate": "yes",
        "DelegateSubgroup": "keeper",
        "KillMode": "control-group",
        "TimeoutStopUSec": "5s",
        "TasksMax": str(SandboxLimits().pids_max),
        "MemoryMax": str(SandboxLimits().memory_max_bytes),
        "RuntimeMaxUSec": "2min",
        "OOMPolicy": "kill",
    }
    _attach_fake_systemd_pin(handle)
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
        (root / name).write_text(value + "\n", encoding="ascii")
    (leaf / "cgroup.type").write_text("domain\n", encoding="ascii")
    (leaf / "cgroup.subtree_control").write_text("", encoding="ascii")
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    unit_policy = {"TasksMax": str(SandboxLimits().pids_max), "MemoryMax": str(SandboxLimits().memory_max_bytes)}
    pin = SimpleNamespace(fd=root_fd, matches_current_path=lambda: True)
    handle = SimpleNamespace(
        identity=SimpleNamespace(
            run_id=run_id, unit_name="frontier-run@unit.service", backend_pid=4242,
            invocation_id="c" * 32,
            control_group="/system.slice/system-frontiertest.slice/frontier-run@unit.service",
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
    controller._assert_backend_cgroup_placement = lambda _pid: None
    _attach_fake_systemd_pin(handle, overrides={"TasksMax": 999})
    controller._show = lambda unit, name, check=False: unit_policy[name]
    try:
        result = controller.verify_prelaunch_policy(handle)
        assert result["verified"] is False
        assert result["systemd_unit_policy_verified"] is False
        assert handle.resource_policy_verified is False
    finally:
        os.close(leaf_fd)
        os.close(root_fd)


def test_observe_after_stop_refuses_unanchored_handle_before_claiming_confinement(tmp_path):
    from types import SimpleNamespace

    root = tmp_path / "run"
    root.mkdir()
    parent_fd = os.open(tmp_path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_fd = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    root_stat = os.fstat(root_fd)
    parent_stat = os.fstat(parent_fd)
    identity = SimpleNamespace(
        run_id="run-" + "d" * 24,
        unit_name="frontier-run@unit.service",
        invocation_id="a" * 32,
        control_group="/system.slice/frontier-run@unit.service",
        cgroup_dev=root_stat.st_dev,
        cgroup_ino=root_stat.st_ino,
        delegated_parent="/system.slice",
        parent_dev=parent_stat.st_dev,
        parent_ino=parent_stat.st_ino,
        policy_digest="b" * 64,
        enrollment_record_digest="c" * 64,
        cgroup_type="domain",
    )
    handle = SimpleNamespace(
        identity=identity,
        root_pin=SimpleNamespace(fd=root_fd),
        parent_pin=SimpleNamespace(fd=parent_fd, path=tmp_path),
        root_path=root,
        resource_policy_verified=True,
        leaf_policy_verified=True,
        closure_premise_verified=True,
        restart_policy="no",
        n_restarts=0,
        unit_result="signal",
        oom_kill_count=0,
        finalizer_kill_attributed=True,
    )
    controller = SimpleNamespace(
        tcb_authority_present=True,
        _runs={identity.run_id: handle},
        _verify_enrollment_record=lambda _handle: True,
        _verify_worker_dac_containment=lambda *_args: True,
        _show=lambda _unit, prop, check=False: {
            "ActiveState": "inactive",
            "SubState": "dead",
            "InvocationID": identity.invocation_id,
            "ControlGroup": identity.control_group,
            "Restart": "no",
            "NRestarts": "0",
            "Result": "signal",
        }.get(prop, ""),
    )
    try:
        root.rmdir()
        with pytest.raises(TcbBlocked, match="durable start-intent proof is unavailable"):
            SystemdTcbController.observe_after_stop(controller, identity)
    finally:
        os.close(root_fd)
        os.close(parent_fd)



def test_tcb_and_backend_default_resource_limits_are_aligned():
    backend_limits = SandboxLimits()
    tcb_limits = SystemdTcbLimits()
    assert tcb_limits.tasks_max == backend_limits.pids_max
    assert tcb_limits.memory_max_bytes == backend_limits.memory_max_bytes
    assert tcb_limits.cpu_quota_percent == 100


def test_start_intent_is_durable_single_use_and_binds_backend(tmp_path):
    import hashlib
    import json
    import stat

    controller = object.__new__(SystemdTcbController)
    controller.state_dir = tmp_path
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._current_boot_id = lambda: "11111111-2222-3333-4444-555555555555"

    run_id = "run-" + "a" * 24
    policy_digest = "1" * 64
    payload_digest = "2" * 64
    path, nonce, digest = controller._persist_start_intent(
        run_id=run_id,
        unit_name=controller._unit_name(run_id),
        policy_digest=policy_digest,
        payload_digest=payload_digest,
        peer_pid=123,
        peer_uid=1001,
        peer_gid=1001,
        backend_start_time="456",
        backend_boot_id="11111111-2222-3333-4444-555555555555",
        operation_capability_hashes={
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
    )

    raw = path.read_bytes()
    record = json.loads(raw)
    st = path.stat(follow_symlinks=False)
    assert stat.S_ISREG(st.st_mode)
    assert st.st_uid == controller.tcb_uid
    assert stat.S_IMODE(st.st_mode) == 0o400
    assert record["schema"] == "frontier-tcb-start-intent-v1"
    assert record["sequence"] == 1
    assert record["run_id"] == run_id
    assert record["unit_name"] == controller._unit_name(run_id)
    assert record["controller_nonce"] == nonce
    assert len(nonce) == 64
    assert record["policy_digest"] == policy_digest
    assert record["payload_digest"] == payload_digest
    assert record["backend_owner"]["pid"] == 123
    assert hashlib.sha256(raw).hexdigest() == digest

    with pytest.raises(FileExistsError):
        controller._persist_start_intent(
            run_id=run_id,
            unit_name=controller._unit_name(run_id),
            policy_digest=policy_digest,
            payload_digest=payload_digest,
            peer_pid=123,
            peer_uid=1001,
            peer_gid=1001,
            backend_start_time="456",
            backend_boot_id="11111111-2222-3333-4444-555555555555",
        operation_capability_hashes={
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
        )


def test_start_intent_rejects_mismatched_unit_name(tmp_path):
    controller = object.__new__(SystemdTcbController)
    controller.state_dir = tmp_path
    controller.tcb_uid = os.getuid()
    controller.tcb_gid = os.getgid()
    controller._current_boot_id = lambda: "11111111-2222-3333-4444-555555555555"
    with pytest.raises(Exception, match="canonical run ID"):
        controller._persist_start_intent(
            run_id="run-" + "a" * 24,
            unit_name="attacker.service",
            policy_digest="1" * 64,
            payload_digest="2" * 64,
            peer_pid=123,
            peer_uid=1001,
            peer_gid=1001,
            backend_start_time="456",
            backend_boot_id="11111111-2222-3333-4444-555555555555",
        operation_capability_hashes={
            "verify_prelaunch": "6" * 64,
            "finalize": "7" * 64,
            "abort": "8" * 64,
        },
        )


def test_close_run_attempts_parent_and_unitpin_after_root_pin_close_error(tmp_path):
    from types import SimpleNamespace

    run_id = "run-" + "c" * 24
    calls = []

    class FaultingPin:
        def __init__(self, name, *, raises=False):
            self.name = name
            self.raises = raises

        def close(self):
            calls.append(self.name)
            if self.raises:
                raise OSError(f"{self.name} close failed")

    class UnitPin:
        _closed = False

        def close(self):
            calls.append("unit")
            self._closed = True

    read_fd, write_fd = os.pipe()
    unit_pin = UnitPin()
    handle = SimpleNamespace(
        identity=SimpleNamespace(
            run_id=run_id, backend_pid=4242,
            invocation_id="a" * 32,
            control_group="/system.slice/system-frontiertest.slice/frontier-run@unit.service",
        ),
        cgroup_proof_fds={},
        leaf_fd=read_fd,
        root_pin=FaultingPin("root", raises=True),
        parent_pin=FaultingPin("parent"),
        systemd_pin=unit_pin,
    )
    controller = object.__new__(SystemdTcbController)
    controller._runs = {run_id: handle}
    controller._assert_backend_cgroup_placement = lambda _pid: None
    controller._pending_unit_pins = {}

    try:
        with pytest.raises(RuntimeError, match="cgroup root"):
            controller.close_run(handle)
        assert calls == ["root", "parent", "unit"]
        assert run_id not in controller._runs
        assert controller._pending_unit_pins == {}
        assert handle.leaf_fd == -1
        with pytest.raises(OSError):
            os.fstat(read_fd)
        assert handle.systemd_pin is None
    finally:
        os.close(write_fd)
        try:
            os.close(read_fd)
        except OSError:
            pass


def test_close_run_retains_unitpin_when_connection_close_is_uncertain():
    from types import SimpleNamespace

    run_id = "run-" + "d" * 24

    class ClosedStateUncertainUnitPin:
        _closed = False

        def close(self):
            raise OSError("bus connection close acknowledgement failed")

    unit_pin = ClosedStateUncertainUnitPin()
    handle = SimpleNamespace(
        identity=SimpleNamespace(
            run_id=run_id, backend_pid=4242,
            invocation_id="a" * 32,
            control_group="/system.slice/system-frontiertest.slice/frontier-run@unit.service",
        ),
        cgroup_proof_fds={},
        leaf_fd=-1,
        root_pin=SimpleNamespace(close=lambda: None),
        parent_pin=SimpleNamespace(close=lambda: None),
        systemd_pin=unit_pin,
    )
    controller = object.__new__(SystemdTcbController)
    controller._runs = {run_id: handle}
    controller._assert_backend_cgroup_placement = lambda _pid: None
    controller._pending_unit_pins = {}

    with pytest.raises(RuntimeError, match="systemd UnitPin"):
        controller.close_run(handle)

    assert run_id not in controller._runs
    assert controller._pending_unit_pins[run_id] is unit_pin
    assert handle.systemd_pin is None


def test_cgroup_proof_fd_close_errors_do_not_skip_other_fds_or_retry_stale_fd(
    monkeypatch
):
    first_read, first_write = os.pipe()
    second_read, second_write = os.pipe()
    real_close = os.close
    raised = False

    def close_then_report_error(fd):
        nonlocal raised
        real_close(fd)
        if fd == first_read and not raised:
            raised = True
            raise OSError("simulated late proof-FD close error")

    monkeypatch.setattr(os, "close", close_then_report_error)
    handle = SimpleNamespace(cgroup_proof_fds={
        "cgroup.events": (first_read, 10, 11),
        "cgroup.procs": (second_read, 10, 12),
        # Defend against duplicate references to the same descriptor.
        "duplicate": (second_read, 10, 12),
    })

    errors = SystemdTcbController._close_cgroup_proof_files(handle)

    assert handle.cgroup_proof_fds == {}
    assert len(errors) == 1
    assert "late proof-FD close error" in errors[0]
    with pytest.raises(OSError):
        os.fstat(first_read)
    with pytest.raises(OSError):
        os.fstat(second_read)
    replacement_fd = os.open("/dev/null", os.O_RDONLY)
    try:
        # There must be no retained mapping that can close this reused number.
        assert replacement_fd in (first_read, second_read)
        assert SystemdTcbController._close_cgroup_proof_files(handle) == ()
        os.fstat(replacement_fd)
    finally:
        real_close(replacement_fd)
        for fd in (first_write, second_write, first_read, second_read):
            try:
                real_close(fd)
            except OSError:
                pass


def test_controller_close_attempts_all_fds_and_retains_uncertain_pending_pin(monkeypatch):
    run_id = "run-" + "e" * 24
    launcher_read, launcher_write = os.pipe()
    key_read, key_write = os.pipe()
    real_close = os.close
    calls = []

    class UncertainUnitPin:
        _closed = False

        def close(self):
            calls.append("unit")
            raise OSError("unit connection close remains uncertain")

    unit_pin = UncertainUnitPin()
    controller = object.__new__(SystemdTcbController)
    controller._runs = {}
    controller._pending_unit_pins = {run_id: unit_pin}
    controller.launcher_fd = launcher_read
    controller.private_key_fd = key_read

    def close_then_report_launcher_error(fd):
        calls.append(fd)
        real_close(fd)
        if fd == launcher_read:
            raise OSError("late launcher close error")

    monkeypatch.setattr(os, "close", close_then_report_launcher_error)
    try:
        with pytest.raises(RuntimeError, match="shutdown resource cleanup"):
            controller.close()

        assert calls == ["unit", launcher_read, key_read]
        assert controller.launcher_fd == -1
        assert controller.private_key_fd == -1
        assert controller._pending_unit_pins == {run_id: unit_pin}
        with pytest.raises(OSError):
            os.fstat(launcher_read)
        with pytest.raises(OSError):
            os.fstat(key_read)
    finally:
        os.close = real_close
        for fd in (launcher_write, key_write, launcher_read, key_read):
            try:
                real_close(fd)
            except OSError:
                pass



def test_delegated_leaf_snapshot_probes_cgroup_kill_open_without_writing(tmp_path):
    leaf = tmp_path / "init"
    leaf.mkdir()
    (leaf / "cgroup.kill").write_text("sentinel", encoding="ascii")
    (leaf / "cgroup.events").write_text("populated 0\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("", encoding="ascii")
    (leaf / "pids.current").write_text("0\n", encoding="ascii")
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        snapshot = SystemdTcbController._read_leaf_cgroup_diagnostic(
            SimpleNamespace(leaf_fd=leaf_fd), proc_root=tmp_path / "proc"
        )
        probe = snapshot["cgroup_kill_control"]
        assert probe["present"] is True
        assert probe["regular"] is True
        assert probe["write_open"] == "ALLOWED_NO_WRITE"
        assert probe["write_performed"] is False
        assert (leaf / "cgroup.kill").read_text(encoding="ascii") == "sentinel"
    finally:
        os.close(leaf_fd)


def test_delegated_leaf_snapshot_records_cgroup_kill_open_denial_without_writing(tmp_path, monkeypatch):
    import errno

    leaf = tmp_path / "init"
    leaf.mkdir()
    kill_file = leaf / "cgroup.kill"
    kill_file.write_text("sentinel", encoding="ascii")
    (leaf / "cgroup.events").write_text("populated 0\n", encoding="ascii")
    (leaf / "cgroup.procs").write_text("", encoding="ascii")
    (leaf / "pids.current").write_text("0\n", encoding="ascii")
    leaf_fd = os.open(leaf, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    real_open = os.open

    def deny_kill_open(path, flags, *args, **kwargs):
        if path == "cgroup.kill" and kwargs.get("dir_fd") == leaf_fd and flags & os.O_WRONLY:
            raise PermissionError(errno.EACCES, "synthetic DAC denial", str(path))
        return real_open(path, flags, *args, **kwargs)

    monkeypatch.setattr(os, "open", deny_kill_open)
    try:
        snapshot = SystemdTcbController._read_leaf_cgroup_diagnostic(
            SimpleNamespace(leaf_fd=leaf_fd), proc_root=tmp_path / "proc"
        )
        probe = snapshot["cgroup_kill_control"]
        assert probe["present"] is True
        assert probe["write_open"] == "DENIED"
        assert probe["errno"] == errno.EACCES
        assert probe["write_performed"] is False
        assert kill_file.read_text(encoding="ascii") == "sentinel"
    finally:
        os.close(leaf_fd)
