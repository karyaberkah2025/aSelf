from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

from ci.tcb_runtime_deployment_probe import _register_owned_path, _remove_owned_path, _termination_mode_is_closed


def test_cleanup_never_removes_a_path_not_created_by_the_probe(tmp_path: Path):
    protected = tmp_path / "preexisting"
    protected.mkdir()
    sentinel = protected / "keep.txt"
    sentinel.write_text("do not delete", encoding="utf-8")
    errors: list[str] = []

    _remove_owned_path(protected, {}, errors)

    assert sentinel.read_text(encoding="utf-8") == "do not delete"
    assert protected.is_dir()
    assert errors == []


def test_cleanup_removes_only_owned_real_directory(tmp_path: Path):
    owned = tmp_path / "owned"
    owned.mkdir()
    (owned / "payload.txt").write_text("temporary", encoding="utf-8")
    errors: list[str] = []
    owned_paths = {}
    _register_owned_path(owned, owned_paths)

    _remove_owned_path(owned, owned_paths, errors)

    assert not owned.exists()
    assert owned not in owned_paths
    assert errors == []


def test_cleanup_refuses_symlink_replacement_without_touching_target(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir()
    sentinel = target / "keep.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    owned = tmp_path / "owned-link"
    owned.mkdir()
    errors: list[str] = []
    owned_paths = {}
    _register_owned_path(owned, owned_paths)

    moved = tmp_path / "original-owned"
    owned.rename(moved)
    owned.symlink_to(target, target_is_directory=True)
    _remove_owned_path(owned, owned_paths, errors)

    assert owned.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "preserve"
    assert errors and "symlink" in errors[0]



def _closed_observation(mode: str) -> dict:
    unit_name = "frontier-run@run-" + "a" * 24 + ".service"
    control_group = "/system.slice/" + unit_name
    invocation_id = "c" * 32
    gc = mode == "VERIFIED_GC"
    return {
        "unit_name": unit_name,
        "invocation_id": invocation_id,
        "control_group": control_group,
        "cgroup_type": "domain",
        "cgroup_dirfd_pinned": True,
        "enrollment_record_verified": True,
        "tcb_authority_present": True,
        "active_state": "inactive",
        "sub_state": "dead",
        "populated": None if gc else False,
        "process_enumeration_complete": True,
        "process_set_empty": True,
        "resource_policy_verified": True,
        "confinement_policy_preserved": True,
        "observer_authoritative": True,
        "subtree_kill_requested": True,
        "cgroup_root_removed": gc,
        "cgroup_root_identity_verified": not gc,
        "subtree_removal_evidence_verified": True,
        "dac_containment_verified": True,
        "restart_policy": "no",
        "n_restarts": 0,
        "unit_result": "signal",
        "oom_kill_count": None if gc else 0,
        "oom_evidence_status": "UNKNOWN" if gc else "OBSERVED",
        "control_group_current": "" if gc else control_group,
        "invocation_id_current": "" if gc else invocation_id,
        "stop_wal_verified": True,
        "stop_job_done": True,
        "post_stop_properties_verified": True,
        "cgroup_snapshot_verified": True,
        "unit_gc_verified": gc,
        "termination_mode": mode,
    }


def _verdict_for(observation: dict) -> dict:
    if observation.get("termination_mode") == "VERIFIED_GC":
        return {"status": "QUARANTINED", "code": "ERR_OOM_EVIDENCE_UNKNOWN"}
    return {"status": "VERIFIED", "code": "RUN_ENVELOPE_CLOSED"}


def _closed(observation: dict) -> bool:
    return _termination_mode_is_closed(observation, _verdict_for(observation))


def test_post_stop_contract_accepts_direct_pinned_cgroup_empty_proof():
    assert _closed(_closed_observation("DIRECT")) is True


def test_post_stop_contract_accepts_unit_gc_only_as_oom_unknown_quarantine():
    observation = _closed_observation("VERIFIED_GC")
    assert _closed(observation) is True
    observation["stop_wal_verified"] = False
    assert _closed(observation) is False
    observation["stop_wal_verified"] = True
    observation["oom_evidence_status"] = "OBSERVED"
    observation["oom_kill_count"] = 0
    assert _closed(observation) is False


def test_post_stop_contract_rejects_contradictory_direct_empty_proof():
    observation = _closed_observation("DIRECT")
    observation["process_set_empty"] = False
    assert _closed(observation) is False


def test_post_stop_contract_rejects_direct_oom_kill():
    observation = _closed_observation("DIRECT")
    observation["oom_kill_count"] = 1
    assert _closed(observation) is False


def test_post_stop_contract_rejects_missing_subtree_removal_evidence():
    observation = _closed_observation("DIRECT")
    observation["subtree_removal_evidence_verified"] = False
    assert _closed(observation) is False


def test_post_stop_contract_accepts_cleared_invocation_only_with_wal_proof():
    observation = _closed_observation("DIRECT")
    observation["invocation_id_current"] = ""
    assert _closed(observation) is True
    observation["stop_wal_verified"] = False
    assert _closed(observation) is False


def test_post_stop_contract_rejects_nonmatching_invocation():
    observation = _closed_observation("DIRECT")
    observation["invocation_id_current"] = "d" * 32
    assert _closed(observation) is False


def test_cleanup_refuses_a_replacement_real_directory_with_different_inode(tmp_path: Path):
    owned = tmp_path / "owned"
    owned.mkdir()
    _replacement_owner = {}
    _register_owned_path(owned, _replacement_owner)
    expected = _replacement_owner[owned]

    moved = tmp_path / "original-owned"
    owned.rename(moved)
    owned.mkdir()
    sentinel = owned / "do-not-delete.txt"
    sentinel.write_text("unowned replacement", encoding="utf-8")

    errors: list[str] = []
    _remove_owned_path(owned, _replacement_owner, errors)

    assert sentinel.read_text(encoding="utf-8") == "unowned replacement"
    assert owned.is_dir()
    assert owned not in _replacement_owner
    assert expected.object_fd == -1 and expected.parent_fd == -1
    assert errors and "entry no longer names" in errors[0]



def test_account_cleanup_refuses_same_name_with_replaced_uid_or_marker(monkeypatch):
    import pytest
    import ci.tcb_runtime_deployment_probe as probe

    calls = []
    marker = "FRONTIER_TCB_PROBE_" + "a" * 32

    def fake_run(argv, *, check=False, timeout=30, env=None):
        calls.append(argv)
        if argv[:2] == ["getent", "passwd"]:
            return SimpleNamespace(
                returncode=0,
                stdout=f"frontier-worker:x:62099:62099:{marker}:/nonexistent:/usr/sbin/nologin\n",
            )
        if argv[:2] == ["getent", "group"]:
            return SimpleNamespace(returncode=2, stdout="")
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(probe, "run", fake_run)
    with pytest.raises(RuntimeError, match="UID/GID/owner marker"):
        probe.account_remove("frontier-worker", 62001, marker)
    assert not any(call[0] == "userdel" for call in calls)

    calls.clear()
    def wrong_marker_run(argv, *, check=False, timeout=30, env=None):
        calls.append(argv)
        if argv[:2] == ["getent", "passwd"]:
            return SimpleNamespace(
                returncode=0,
                stdout="frontier-worker:x:62001:62001:FRONTIER_TCB_PROBE:" + "b" * 32 + ":/nonexistent:/usr/sbin/nologin\n",
            )
        if argv[:2] == ["getent", "group"]:
            return SimpleNamespace(returncode=2, stdout="")
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(probe, "run", wrong_marker_run)
    with pytest.raises(RuntimeError, match="UID/GID/owner marker"):
        probe.account_remove("frontier-worker", 62001, marker)
    assert not any(call[0] == "userdel" for call in calls)


def test_account_cleanup_fails_when_user_is_absent_but_group_remains(monkeypatch):
    import pytest
    import ci.tcb_runtime_deployment_probe as probe

    calls = []
    marker = "FRONTIER_TCB_PROBE_" + "c" * 32

    def fake_run(argv, *, check=False, timeout=30, env=None):
        calls.append(argv)
        if argv[:2] == ["getent", "passwd"]:
            return SimpleNamespace(returncode=2, stdout="")
        if argv[:2] == ["getent", "group"]:
            return SimpleNamespace(returncode=0, stdout="frontier-worker:x:62001:\n")
        return SimpleNamespace(returncode=0, stdout="")

    monkeypatch.setattr(probe, "run", fake_run)
    with pytest.raises(RuntimeError, match="same-name primary group remains"):
        probe.account_remove("frontier-worker", 62001, marker)
    assert not any(call[0] in {"userdel", "groupdel"} for call in calls)


def test_post_stop_contract_rejects_direct_state_or_restart_drift():
    for key, value in (("active_state", "active"), ("sub_state", "running"),
                       ("restart_policy", "always"), ("n_restarts", 1),
                       ("dac_containment_verified", False), ("oom_kill_count", None)):
        observation = _closed_observation("DIRECT")
        observation[key] = value
        assert _termination_mode_is_closed(observation) is False, key


def test_cleanup_refuses_parent_owner_change_when_root_can_chown(tmp_path: Path):
    import os
    import pytest

    if os.geteuid() != 0:
        pytest.skip("requires root to adversarially change pinned parent ownership")

    owned = tmp_path / "owned"
    owned.mkdir()
    sentinel = owned / "must-survive.txt"
    sentinel.write_text("preserve-on-parent-owner-drift", encoding="utf-8")
    registry = {}
    _register_owned_path(owned, registry)
    parent = tmp_path
    before = os.stat(parent, follow_symlinks=False)
    try:
        os.chown(parent, 65534, before.st_gid)
        changed = os.stat(parent, follow_symlinks=False)
        assert changed.st_uid == 65534, "root ownership mutation did not take effect"
        assert changed.st_gid == before.st_gid
        assert (changed.st_dev, changed.st_ino) == (before.st_dev, before.st_ino)

        pinned_entry = registry[owned]
        pinned_object_fd = pinned_entry.object_fd
        pinned_parent_fd = pinned_entry.parent_fd
        errors: list[str] = []
        _remove_owned_path(owned, registry, errors)

        after_refusal = os.stat(parent, follow_symlinks=False)
        assert after_refusal.st_uid == 65534
        assert owned.is_dir(), "cleanup removed the path after parent-owner drift"
        assert sentinel.read_text(encoding="utf-8") == "preserve-on-parent-owner-drift"
        assert errors and "parent directory identity/permissions changed" in errors[0]
        # Refusal preserves the untrusted path but disposes the registry entry
        # and closes both pins, avoiding descriptor leaks on fail-closed exit.
        assert owned not in registry, "refused cleanup retained a stale ownership registry entry"
        assert pinned_object_fd > 2 and pinned_parent_fd > 2
        assert pinned_entry.object_fd == -1 and pinned_entry.parent_fd == -1
    finally:
        try:
            os.chown(parent, before.st_uid, before.st_gid)
            restored = os.stat(parent, follow_symlinks=False)
            assert restored.st_uid == before.st_uid, "parent UID restoration did not read back"
            assert restored.st_gid == before.st_gid, "parent GID restoration did not read back"
            assert (restored.st_dev, restored.st_ino) == (before.st_dev, before.st_ino)
        finally:
            # The refused entry retains open descriptors; close them even if
            # owner restoration itself fails.
            entry = registry.pop(owned, None)
            if entry is not None:
                entry.close()
