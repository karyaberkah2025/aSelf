from __future__ import annotations

from dataclasses import replace

import os
import pytest

from sandbox.run_envelope import (
    CgroupDirectoryPin,
    RunEnvelopeIdentity,
    RunEnvelopeObservation,
    build_enrollment_record_digest,
    evaluate_run_envelope,
    finalize_run_envelope,
)


def identity() -> RunEnvelopeIdentity:
    run_id = "run-" + "a" * 24
    provisional = RunEnvelopeIdentity(
        run_id=run_id,
        unit_name=f"frontier-run@{run_id}.service",
        invocation_id="b" * 32,
        control_group=f"/system.slice/frontier-run@{run_id}.service",
        cgroup_dev=11,
        cgroup_ino=22,
        delegated_parent="/system.slice",
        parent_dev=11,
        parent_ino=3,
        cgroup_type="domain",
        policy_digest="c" * 64,
        payload_digest="d" * 64,
        backend_pid=12345,
        backend_uid=1001,
        backend_gid=1001,
        backend_start_time="123",
        backend_boot_id="11111111-2222-3333-4444-555555555555",
        enrollment_record_digest="0" * 64,
    )
    return replace(
        provisional,
        enrollment_record_digest=build_enrollment_record_digest(provisional),
    )


def observation(item: RunEnvelopeIdentity) -> RunEnvelopeObservation:
    return RunEnvelopeObservation(
        unit_name=item.unit_name,
        invocation_id=item.invocation_id,
        control_group=item.control_group,
        cgroup_dev=item.cgroup_dev,
        cgroup_ino=item.cgroup_ino,
        cgroup_type="domain",
        delegated_parent=item.delegated_parent,
        parent_dev=item.parent_dev,
        parent_ino=item.parent_ino,
        policy_digest=item.policy_digest,
        enrollment_record_digest=item.enrollment_record_digest,
        cgroup_dirfd_pinned=True,
        enrollment_record_verified=True,
        tcb_authority_present=True,
        active_state="inactive",
        sub_state="dead",
        populated=False,
        process_enumeration_complete=True,
        process_set_empty=True,
        resource_policy_verified=True,
        confinement_policy_preserved=True,
        observer_authoritative=True,
        subtree_kill_requested=True,
        cgroup_root_removed=False,
        cgroup_root_identity_verified=True,
        subtree_removal_evidence_verified=True,
        dac_containment_verified=True,
        invocation_id_current=item.invocation_id,
        restart_policy="no",
        n_restarts=0,
        unit_result="signal",
        oom_kill_count=0,
        control_group_current=item.control_group,
        systemd_job_result="done",
        systemd_job_path="/org/freedesktop/systemd1/job/77",
        systemd_job_unit=item.unit_name,
        systemd_job_sender=":1.42",
        systemd_manager_owner=":1.42",
        cgroup_fd_state="empty",
        cgroup_path_state="same_ino",
        cgroup_procs_empty=True,
        pids_current=0,
        cgroup_children_empty=True,
        unit_loaded=True,
        unit_name_single_use=True,
        pre_stop_wal_sealed=True,
        unit_gc_verified=False,
        termination_mode="DIRECT",
        unit_lease_sha256="a" * 64,
        pre_stop_wal_sha256="b" * 64,
    )


def test_run_envelope_requires_full_identity_and_independent_closure():
    item = identity()
    item.validate()
    verdict = evaluate_run_envelope(item, observation(item))
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"
    assert verdict.reasons == (
        "authenticated external TCB enrollment/observation MAC is absent",
    )
    assert not verdict.verified


def test_invocation_id_expected_absent_requires_complete_direct_cleanup_proof():
    from sandbox.run_envelope import classify_invocation_id_state

    item = identity()
    seen = replace(
        observation(item), invocation_id_current="",
        invocation_id_read_status="EMPTY",
    )
    assert classify_invocation_id_state(item, seen) == "EXPECTED_ABSENT"
    verdict = evaluate_run_envelope(item, seen)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"

    for forged in (
        replace(seen, cgroup_children_empty=False),
        replace(seen, cgroup_children_empty=None),
        replace(seen, cgroup_procs_empty=False),
        replace(seen, pids_current=1),
        replace(seen, systemd_job_result="failed"),
        replace(seen, unit_name_single_use=False),
        replace(seen, pre_stop_wal_sealed=False),
    ):
        assert classify_invocation_id_state(item, forged) == "MISMATCH"
        rejected = evaluate_run_envelope(item, forged)
        assert rejected.status == "INCOMPLETE"
        assert "invocation_id_state_valid" in rejected.reasons



def test_invocation_id_read_failures_are_blocked_not_downgraded_to_absence():
    from sandbox.run_envelope import classify_invocation_id_state

    item = identity()
    for status in ("UNAVAILABLE", "UNRECORDED"):
        failed_read = replace(
            observation(item), invocation_id_current="",
            invocation_id_read_status=status,
        )
        assert classify_invocation_id_state(item, failed_read) == "BLOCKED"
        verdict = evaluate_run_envelope(item, failed_read)
        assert verdict.status == "INCOMPLETE"
        assert "invocation_id_state_valid" in verdict.reasons


def test_verified_gc_requires_explicit_unit_gone_read_status():
    from sandbox.run_envelope import classify_invocation_id_state

    item = identity()
    gc_observation = replace(
        observation(item),
        termination_mode="VERIFIED_GC",
        unit_loaded=False,
        unit_gc_verified=True,
        invocation_id_current="",
        invocation_id_read_status="EMPTY",
        control_group_current="",
        cgroup_fd_state="dead",
        cgroup_path_state="absent",
        cgroup_root_removed=True,
        populated=None,
    )
    assert classify_invocation_id_state(item, gc_observation) == "MISMATCH"
    explicit_gone = replace(gc_observation, invocation_id_read_status="UNIT_GONE")
    assert classify_invocation_id_state(item, explicit_gone) == "EXPECTED_ABSENT"

def test_invocation_id_mismatch_never_becomes_expected_absent():
    from sandbox.run_envelope import classify_invocation_id_state

    item = identity()
    changed = replace(observation(item), invocation_id_current="e" * 32)
    assert classify_invocation_id_state(item, changed) == "MISMATCH"
    verdict = evaluate_run_envelope(item, changed)
    assert verdict.status == "INCOMPLETE"
    assert "invocation_id_state_valid" in verdict.reasons


def test_direct_closure_rejects_empty_counters_with_child_cgroup_present():
    from sandbox.run_envelope import classify_invocation_id_state

    item = identity()
    forged = replace(observation(item), cgroup_children_empty=False)
    assert classify_invocation_id_state(item, forged) != "EXPECTED_ABSENT"
    verdict = evaluate_run_envelope(item, forged)
    assert verdict.status == "INCOMPLETE"
    assert "termination_mode_valid" in verdict.reasons


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("invocation_id", "d" * 32),
        ("control_group", "/system.slice/replaced.service"),
        ("cgroup_ino", 999),
        ("cgroup_type", "threaded"),
        ("parent_ino", 999),
        ("policy_digest", "d" * 64),
        ("enrollment_record_digest", "d" * 64),
        ("cgroup_dirfd_pinned", False),
        ("enrollment_record_verified", False),
        ("tcb_authority_present", False),
        ("active_state", "active"),
        ("sub_state", "running"),
        ("populated", True),
        ("process_enumeration_complete", False),
        ("process_set_empty", False),
        ("resource_policy_verified", False),
        ("confinement_policy_preserved", False),
        ("observer_authoritative", False),
        ("subtree_kill_requested", False),
        ("cgroup_root_removed", False),
        ("cgroup_root_identity_verified", False),
        ("subtree_removal_evidence_verified", False),
    ],
)
def test_any_identity_or_evidence_gap_is_incomplete(field, value):
    item = identity()
    seen = replace(observation(item), **{field: value})
    verdict = evaluate_run_envelope(item, seen)
    assert verdict.status == "INCOMPLETE"
    assert not verdict.verified


def test_identity_rejects_non_child_cgroup_and_wrong_unit():
    item = identity()
    with pytest.raises(ValueError, match="direct child"):
        replace(item, control_group="/system.slice/team/run").validate()
    with pytest.raises(ValueError, match="unit name"):
        replace(item, unit_name="frontier-other.service").validate()
    with pytest.raises(ValueError, match="direct child"):
        replace(
            item,
            control_group="/system.slice/frontier-different.service",
        ).validate()
    with pytest.raises(ValueError, match="positive exact integer"):
        replace(item, cgroup_ino=0).validate()



def test_enrollment_record_digest_rejects_invocation_substitution():
    item = identity()
    replaced_identity = replace(item, invocation_id="d" * 32)
    with pytest.raises(ValueError, match="enrollment record digest"):
        replaced_identity.validate()


def test_finalizer_without_external_tcb_authority_never_verifies():
    item = identity()

    class UntrustedController:
        def stop_exact_invocation(self, received, timeout_seconds):
            raise AssertionError("must not call an unauthoritative controller")

        def observe_after_stop(self, received):
            raise AssertionError("must not observe through an unauthoritative controller")

    verdict = finalize_run_envelope(UntrustedController(), item)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_AUTHORITY_ABSENT"


def test_cgroup_directory_pin_prevents_path_substitution_and_inode_reuse(tmp_path):
    original = tmp_path / "frontier-run-pin"
    original.mkdir()
    (original / "sentinel").write_text("original", encoding="ascii")
    pin = CgroupDirectoryPin.open(original)
    try:
        original_stat = os.fstat(pin.fd)
        assert pin.matches_current_path()
        moved = tmp_path / "frontier-run-pin-old"
        original.rename(moved)
        original.mkdir()
        (original / "sentinel").write_text("replacement", encoding="ascii")
        assert not pin.matches_current_path()
        pinned_stat = os.fstat(pin.fd)
        assert (pinned_stat.st_dev, pinned_stat.st_ino) == (
            original_stat.st_dev, original_stat.st_ino
        )
        child_fd = pin.open_child("sentinel", os.O_RDONLY)
        try:
            assert os.read(child_fd, 32) == b"original"
        finally:
            os.close(child_fd)
    finally:
        pin.close()


def test_open_directory_fd_prevents_inode_reuse_after_rmdir_and_recreate(tmp_path):
    original = tmp_path / "frontier-run-reuse"
    original.mkdir()
    pin = CgroupDirectoryPin.open(original)
    try:
        pinned = os.fstat(pin.fd)
        original.rmdir()
        original.mkdir()
        replacement = os.stat(original, follow_symlinks=False)
        still_pinned = os.fstat(pin.fd)
        assert (still_pinned.st_dev, still_pinned.st_ino) == (
            pinned.st_dev, pinned.st_ino
        )
        assert (replacement.st_dev, replacement.st_ino) != (
            pinned.st_dev, pinned.st_ino
        )
        assert not pin.matches_current_path()
    finally:
        pin.close()


def test_cgroup_directory_pin_rejects_symlink_and_parent_components(tmp_path):
    real = tmp_path / "real"
    real.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real, target_is_directory=True)
    with pytest.raises(OSError):
        CgroupDirectoryPin.open(link)


def test_finalizer_stops_exact_invocation_before_observing():
    item = identity()
    calls = []

    class Controller:
        tcb_authority_present = True

        def stop_exact_invocation(self, received, timeout_seconds):
            assert received == item
            assert timeout_seconds == 4.0
            calls.append("stop")

        def observe_after_stop(self, received):
            assert received == item
            calls.append("observe")
            return observation(item)

    verdict = finalize_run_envelope(Controller(), item, timeout_seconds=4)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"
    assert calls == ["stop", "observe"]



def test_boolean_tcb_claims_and_plain_record_digest_cannot_issue_verified():
    item = identity()
    seen = observation(item)
    assert seen.tcb_authority_present is True
    assert seen.enrollment_record_verified is True
    verdict = evaluate_run_envelope(item, seen)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_ATTESTOR_NOT_INTEGRATED"
    assert not verdict.verified


def test_finalizer_fails_closed_on_controller_stop_failure():
    item = identity()

    class Controller:
        tcb_authority_present = True

        def stop_exact_invocation(self, received, timeout_seconds):
            raise TimeoutError("systemd stop timeout")

        def observe_after_stop(self, received):
            raise AssertionError("observation must not run after failed stop")

    verdict = finalize_run_envelope(Controller(), item)
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_TCB_STOP_OR_OBSERVATION_FAILED"

def test_inspect_cgroup_children_empty_uses_pinned_directory_fd(tmp_path):
    import os
    from sandbox.run_envelope import inspect_cgroup_children_empty

    flags = getattr(os, "O_PATH", os.O_RDONLY) | getattr(os, "O_DIRECTORY", 0)
    root_fd = os.open(tmp_path, flags | getattr(os, "O_CLOEXEC", 0))
    try:
        assert inspect_cgroup_children_empty(root_fd) is True
        child = tmp_path / "empty-child"
        child.mkdir()
        assert inspect_cgroup_children_empty(root_fd) is False
        child.rmdir()
        link = tmp_path / "child-link"
        link.symlink_to(tmp_path, target_is_directory=True)
        assert inspect_cgroup_children_empty(root_fd) is False
        link.unlink()
    finally:
        os.close(root_fd)


def test_inspect_cgroup_children_empty_rejects_bad_fd():
    import pytest
    from sandbox.run_envelope import inspect_cgroup_children_empty

    with pytest.raises(ValueError):
        inspect_cgroup_children_empty(-1)



def test_run_envelope_rejects_jobremoved_from_non_systemd_sender():
    item = identity()
    forged = replace(
        observation(item),
        systemd_job_sender=":1.999",
        systemd_manager_owner=":1.42",
    )
    verdict = evaluate_run_envelope(item, forged)
    assert verdict.status == "INCOMPLETE"
    assert "systemd_stop_job_identity_authenticated" in verdict.reasons
