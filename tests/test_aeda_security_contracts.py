from __future__ import annotations

import hashlib
import hmac
import json
import re
from pathlib import Path

import pytest

from ci.aeda_dynamicuser_cell_probe import _inner_bwrap_python, _is_worker_apparmor_stack, _stack_onexec_python
from ci.aeda_security_contracts import (
    IdentityLeaseManager,
    LeaseError,
    TwoPhaseJudge,
    judge_apparmor_label,
    judge_cgroup_visibility,
    judge_descendant_containment,
)


class FixedObserver:
    """Test-only stand-in for the independently deployed observation service."""

    def __init__(self, pre_snapshot, post_snapshot):
        self.pre_snapshot = pre_snapshot
        self.post_snapshot = post_snapshot

    def collect_pre_cleanup(self, run_id):
        assert self.pre_snapshot["run_id"] == run_id
        return {"snapshot": self.pre_snapshot, "evidence": b"pre-observer-evidence\n"}

    def collect_post_cleanup(self, run_id):
        assert self.post_snapshot["run_id"] == run_id
        return {"snapshot": self.post_snapshot, "evidence": b"post-observer-evidence\n"}


def process(pid, ppid, starttime, cgroup, uid=60001):
    return {
        "pid": pid,
        "ppid": ppid,  # deliberately not used for the containment decision
        "starttime": starttime,
        "cgroup": cgroup,
        "uids": [uid, uid, uid, uid],
        "identity_stable": True,  # collector asserts pidfd/starttime revalidation
    }


def clean_pre_snapshot(run_id):
    return {
        "run_id": run_id,
        "unit_invocation_id": "inv-" + run_id,
        "run_uid": 60001,
        "uid_isolation_verified": True,
        "run_cgroup": "/system.slice/" + run_id + ".service",
        "launcher_pid": 100,
        "processes": [
            process(100, 1, 1000, "/system.slice/" + run_id + ".service"),
        ],
        "enumeration_complete": True,
        "snapshot_consistent": True,
        "leaf_populated": True,
        "invariant_observations": {
            "I1": "PASS",
            "I3": "PASS",
            "I4": "PASS",
            "I5": "PASS",
            "I6": "PASS",
            "I7": "PASS",
            "I8": "PASS",
            "I9": "PASS",
            "I10": "PASS",
        },
    }


def clean_post_snapshot(run_id, state="inactive"):
    return {
        "run_id": run_id,
        "unit_invocation_id": "inv-" + run_id,
        "unit_state": state,
        "process_scan_complete": True,
        "surviving_processes": [],
    }


def signed_receipt(payload, key):
    signature = hmac.new(
        key,
        json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()
    return {"payload": payload, "signature": signature}


def receipt_verifier(key):
    def verify(receipt):
        expected = signed_receipt(receipt["payload"], key)["signature"]
        return hmac.compare_digest(receipt["signature"], expected)
    return verify


def test_nt01_apparmor_mismatch_blocks_and_exact_profile_passes() -> None:
    positive = judge_apparmor_label("frontier-ci-bwrap-worker (enforce)", "frontier-ci-bwrap-worker")
    negative = judge_apparmor_label(
        "frontier-ci-bwrap-worker-dummy (enforce)", "frontier-ci-bwrap-worker"
    )
    assert positive.status == "PASS"
    assert negative.status == "BLOCK"
    assert negative.code == "ERR_AA_PROFILE_MISMATCH"
    print(
        "NT-01 positive_control=PASS exact_profile; "
        f"negative_control={negative.status} code={negative.code}"
    )


def test_nt02_orphaned_identity_lease_blocks_uid_reuse(tmp_path: Path) -> None:
    registry = tmp_path / "rsystem" / "identity-leases.json"
    manager = IdentityLeaseManager(registry, (60001, 60002))
    first = manager.allocate("run-1", preferred_uid=60001)
    assert first["uid"] == 60001
    manager.mark_orphaned(60001, "run-1")

    reloaded = IdentityLeaseManager(registry, (60001, 60002))
    with pytest.raises(LeaseError) as caught:
        reloaded.allocate("run-2", preferred_uid=60001)
    assert caught.value.code == "ERR_UID_LEASE_NOT_CLEAN"
    alternative = reloaded.allocate("run-2")
    assert alternative["uid"] == 60002
    assert alternative["uid"] != 60001
    print(
        "NT-02 positive_control=PASS alternate_clean_uid=60002; "
        f"negative_control=BLOCK code={caught.value.code} orphaned_uid=60001"
    )


def test_nt03_cgroup_bind_and_visible_mount_are_blocked() -> None:
    clean_argv = [
        "/usr/bin/bwrap", "--ro-bind", "/usr", "/usr",
        "--proc", "/proc", "--tmpfs", "/tmp",
    ]
    clean_mountinfo = (
        "26 25 0:22 / /proc rw,nosuid,nodev,noexec,relatime - proc proc rw\n"
        "27 25 0:24 / /tmp rw,nosuid,nodev - tmpfs tmpfs rw,size=1024k\n"
    )
    positive = judge_cgroup_visibility(clean_argv, clean_mountinfo)
    injected = judge_cgroup_visibility(
        clean_argv + ["--bind", "/sys/fs/cgroup", "/tmp/escape-cg"],
        clean_mountinfo,
    )
    leaked_mount = judge_cgroup_visibility(
        clean_argv,
        clean_mountinfo + "28 25 0:30 / /tmp/escape-cg rw - cgroup2 cgroup rw\n",
    )
    assert positive.status == "PASS"
    assert injected.status == "BLOCK" and injected.code == "ERR_CGROUP_MOUNT_LEAK"
    assert leaked_mount.status == "BLOCK" and leaked_mount.code == "ERR_CGROUP_MOUNT_LEAK"
    print(
        "NT-03 positive_control=PASS no_cgroupfs; "
        f"argv_negative=BLOCK code={injected.code}; mountinfo_negative=BLOCK code={leaked_mount.code}"
    )


def test_nt04_pre_attach_descendant_escape_blocks_even_when_leaf_empty() -> None:
    run_cgroup = "/system.slice/run.service"
    clean = [
        process(100, 1, 1000, run_cgroup),
        process(101, 100, 1001, run_cgroup + "/worker"),
        process(102, 101, 1002, run_cgroup + "/worker"),
    ]
    escaped = [
        process(100, 1, 1000, run_cgroup),
        process(101, 100, 1001, "/system.slice"),
        process(102, 101, 1002, "/system.slice"),
    ]
    kwargs = {
        "run_uid": 60001,
        "uid_isolation_verified": True,
        "enumeration_complete": True,
        "snapshot_consistent": True,
        "leaf_populated": True,
    }
    positive = judge_descendant_containment(100, run_cgroup, clean, **kwargs)
    negative = judge_descendant_containment(
        100, run_cgroup, escaped, **{**kwargs, "leaf_populated": False}
    )
    assert positive.status == "PASS"
    assert negative.status == "BLOCK"
    assert negative.code == "ERR_PRE_ATTACH_ESCAPE"
    assert "101,102" in negative.detail
    print(
        "NT-04 positive_control=PASS run_uid_contained; "
        f"negative_control=BLOCK code={negative.code} leaf_populated=false"
    )


def test_nt04_reparented_worker_is_detected_without_ppid_link() -> None:
    run_cgroup = "/system.slice/run.service"
    reparented = [
        process(100, 1, 1000, run_cgroup),
        process(101, 1, 1001, "/system.slice"),
    ]
    verdict = judge_descendant_containment(
        100,
        run_cgroup,
        reparented,
        run_uid=60001,
        uid_isolation_verified=True,
        enumeration_complete=True,
        snapshot_consistent=True,
        leaf_populated=False,
    )
    assert verdict.status == "BLOCK"
    assert verdict.code == "ERR_PRE_ATTACH_ESCAPE"
    assert "101" in verdict.detail
    print("NT-04 reparented_child=BLOCK code=ERR_PRE_ATTACH_ESCAPE")


def test_nt04_incomplete_global_scan_is_not_pass() -> None:
    verdict = judge_descendant_containment(
        100,
        "/system.slice/run.service",
        [process(100, 1, 1000, "/system.slice/run.service")],
        run_uid=60001,
        uid_isolation_verified=True,
        enumeration_complete=False,
        snapshot_consistent=True,
        leaf_populated=True,
    )
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_PROCESS_SNAPSHOT_INCOMPLETE"
    malformed_leaf = judge_descendant_containment(
        100,
        "/system.slice/run.service",
        [process(100, 1, 1000, "/system.slice/run.service")],
        run_uid=60001,
        uid_isolation_verified=True,
        enumeration_complete=True,
        snapshot_consistent=True,
        leaf_populated="false",
    )
    assert malformed_leaf.status == "INCOMPLETE"
    assert malformed_leaf.code == "ERR_PROCESS_SNAPSHOT_INCOMPLETE"


def test_i08_forged_receipt_cannot_release_dirty_uid(tmp_path: Path) -> None:
    verifier_key = b"test-only-independent-verifier-key"
    manager = IdentityLeaseManager(
        tmp_path / "rsystem" / "identity-leases.json",
        (60001,),
        receipt_verifier=receipt_verifier(verifier_key),
    )
    lease = manager.allocate("run-forged-receipt", preferred_uid=60001)
    manager.mark_dirty(60001, "run-forged-receipt")
    payload = {
        "schema": "frontier-judge-clean-release-v1",
        "uid": 60001,
        "run_id": "run-forged-receipt",
        "lease_id": lease["lease_id"],
        "status": "PASS",
        "snapshot_sha256": "0" * 64,
        "evidence_sha256": "0" * 64,
    }
    forged = {"payload": payload, "signature": "0" * 64}
    with pytest.raises(LeaseError) as caught:
        manager.release_clean(60001, "run-forged-receipt", receipt=forged)
    assert caught.value.code == "ERR_UID_LEASE_SIGNATURE_INVALID"
    persisted = manager.path.read_text(encoding="utf-8")
    assert '"status":"DIRTY"' in persisted
    print("I8 forged_signature=BLOCK code=ERR_UID_LEASE_SIGNATURE_INVALID lease_remains=DIRTY")


def test_i08_receipt_is_bound_to_current_dirty_lease(tmp_path: Path) -> None:
    key = b"test-only-independent-verifier-key"
    manager = IdentityLeaseManager(
        tmp_path / "rsystem" / "identity-leases.json",
        (60001,),
        receipt_verifier=receipt_verifier(key),
    )
    first = manager.allocate("run-1", preferred_uid=60001)
    manager.mark_dirty(60001, "run-1")
    payload = {
        "schema": "frontier-judge-clean-release-v1",
        "uid": 60001,
        "run_id": "run-1",
        "lease_id": first["lease_id"],
        "status": "PASS",
        "snapshot_sha256": "1" * 64,
        "evidence_sha256": "2" * 64,
    }
    receipt = signed_receipt(payload, key)
    manager.release_clean(60001, "run-1", receipt=receipt)

    second = manager.allocate("run-2", preferred_uid=60001)
    manager.mark_dirty(60001, "run-2")
    with pytest.raises(LeaseError) as caught:
        manager.release_clean(60001, "run-2", receipt=receipt)
    assert caught.value.code == "ERR_UID_LEASE_CLEAN_PROOF_INVALID"
    state = json.loads(manager.path.read_text(encoding="utf-8"))
    slot = next(item for item in state["slots"].values() if item["uid"] == 60001)
    assert slot["status"] == "DIRTY"
    assert slot["lease_id"] == second["lease_id"]
    print("I8 valid_signature=PASS stale_lease_replay=BLOCK")


def test_i10_two_phase_judge_preserves_pre_cleanup_compromise(tmp_path: Path) -> None:
    run_id = "run-nt04"
    snapshot = clean_pre_snapshot(run_id)
    snapshot["processes"].append(process(101, 1, 1001, "/system.slice"))
    observer = FixedObserver(snapshot, clean_post_snapshot(run_id))
    judge = TwoPhaseJudge(b"frontier-test-only-judge-mac-key-32-bytes-minimum", observer)
    sealed = judge.seal_pre_cleanup(run_id, tmp_path / "run-nt04.evidence")
    assert sealed["cleanup_authorized"] is False
    assert sealed["pre_verdict"].status == "BLOCK"
    result = judge.verify_post_cleanup(sealed)
    assert result.status == "BLOCK"
    assert result.code == "ERR_PRE_ATTACH_ESCAPE"
    print("I10 pre_cleanup=BLOCK cleanup_authorized=false post_cleanup=inactive final=BLOCK")


def test_i10_positive_two_phase_receipt_requires_clean_post_state(tmp_path: Path) -> None:
    run_id = "run-clean"
    observer = FixedObserver(clean_pre_snapshot(run_id), clean_post_snapshot(run_id))
    judge = TwoPhaseJudge(b"frontier-test-only-judge-mac-key-32-bytes-minimum", observer)
    sealed = judge.seal_pre_cleanup(run_id, tmp_path / "run-clean.evidence")
    assert sealed["cleanup_authorized"] is True
    assert sealed["pre_verdict"].status == "PASS"
    result = judge.verify_post_cleanup(sealed)
    assert result.status == "PASS"
    print("I10 positive_control=PASS internal_pre_evaluation=PASS independent_post_state=inactive")


def test_i10_missing_external_invariant_evidence_is_incomplete(tmp_path: Path) -> None:
    run_id = "run-missing"
    snapshot = clean_pre_snapshot(run_id)
    del snapshot["invariant_observations"]["I9"]
    observer = FixedObserver(snapshot, clean_post_snapshot(run_id))
    judge = TwoPhaseJudge(b"frontier-test-only-judge-mac-key-32-bytes-minimum", observer)
    sealed = judge.seal_pre_cleanup(run_id, tmp_path / "run-missing.evidence")
    assert sealed["cleanup_authorized"] is False
    assert sealed["pre_verdict"].status == "INCOMPLETE"
    result = judge.verify_post_cleanup(sealed)
    assert result.status == "INCOMPLETE"
    print("I10 missing_invariant_evidence=INCOMPLETE cleanup_authorized=false")


def test_i10_rejects_evidence_tampering_and_deactivating_state(tmp_path: Path) -> None:
    judge_key = b"frontier-test-only-judge-mac-key-32-bytes-minimum"
    run_id = "run-tamper"
    observer = FixedObserver(clean_pre_snapshot(run_id), clean_post_snapshot(run_id))
    judge = TwoPhaseJudge(judge_key, observer)
    sealed = judge.seal_pre_cleanup(run_id, tmp_path / "run-tamper.evidence")
    Path(sealed["evidence_path"]).write_bytes(b"modified-evidence\n")
    tampered = judge.verify_post_cleanup(sealed)
    assert tampered.status == "BLOCK"
    assert tampered.code == "ERR_EVIDENCE_SEAL_MISMATCH"

    run_id = "run-deactivating"
    observer = FixedObserver(clean_pre_snapshot(run_id), clean_post_snapshot(run_id, "deactivating"))
    another_judge = TwoPhaseJudge(judge_key, observer)
    another = another_judge.seal_pre_cleanup(run_id, tmp_path / "run-deactivating.evidence")
    not_inactive = another_judge.verify_post_cleanup(another)
    assert not_inactive.status == "BLOCK"
    assert not_inactive.code == "ERR_UNIT_NOT_INACTIVE"
    print("I10 tamper=BLOCK; deactivating=BLOCK code=ERR_UNIT_NOT_INACTIVE")

def test_nt04_uid_isolation_must_be_independently_verified() -> None:
    verdict = judge_descendant_containment(
        100,
        "/system.slice/run.service",
        [process(100, 1, 1000, "/system.slice/run.service")],
        run_uid=60001,
        uid_isolation_verified=False,
        enumeration_complete=True,
        snapshot_consistent=True,
        leaf_populated=True,
    )
    assert verdict.status == "INCOMPLETE"
    assert verdict.code == "ERR_PROCESS_SNAPSHOT_INCOMPLETE"


@pytest.mark.parametrize(
    "label,expected",
    [
        ("frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)", True),
        ("frontier-ci-bwrap//&frontier-ci-bwrap-worker (complain)", False),
        ("frontier-ci-bwrap//&frontier-ci-bwrap-worker (kill)", False),
        ("frontier-ci-bwrap-worker (enforce)", False),
        ("frontier-ci-bwrap (enforce)", False),
        ("unconfined", False),
        ("frontier-ci-bwrap//&frontier-ci-bwrap-worker", False),
        ("frontier-ci-bwrap//&frontier-ci-bwrap-worker (enforce)\n", True),
        (None, False),
    ],
)
def test_aeda_worker_requires_exact_stacked_enforce_profile(label, expected):
    assert _is_worker_apparmor_stack(label) is expected


def test_aeda_stack_rule_adds_worker_restrictions_under_setup_domain():
    root = Path(__file__).resolve().parents[1]
    workflow = (root / "ci" / "reference" / "frontier-linux-lifecycle-apparmor-contract.yml").read_text(encoding="utf-8")
    policy = (root / "policy" / "frontier-ci-userns.apparmor").read_text(encoding="utf-8")
    assert "policy/frontier-ci-userns.apparmor" in workflow
    assert "policy_hash_match=true" in workflow
    assert not re.search(r"\baudit\b", policy, re.IGNORECASE)
    assert "/usr/bin/python3 ix," in policy
    assert "/usr/bin/python3.12 ix," in policy
    assert "change_profile /usr/bin/python3 -> &frontier-ci-bwrap-worker," in policy
    assert "change_profile /usr/bin/python3.12 -> &frontier-ci-bwrap-worker," in policy
    assert "pix -> &frontier-ci-bwrap-worker" not in policy
    assert "profile frontier-ci-bwrap /usr/bin/bwrap flags=(attach_disconnected.path=/proc,mediate_deleted)" in policy
    assert 'signal (receive, send) set=("exists", "kill") peer=frontier-ci-bwrap,' in policy
    assert "profile frontier-ci-bwrap-worker flags=(attach_disconnected.path=/dev,mediate_deleted)" in policy
    assert "/dev/dev/null rw," in policy
    assert "network netlink raw," in policy
    worker_profile = policy.split("profile frontier-ci-bwrap-worker", 1)[1].split("{", 1)[1].split("}", 1)[0]
    assert "flags=(attach_disconnected" not in worker_profile
    assert "capability sys_admin," not in worker_profile
    assert "deny mount," in worker_profile
    assert "deny network," in worker_profile
    assert "deny userns," in worker_profile
    assert "deny ptrace," in worker_profile
    assert "/dev/null rw," in worker_profile
    setup_profile = policy.split("profile frontier-ci-bwrap /usr/bin/bwrap", 1)[1].split(
        "profile frontier-ci-bwrap-worker", 1
    )[0]
    assert "owner /proc/[0-9]*/status r," in setup_profile
    assert "attach_disconnected.path=/proc,mediate_deleted" in setup_profile
    assert "owner /proc/proc/[0-9]*/uid_map rw," in setup_profile
    assert "owner /proc/proc/[0-9]*/gid_map rw," in setup_profile
    assert "owner /proc/proc/[0-9]*/setgroups rw," in setup_profile
    assert "owner /proc/proc/[0-9]*/mounts r," in setup_profile
    assert "owner /proc/proc/[0-9]*/mountinfo r," in setup_profile


def test_aeda_worker_negative_controls_include_nested_userns_network_and_path():
    source = (
        Path(__file__).resolve().parents[1]
        / "ci"
        / "aeda_dynamicuser_cell_probe.py"
    ).read_text(encoding="utf-8")
    assert "_userns_denied" in source
    assert "unshare(0x10000000)" in source
    assert '"userns_denied": _userns_denied()' in source
    assert 'os.readlink("/proc/self/ns/user")' in source
    assert 'os.stat("/proc/self/ns/user")' not in source
    assert '"workspace_canary_denied": _workspace_canary_denied()' in source
    assert 'FRONTIER_INNER_IDENTITY=' in source
    assert 'os.readlink("/proc/self/exe")' in source
    assert '"python_sys_executable": sys.executable' in source
    assert '"cap_eff": status.get("CapEff")' in source
    # Explicit AppArmor "deny userns" rules need not emit a kernel audit event.
    # Require the behavioral denial and exact stacked enforce label instead.
    assert 'worker_userns_ok = inner.get("userns_denied") is True' in source
    assert '_is_worker_apparmor_stack(label)' in source
    assert "inner.get(\"unix_socket_denied\") is True" in source
    assert 'inner.get("workspace_canary_denied") is True' in source

def test_aeda_inner_probe_source_is_real_multiline_python():
    source = _inner_bwrap_python()
    assert chr(10) in source
    assert chr(92) + "n" not in source
    compile(source, "<frontier-aeda-inner-probe>", "exec")



def test_aeda_dynamicuser_launcher_uses_explicit_stack_onexec_without_fallback():
    source = _stack_onexec_python("print('FRONTIER_STACKED_PAYLOAD')")
    assert "aa_stack_onexec" in source
    assert "FRONTIER_STACK_ONEXEC_ERRNO" in source
    assert "os.execv" in source
    assert "FRONTIER_STACKED_PAYLOAD" in source
