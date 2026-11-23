from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path

from ci.trusted_aeda_5vm_verify import REQUIRED_JUNIT, verify_vm

SUBJECT = "a" * 40
VERIFIER = "b" * 40
H = "c" * 64
SYSCTL = {
    "kernel.unprivileged_bpf_disabled": "2",
    "kernel.yama.ptrace_scope": "1",
    "kernel.dmesg_restrict": "1",
    "kernel.kptr_restrict": "2",
    "kernel.apparmor_restrict_unprivileged_userns": "1",
}


def write_json(path: Path, value):
    path.write_text(json.dumps(value), encoding="utf-8")


def make_vm(root: Path, vm: int):
    evidence = root / "evidence"
    evidence.mkdir()
    env = {
        "trial": str(vm),
        "boot_id": f"00000000-0000-0000-0000-{vm:012x}",
        "product_uuid": f"10000000-0000-0000-0000-{vm:012x}",
        "runner_name": f"runner-{vm}",
        "arch": "x86_64",
        "kernel": "7.0.0-1017-azure",
        "image_version": "20261116.376.1",
        "apparmor_parser": "AppArmor parser version 4.0.1",
        "bwrap": "bubblewrap 0.9.0",
        "systemd": "systemd 255.4",
        "subject_sha": SUBJECT,
        "verifier_sha": VERIFIER,
        "sysctl": SYSCTL,
    }
    gate = {
        "run_id": "123456789",
        "commit": SUBJECT,
        "environment_guard": "PASS",
        "policy_guard": "PASS",
        "environment_profile_status": "QUALIFIED",
        "gate_A_stack_transition": "PASS",
        "gate_B_host_cgroup_containment": "PASS",
        "gate_C_worker_missing_fail_closed": "PASS",
        "gate_C_classification": "PASS_FULL",
        "supervisor_mutation_control": "PASS",
        "trial_count_requested": 5,
        "trial_count_completed": 5,
        "policy_hash_match": True,
        "policy_contains_audit": False,
        "policy_sha256": H,
        "classifier_sha256": "d" * 64,
        "fork_race_control": {
            "kill_verification": {
                "verified": True,
                "populated_after": "0",
                "pids_current_after": 0,
                "cgroup_procs_empty": True,
                "pinned_fd_identity_matches": True,
            },
            "unit_cleanup": {"verified": True, "observed_host_pids_still_alive": []},
        },
    }
    variants = {
        "cleanup_verified": True,
        "production_policy_modified": False,
        "variants": [
            {"variant": "V2", "status": "OBSERVED_EXPECTED"},
            {"variant": "V3", "status": "OBSERVED_EXPECTED"},
        ],
    }
    write_json(evidence / "github_actions_env_fingerprint.json", env)
    write_json(evidence / "github_actions_aeda_gate_split.json", gate)
    write_json(evidence / "github_actions_aeda_gate_c_variants.json", variants)
    rt = {
        "status": "PASS",
        "rt82": {"status": "PASS"},
        "rt85": {"status": "PASS"},
        "rt85_negative_control": {"status": "PASS"},
        "rt86_kill_policy": {"status": "PASS"},
        "rt86_counter_capture": {"status": "PASS"},
    }
    write_json(evidence / "github_actions_rt85_rt86_systemd_probe.json", rt)
    write_json(evidence / "github_actions_outer_systemd_unit_active.json", {
        "status": "PASS",
        "properties": {
            "Type": "exec", "KillMode": "control-group", "Restart": "no",
            "OOMPolicy": "continue", "DelegateSubgroup": "init", "NRestarts": "0",
        },
    })
    write_json(evidence / "github_actions_delegated_cgroup.json", {
        "enabled_controllers": ["cpu", "memory", "pids"],
        "service_root_processes": [],
    })
    write_json(evidence / "github_actions_preflight.json", {"strict_ready": True})
    (evidence / "github_actions_lifecycle_status.txt").write_text(
        "STRICT_LIFECYCLE_STATUS=PASS\\n", encoding="utf-8"
    )
    wal_dir = root / "aeda_release_journal"
    wal_dir.mkdir()
    wal_entries = []
    for category, count in (
        ("positive", 5),
        ("worker-missing-control-before", 5),
        ("worker-missing-control-after", 5),
    ):
        for index in range(1, count + 1):
            token = f"{vm:02x}{index:02x}" + "a" * 8
            filename = f"frontier-aeda-{category}-{token}.service.json"
            unit = filename[:-5]
            journal = {
                "schema": "FRONTIER-AEDA-RELEASE-WAL-1",
                "unit": unit,
                "unit_cgroup": f"/system.slice/{unit}",
                "cgroup_identity": {"st_dev": 32, "st_ino": vm * 100 + index},
                "supervisor_pid": 1234,
                "monotonic_ns": vm * 100000 + index,
                "release_attempted": True,
            }
            raw = json.dumps(journal, sort_keys=True).encode("utf-8")
            (wal_dir / filename).write_bytes(raw)
            wal_entries.append(f"{hashlib.sha256(raw).hexdigest()}  {filename}")
    (wal_dir / "SHA256SUMS").write_text("\\n".join(wal_entries) + "\\n", encoding="utf-8")
    junit = '<testsuites><testsuite tests="1" failures="0" errors="0" skipped="0"><testcase classname="trusted" name="ok"/></testsuite></testsuites>'
    for name in REQUIRED_JUNIT:
        (evidence / name).write_text(junit, encoding="utf-8")


class TrustedVerifierTests(unittest.TestCase):
    def test_accepts_complete_single_vm_raw_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, VERIFIER)
            self.assertEqual(result["errors"], [])
            self.assertTrue(result["fork_race_direct_verified"])

    def test_product_uuid_is_optional_when_boot_and_runner_identity_exist(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            env_path = root / "evidence/github_actions_env_fingerprint.json"
            env = json.loads(env_path.read_text())
            env["product_uuid"] = None
            write_json(env_path, env)
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, VERIFIER)
            self.assertEqual(result["errors"], [])

    def test_rejects_collapsed_subject_and_verifier_trust_domain(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            env_path = root / "evidence/github_actions_env_fingerprint.json"
            env = json.loads(env_path.read_text())
            env["verifier_sha"] = SUBJECT
            write_json(env_path, env)
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, SUBJECT)
            self.assertTrue(any("TRUST_DOMAIN_COLLAPSED" in item or "VERIFIER_SHA_MISMATCH" in item for item in result["errors"]))

    def test_rejects_pinned_path_removal_without_direct_counter_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            gate_path = root / "evidence/github_actions_aeda_gate_split.json"
            gate = json.loads(gate_path.read_text())
            kill = gate["fork_race_control"]["kill_verification"]
            kill.update({
                "verification_mode": "pinned_cgroup_removed",
                "populated_after": None,
                "pids_current_after": None,
                "cgroup_procs_empty": False,
            })
            write_json(gate_path, gate)
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, VERIFIER)
            self.assertTrue(any(item.startswith("DIRECT_CGROUP_EMPTY_PROOF_MISSING") for item in result["errors"]))

    def test_rejects_wal_manifest_digest_mismatch(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            journal = next((root / "aeda_release_journal").glob("frontier-aeda-positive-*.service.json"))
            journal.write_text('{"tampered":true}', encoding="utf-8")
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, VERIFIER)
            self.assertTrue(any(item.startswith("WAL_DIGEST_MISMATCH") for item in result["errors"]))

    def test_rejects_wal_without_durable_release_attempt(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            wal_dir = root / "aeda_release_journal"
            journal = next(wal_dir.glob("frontier-aeda-positive-*.service.json"))
            data = json.loads(journal.read_text())
            data["release_attempted"] = False
            raw = json.dumps(data, sort_keys=True).encode("utf-8")
            journal.write_bytes(raw)
            sums = []
            for path in sorted(wal_dir.glob("*.service.json")):
                sums.append(f"{hashlib.sha256(path.read_bytes()).hexdigest()}  {path.name}")
            (wal_dir / "SHA256SUMS").write_text("\\n".join(sums) + "\\n", encoding="utf-8")
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, VERIFIER)
            self.assertTrue(any(item.startswith("WAL_RELEASE_ATTEMPT_NOT_DURABLE") for item in result["errors"]))

    def test_rejects_missing_junit_file(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            make_vm(root, 1)
            (root / "evidence" / REQUIRED_JUNIT[0]).unlink()
            os.environ["GITHUB_RUN_ID"] = "123456789"
            result = verify_vm(root, 1, SUBJECT, VERIFIER)
            self.assertTrue(any(item.startswith("JUNIT_FILE_COUNT") for item in result["errors"]))


if __name__ == "__main__":
    unittest.main()
