import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from ci import aeda_aggregate as agg

SHA = "a" * 40
H = "b" * 64
TUPLE = ("x86_64", "7.0.0-1017-azure", "20261116.376.1", "4.0.1", "0.9.0", "255.4")


def make_report(i, c="PASS_FULL"):
    return {
        "verdict": "PASS",  # sengaja ada; tidak boleh dipercaya
        "env": {
            "trial": str(i), "boot_id": f"00000000-0000-0000-0000-{i:012x}", "machine_id": f"mid-{i}",
            "product_uuid": f"10000000-0000-0000-0000-{i:012x}", "runner_name": f"runner-{i}",
            "arch": TUPLE[0], "kernel": TUPLE[1], "image_version": TUPLE[2],
            "apparmor_parser": TUPLE[3], "bwrap": TUPLE[4], "systemd": TUPLE[5],
            "subject_sha": SHA, "verifier_sha": "c" * 40,
            "sysctl": {
                "kernel.unprivileged_bpf_disabled": "2",
                "kernel.yama.ptrace_scope": "1",
                "kernel.dmesg_restrict": "1",
                "kernel.kptr_restrict": "2",
                "kernel.apparmor_restrict_unprivileged_userns": "1",
            },
        },
        "gates": {"A": "PASS", "B": "PASS", "C": c, "mutation": "PASS"},
        "tests": {"failed": 0, "skipped": 0},
        "kill": {"direct_verified": True},
        "policy_sha256": H, "classifier_sha256": "d" * 64,
    }


def wrap(data, i=0, sidecar=True):
    return {"path": f"r{i}/report.json", "digest": f"{i:064x}", "sidecar_ok": True if sidecar else None,
            "data": data}


def run(reports, **kw):
    kw.setdefault("expected", 5)
    kw.setdefault("trial_result", "success")
    kw.setdefault("qualified_tuples", [TUPLE])
    return agg.evaluate(reports, **kw)


def five(mut=None, c="PASS_FULL"):
    rs = [make_report(i, c) for i in range(1, 6)]
    if mut:
        mut(rs)
    return [wrap(r, i) for i, r in enumerate(rs, 1)]


class AggregatorTests(unittest.TestCase):
    def test_qualified_pass(self):
        self.assertEqual(run(five())["verdict"], "QUALIFIED_PASS")

    def test_conditional_is_candidate_only(self):
        r = run(five(c="PASS_CONDITIONAL"))
        self.assertEqual((r["verdict"], r["reason"]), ("CANDIDATE_ONLY", "gate_C_not_kernel_full"))

    def test_unqualified_environment_is_candidate_only(self):
        self.assertEqual(run(five(), qualified_tuples=[])["reason"], "environment_not_qualified")

    def test_verdict_field_is_not_trusted(self):
        def m(rs): rs[0]["gates"]["C"] = "FAIL"
        self.assertEqual(run(five(m))["verdict"], "REJECT")

    def test_environment_drift_rejected(self):
        def m(rs): rs[2]["env"]["kernel"] = "7.0.0-1014-aws"
        self.assertIn("ENV_TUPLE_DRIFT", run(five(m))["errors"])

    def test_arch_drift_rejected(self):
        def m(rs): rs[4]["env"]["arch"] = "aarch64"
        self.assertEqual(run(five(m))["verdict"], "REJECT")

    def test_duplicate_boot_id_rejected(self):
        def m(rs): rs[1]["env"]["boot_id"] = rs[0]["env"]["boot_id"]
        self.assertIn("boot_id_DUPLICATE", run(five(m))["errors"])

    def test_machine_id_duplicate_is_warning_by_default(self):
        def m(rs): rs[1]["env"]["machine_id"] = rs[0]["env"]["machine_id"]
        r = run(five(m))
        self.assertEqual(r["verdict"], "QUALIFIED_PASS")
        self.assertIn("MACHINE_ID_DUPLICATE", r["warnings"])

    def test_machine_id_duplicate_strict_mode(self):
        def m(rs): rs[1]["env"]["machine_id"] = rs[0]["env"]["machine_id"]
        self.assertEqual(run(five(m), require_distinct_machine_id=True)["verdict"], "REJECT")

    def test_missing_report_rejected(self):
        self.assertEqual(run(five()[:4])["verdict"], "REJECT")

    def test_skipped_or_cancelled_job_rejected(self):
        for res in ("skipped", "cancelled", "failure"):
            self.assertEqual(run(five(), trial_result=res)["verdict"], "REJECT", res)

    def test_skipped_tests_rejected(self):
        def m(rs): rs[0]["tests"]["skipped"] = 1
        self.assertEqual(run(five(m))["verdict"], "REJECT")

    def test_kill_not_verified_rejected(self):
        def m(rs): rs[3]["kill"]["direct_verified"] = False
        self.assertEqual(run(five(m))["verdict"], "REJECT")

    def test_sha_drift_rejected(self):
        def m(rs): rs[0]["env"]["subject_sha"] = "e" * 40
        self.assertIn("SUBJECT_SHA_DRIFT", run(five(m))["errors"])

    def test_missing_sidecar_rejected(self):
        rs = five()
        rs[0]["sidecar_ok"] = None
        self.assertEqual(run(rs)["verdict"], "REJECT")

    def test_digest_mismatch_rejected(self):
        rs = five()
        rs[0]["sidecar_ok"] = False
        self.assertEqual(run(rs)["verdict"], "REJECT")

    def test_missing_env_field_rejected(self):
        def m(rs): del rs[0]["env"]["boot_id"]
        self.assertEqual(run(five(m))["verdict"], "REJECT")


    def test_missing_product_uuid_rejected(self):
        def m(rs): rs[0]["env"].pop("product_uuid")
        self.assertEqual(run(five(m))["verdict"], "REJECT")

    def test_duplicate_product_uuid_rejected(self):
        def m(rs): rs[1]["env"]["product_uuid"] = rs[0]["env"]["product_uuid"]
        self.assertIn("product_uuid_DUPLICATE", run(five(m))["errors"])

    def test_sysctl_drift_rejected(self):
        def m(rs): rs[2]["env"]["sysctl"]["kernel.yama.ptrace_scope"] = "0"
        self.assertIn("SYSCTL_DRIFT", run(five(m))["errors"])

    def test_missing_sysctl_rejected(self):
        def m(rs): rs[0]["env"]["sysctl"].pop("kernel.kptr_restrict")
        self.assertEqual(run(five(m))["verdict"], "REJECT")

    def test_trial_set_mismatch_rejected(self):
        def m(rs): rs[4]["env"]["trial"] = "6"
        self.assertIn("TRIAL_SET_MISMATCH", run(five(m))["errors"])

    def test_hash_chain_changes_when_any_report_changes(self):
        a = run(five())["hash_chain"]
        rs = five()
        rs[2]["digest"] = "f" * 64
        self.assertNotEqual(a, run(rs)["hash_chain"])

    def test_file_loader_roundtrip_and_tamper(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            for i in range(1, 6):
                d = root / f"aeda-trial-{i}"
                d.mkdir()
                raw = json.dumps(make_report(i)).encode()
                (d / "report.json").write_bytes(raw)
                (d / "report.json.sha256").write_text(hashlib.sha256(raw).hexdigest() + "  report.json\n")
            ok = run(agg.load_reports(root))
            self.assertEqual(ok["verdict"], "QUALIFIED_PASS")
            (root / "aeda-trial-3" / "report.json").write_bytes(
                json.dumps(make_report(3, "PASS_FULL") | {"extra": 1}).encode())
            bad = run(agg.load_reports(root))
            self.assertEqual(bad["verdict"], "REJECT")
            self.assertTrue(any(e.startswith("DIGEST_MISMATCH") for e in bad["errors"]))


if __name__ == "__main__":
    unittest.main()