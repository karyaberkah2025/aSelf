from __future__ import annotations

import hashlib
import json

from ci.verify_release_journals import verify


def test_release_journal_verification_passes(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    identity = {"st_dev": 1, "st_ino": 2}
    payload = {
        "schema": "FRONTIER-AEDA-RELEASE-WAL-1",
        "release_attempted": True,
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity": identity,
        "supervisor_pid": 123,
        "monotonic_ns": 456,
    }
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    (journal_dir / f"{unit}.json").write_bytes(raw)
    report = {
        "trials": [{
            "positive_case": {
                "release_attempted": True,
                "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
                "release_journal_sha256": hashlib.sha256(raw).hexdigest(),
                "unit": unit,
                "unit_cgroup": cgroup,
                "cgroup_identity_at_launch": identity,
            }
        }]
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report))
    result = verify(report_path, journal_dir)
    assert result["status"] == "PASS"
    assert result["verified"] == 1


def test_release_journal_verification_rejects_digest_mismatch(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    (journal_dir / f"{unit}.json").write_text("{}")
    report = {
        "trials": [{
            "positive_case": {
                "release_attempted": True,
                "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
                "release_journal_sha256": "0" * 64,
                "unit": unit,
                "unit_cgroup": cgroup,
                "cgroup_identity_at_launch": {"st_dev": 1, "st_ino": 2},
            }
        }]
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report))
    result = verify(report_path, journal_dir)
    assert result["status"] == "FAIL"
    assert any("WAL_DIGEST_MISMATCH" in error for error in result["errors"])


def test_release_journal_verification_rejects_missing_wal(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    report = {
        "trials": [{
            "positive_case": {
                "release_attempted": True,
                "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
                "release_journal_sha256": "0" * 64,
                "unit": unit,
                "unit_cgroup": cgroup,
                "cgroup_identity_at_launch": {"st_dev": 1, "st_ino": 2},
            }
        }]
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps(report))
    result = verify(report_path, journal_dir)
    assert result["status"] == "FAIL"
    assert any("WAL_MISSING" in error for error in result["errors"])


def test_duplicate_identical_report_references_are_deduplicated(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    identity = {"st_dev": 1, "st_ino": 2}
    payload = {
        "schema": "FRONTIER-AEDA-RELEASE-WAL-1",
        "release_attempted": True,
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity": identity,
        "supervisor_pid": 123,
        "monotonic_ns": 456,
    }
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    (journal_dir / f"{unit}.json").write_bytes(raw)
    record = {
        "release_attempted": True,
        "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
        "release_journal_sha256": hashlib.sha256(raw).hexdigest(),
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity_at_launch": identity,
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({"trials": [{"positive_case": record}], "positive_cases": [record]}))
    result = verify(report_path, journal_dir)
    assert result["status"] == "PASS"
    assert result["records"] == 2
    assert result["unique_records"] == 1
    assert result["verified"] == 1


def test_conflicting_duplicate_report_references_are_rejected(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    identity = {"st_dev": 1, "st_ino": 2}
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    payload = {
        "schema": "FRONTIER-AEDA-RELEASE-WAL-1",
        "release_attempted": True,
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity": identity,
        "supervisor_pid": 123,
        "monotonic_ns": 456,
    }
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (journal_dir / f"{unit}.json").write_bytes(raw)
    base = {
        "release_attempted": True,
        "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
        "release_journal_sha256": hashlib.sha256(raw).hexdigest(),
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity_at_launch": identity,
    }
    changed = dict(base, release_journal_sha256="f" * 64)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({"trials": [{"positive_case": base}], "positive_cases": [changed]}))
    result = verify(report_path, journal_dir)
    assert result["status"] == "FAIL"
    assert any("WAL_REFERENCE_CONFLICT" in error for error in result["errors"])


def test_duplicate_identical_report_references_are_deduplicated(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    identity = {"st_dev": 1, "st_ino": 2}
    payload = {
        "schema": "FRONTIER-AEDA-RELEASE-WAL-1",
        "release_attempted": True,
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity": identity,
        "supervisor_pid": 123,
        "monotonic_ns": 456,
    }
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    (journal_dir / f"{unit}.json").write_bytes(raw)
    record = {
        "release_attempted": True,
        "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
        "release_journal_sha256": hashlib.sha256(raw).hexdigest(),
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity_at_launch": identity,
    }
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({"trials": [{"positive_case": record}], "positive_cases": [record]}))
    result = verify(report_path, journal_dir)
    assert result["status"] == "PASS"
    assert result["records"] == 2
    assert result["unique_records"] == 1
    assert result["verified"] == 1


def test_conflicting_duplicate_report_references_are_rejected(tmp_path):
    unit = "frontier-aeda-positive-1-0123456789ab.service"
    cgroup = f"/system.slice/{unit}"
    identity = {"st_dev": 1, "st_ino": 2}
    journal_dir = tmp_path / "journals"
    journal_dir.mkdir()
    payload = {
        "schema": "FRONTIER-AEDA-RELEASE-WAL-1",
        "release_attempted": True,
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity": identity,
        "supervisor_pid": 123,
        "monotonic_ns": 456,
    }
    raw = (json.dumps(payload, sort_keys=True, separators=(",", ":")) + "\n").encode()
    (journal_dir / f"{unit}.json").write_bytes(raw)
    base = {
        "release_attempted": True,
        "release_journal_path": f"/run/frontier/aeda-release-journal/{unit}.json",
        "release_journal_sha256": hashlib.sha256(raw).hexdigest(),
        "unit": unit,
        "unit_cgroup": cgroup,
        "cgroup_identity_at_launch": identity,
    }
    changed = dict(base, release_journal_sha256="f" * 64)
    report_path = tmp_path / "report.json"
    report_path.write_text(json.dumps({"trials": [{"positive_case": base}], "positive_cases": [changed]}))
    result = verify(report_path, journal_dir)
    assert result["status"] == "FAIL"
    assert any("WAL_REFERENCE_CONFLICT" in error for error in result["errors"])
