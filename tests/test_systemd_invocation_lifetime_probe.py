from __future__ import annotations

from ci.systemd_invocation_lifetime_probe import main


def test_probe_refuses_without_both_disposable_vm_confirmations(monkeypatch, capsys):
    monkeypatch.delenv("FRONTIER_DISPOSABLE_SYSTEMD_VM", raising=False)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    assert main([]) == 2
    captured = capsys.readouterr()
    assert '"status": "REFUSED"' in captured.out
    assert "FRONTIER_DISPOSABLE_SYSTEMD_VM=YES" in captured.out


def test_pip_report_must_match_hash_pinned_jeepney_wheel(tmp_path):
    import json
    import pytest
    from pathlib import Path
    from ci.systemd_invocation_lifetime_probe import _verify_pip_report

    lock = tmp_path / "requirements-tcb-dbus.txt"
    wheel_hash = "a" * 64
    lock.write_text(
        "jeepney==0.9.0 " + "\\" + "\n    --hash=sha256:" + wheel_hash + "\n",
        encoding="utf-8",
    )
    report = tmp_path / "pip-report.json"
    report.write_text(json.dumps({
        "version": "1",
        "pip_version": "25.0",
        "install": [{
            "metadata": {"name": "jeepney", "version": "0.9.0"},
            "download_info": {
                "url": "https://example.invalid/jeepney-0.9.0-py3-none-any.whl",
                "archive_info": {"hashes": {"sha256": wheel_hash}},
            },
        }],
    }), encoding="utf-8")
    assert _verify_pip_report(lock, report)["expected_wheel_sha256"] == wheel_hash

    altered = json.loads(report.read_text(encoding="utf-8"))
    altered["install"][0]["download_info"]["archive_info"]["hashes"]["sha256"] = "b" * 64
    report.write_text(json.dumps(altered), encoding="utf-8")
    with pytest.raises(RuntimeError, match="wheel hash differs"):
        _verify_pip_report(lock, report)


def test_pip_provenance_files_reject_symlink_paths(tmp_path):
    import pytest
    from ci.systemd_invocation_lifetime_probe import _read_regular_file_nofollow

    target = tmp_path / "real-report.json"
    target.write_text('{"safe":true}', encoding="utf-8")
    link = tmp_path / "report.json"
    link.symlink_to(target)
    with pytest.raises(OSError):
        _read_regular_file_nofollow(link, max_size=1024)
