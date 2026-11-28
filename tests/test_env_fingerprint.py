from __future__ import annotations

import json
from types import SimpleNamespace

from ci import env_fingerprint


def test_first_line_rejects_nonzero_command_even_with_stderr(monkeypatch):
    monkeypatch.setattr(
        env_fingerprint.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=1, stdout="", stderr="not a version"),
    )
    assert env_fingerprint.first_line(["missing-tool", "--version"]) is None


def test_first_line_accepts_successful_version_output(monkeypatch):
    monkeypatch.setattr(
        env_fingerprint.subprocess,
        "run",
        lambda *a, **k: SimpleNamespace(returncode=0, stdout="tool 1.2.3\nextra\n", stderr=""),
    )
    assert env_fingerprint.first_line(["tool", "--version"]) == "tool 1.2.3"


def test_product_uuid_is_optional_but_other_required_identity_is_enforced(monkeypatch, capsys):
    monkeypatch.setattr(
        env_fingerprint,
        "rd",
        lambda path: None if path == "/sys/class/dmi/id/product_uuid" else "available",
    )
    monkeypatch.setattr(env_fingerprint, "first_line", lambda cmd: "tool version 1")
    monkeypatch.setenv("RUNNER_NAME", "runner-7")
    monkeypatch.setenv("ImageVersion", "image-1")
    monkeypatch.setattr(
        "sys.argv",
        ["env_fingerprint.py", "--trial", "7", "--subject-sha", "a" * 40, "--verifier-sha", "b" * 40],
    )
    env_fingerprint.main()
    report = json.loads(capsys.readouterr().out)
    assert report["product_uuid"] is None
    assert "product_uuid" not in report["missing_required"]
    assert report["missing_required"] == []
    assert report["missing_sysctls"] == []
