"""Fault-injection tests for fail-closed GHA preflight evidence handling."""

import json
from types import SimpleNamespace

import pytest

import ci.gha_sandbox_preflight as preflight_module
import sandbox.execution_backend as execution_backend


# Independent test oracle: do not derive this list from production or CI code.
_EXPECTED_PREFLIGHT_CHECK_IDS = (
    "linux_host",
    "bubblewrap_binary_identity",
    "bubblewrap",
    "bubblewrap_required_options",
    "libseccomp_filter",
    "cgroup_v2_delegation",
    "readonly_bind_mount",
    "network_namespace",
    "pid_namespace_private_proc",
    "no_new_privs",
    "bubblewrap_identity_stable",
    "preflight_check_coverage",
)


def _configure(monkeypatch, tmp_path, backend):
    output_file = tmp_path / "github_output.txt"
    env_file = tmp_path / "github_env.txt"
    output_file.write_text("", encoding="utf-8")
    env_file.write_text("", encoding="utf-8")

    monkeypatch.setattr(preflight_module, "REPO_ROOT", tmp_path)
    monkeypatch.setattr(
        preflight_module,
        "discover_current_cgroup_v2_dir",
        lambda: (None, {"status": "BLOCKED", "reason": "test fixture"}),
    )
    monkeypatch.setattr(
        preflight_module,
        "_load_trusted_bwrap_identity",
        lambda: {
            "bwrap_binary": "/trusted/bwrap",
            "bwrap_expected_sha256": "a" * 64,
            "bwrap_expected_dev": 1,
            "bwrap_expected_ino": 2,
            "bwrap_package": "bubblewrap",
            "bwrap_package_version": "0.9.0-1",
            "bwrap_package_architecture": "amd64",
            "bwrap_anchor_method": "apt-signed-index-extracted-deb-sha256-v1",
        },
    )
    monkeypatch.setattr(
        preflight_module,
        "SandboxExecutionBackend",
        lambda *args, **kwargs: backend,
    )
    monkeypatch.setenv("GITHUB_ACTIONS", "true")
    monkeypatch.setenv("GITHUB_WORKSPACE", str(tmp_path))
    monkeypatch.setenv("GITHUB_SHA", "a" * 40)
    monkeypatch.setenv("GITHUB_RUN_ID", "123456789")
    monkeypatch.setenv("GITHUB_OUTPUT", str(output_file))
    monkeypatch.setenv("GITHUB_ENV", str(env_file))
    return tmp_path / "evidence" / "github_actions_preflight.json", output_file


def _blocked_backend():
    def make_report():
        checks = [
            {
                "name": name,
                "status": "BLOCKED" if name == "cgroup_v2_delegation" else "PASS",
                "detail": "test fixture",
            }
            for name in preflight_module._EXPECTED_PREFLIGHT_CHECK_IDS
        ]
        payload = {
            "status": "BLOCKED",
            "platform": "Linux test-runner",
            "strict_ready": False,
            "blockers": ["cgroup_v2_delegation"],
            "checks": checks,
            "binary_identity": {"stable_across_preflight": True},
        }
        return SimpleNamespace(strict_ready=False, as_dict=lambda: payload)

    return SimpleNamespace(preflight=make_report)


def _inconsistent_ready_backend():
    def make_report():
        checks = [
            {
                "name": name,
                "status": "BLOCKED" if name == "cgroup_v2_delegation" else "PASS",
                "detail": "injected contradictory status",
            }
            for name in preflight_module._EXPECTED_PREFLIGHT_CHECK_IDS
        ]
        payload = {
            "status": "BLOCKED",
            "platform": "Linux test-runner",
            "strict_ready": True,
            "blockers": ["cgroup_v2_delegation"],
            "checks": checks,
            "binary_identity": {"stable_across_preflight": True},
        }
        # Simulate a buggy producer that also claims strict_ready=True.
        return SimpleNamespace(strict_ready=True, as_dict=lambda: payload)

    return SimpleNamespace(preflight=make_report)


def _assert_failure_artifact(path, output_file):
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["status"] == "BLOCKED"
    assert report["strict_ready"] is False
    assert report["strict_preflight"]["strict_ready"] is False
    outputs = output_file.read_text(encoding="utf-8")
    assert "strict_ready=false" in outputs
    assert "strict_ready=true" not in outputs


def test_independent_preflight_check_anchors_match_production_and_validator():
    assert preflight_module._EXPECTED_PREFLIGHT_CHECK_IDS == _EXPECTED_PREFLIGHT_CHECK_IDS
    assert execution_backend._REQUIRED_PREFLIGHT_REPORT_CHECK_IDS == _EXPECTED_PREFLIGHT_CHECK_IDS


def test_ready_claim_with_blocked_check_is_rejected_and_published_as_blocked(
    monkeypatch, tmp_path
):
    path, output_file = _configure(
        monkeypatch, tmp_path, _inconsistent_ready_backend()
    )

    result = preflight_module.main()

    assert result == 2
    _assert_failure_artifact(path, output_file)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["failure"]["type"] == "ValueError"
    assert "strict_ready" in report["failure"]["detail"]


def test_validator_rejects_unsupported_schema(tmp_path):
    path = tmp_path / "preflight.json"
    path.write_text(
        json.dumps({"schema": "FRONTIER-GHA-SANDBOX-PREFLIGHT-UNKNOWN"}),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="schema"):
        preflight_module._read_validated_preflight_report(path)


def test_missing_bwrap_identity_pin_is_blocked_and_exits_nonzero(
    monkeypatch, tmp_path
):
    path, output_file = _configure(monkeypatch, tmp_path, _blocked_backend())

    def missing_pin():
        raise RuntimeError("injected missing Bubblewrap identity pin")

    monkeypatch.setattr(preflight_module, "_load_trusted_bwrap_identity", missing_pin)
    result = preflight_module.main()

    assert result == 2
    _assert_failure_artifact(path, output_file)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["failure"]["type"] == "RuntimeError"
    assert "identity pin" in report["failure"]["detail"]


def test_valid_blocked_preflight_publishes_false_and_exits_zero(monkeypatch, tmp_path):
    path, output_file = _configure(monkeypatch, tmp_path, _blocked_backend())

    result = preflight_module.main()

    assert result == 0
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["schema"] == "FRONTIER-GHA-SANDBOX-PREFLIGHT-2"
    assert report["strict_ready"] is False
    assert "strict_ready=false" in output_file.read_text(encoding="utf-8")
    assert "strict_ready=true" not in output_file.read_text(encoding="utf-8")


def test_probe_runtime_error_writes_blocked_and_exits_nonzero(monkeypatch, tmp_path):
    backend = SimpleNamespace(
        preflight=lambda: (_ for _ in ()).throw(RuntimeError("injected probe crash"))
    )
    path, output_file = _configure(monkeypatch, tmp_path, backend)

    result = preflight_module.main()

    assert result == 2
    _assert_failure_artifact(path, output_file)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["failure"]["type"] == "RuntimeError"
    assert "injected probe crash" in report["failure"]["detail"]


def test_malformed_preflight_json_is_blocked_and_exits_nonzero(monkeypatch, tmp_path):
    path, output_file = _configure(monkeypatch, tmp_path, _blocked_backend())
    monkeypatch.setattr(
        preflight_module,
        "_write_preflight_report",
        lambda target, report: target.write_text("{malformed", encoding="utf-8"),
    )

    result = preflight_module.main()

    assert result == 2
    _assert_failure_artifact(path, output_file)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["failure"]["type"] == "JSONDecodeError"


def test_missing_preflight_json_is_blocked_and_exits_nonzero(monkeypatch, tmp_path):
    path, output_file = _configure(monkeypatch, tmp_path, _blocked_backend())
    monkeypatch.setattr(
        preflight_module,
        "_write_preflight_report",
        lambda target, report: None,
    )

    result = preflight_module.main()

    assert result == 2
    _assert_failure_artifact(path, output_file)
    report = json.loads(path.read_text(encoding="utf-8"))
    assert report["failure"]["type"] == "FileNotFoundError"


def test_main_refuses_non_github_context_before_creating_evidence(monkeypatch, tmp_path):
    monkeypatch.setattr(preflight_module, "REPO_ROOT", tmp_path)
    monkeypatch.delenv("GITHUB_ACTIONS", raising=False)
    monkeypatch.delenv("GITHUB_WORKSPACE", raising=False)
    monkeypatch.delenv("GITHUB_RUN_ID", raising=False)
    monkeypatch.delenv("GITHUB_SHA", raising=False)

    result = preflight_module.main()

    assert result == 2
    assert not (tmp_path / "evidence").exists()
