"""Regression tests for Bubblewrap help parsing and production option parity."""

import hashlib
import os
from pathlib import Path
from types import SimpleNamespace

import pytest

import sandbox.execution_backend as execution_backend


_REQUIRED_OPTIONS = execution_backend._BWRAP_REQUIRED_PRODUCTION_OPTIONS

# Independent owner-reviewed policy anchor. This must not be derived from production.
_EXPECTED_POLICY_OPTIONS = frozenset({
    "--die-with-parent",
    "--new-session",
    "--unshare-user",
    "--unshare-pid",
    "--unshare-net",
    "--unshare-ipc",
    "--unshare-uts",
    "--cap-drop",
    "--uid",
    "--gid",
    "--ro-bind",
    "--ro-bind-data",
    "--perms",
    "--dir",
    "--proc",
    "--dev",
    "--size",
    "--tmpfs",
    "--chdir",
    "--clearenv",
    "--setenv",
    "--seccomp",
    "--json-status-fd",
})


def _long_help_text(options=None) -> str:
    declared = _REQUIRED_OPTIONS if options is None else options
    option_lines = [f"    {option}" for option in declared]
    filler_lines = [
        f"    --example-option-{index:03d} {'x' * 50}"
        for index in range(50)
    ]
    return "\n".join(["usage: bwrap [OPTIONS...] [--] COMMAND [ARGS...]", *option_lines, *filler_lines])


def _make_preflight_backend(monkeypatch, help_result):
    backend = object.__new__(execution_backend.SandboxExecutionBackend)
    backend.bwrap = "/fake/bwrap"

    def fake_identity():
        evidence = {
            "status": "PASS",
            "path": "/fake/bwrap",
            "actual_sha256": "a" * 64,
            "st_dev": 1,
            "st_ino": 2,
        }
        return (
            execution_backend.CapabilityCheck(
                "bubblewrap_binary_identity", "PASS", "unit-test identity fixture"
            ),
            evidence,
        )

    backend._inspect_bwrap_binary_identity = fake_identity

    # These unit tests exercise option recognition only. Keep every unrelated
    # strict gate BLOCKED so this fixture can never imply strict_ready=True.
    backend.cgroup = SimpleNamespace(
        inspect=lambda: execution_backend.CapabilityCheck(
            "cgroup_v2_delegation",
            "BLOCKED",
            "not exercised by Bubblewrap option parser unit test",
        )
    )
    probe_names = {
        "_probe_readonly_mount": "readonly_bind_mount",
        "_probe_network_namespace": "network_namespace",
        "_probe_pid_private_proc": "pid_namespace_private_proc",
        "_probe_no_new_privs": "no_new_privs",
    }
    for method_name, check_name in probe_names.items():
        setattr(
            backend,
            method_name,
            lambda name=check_name: execution_backend.CapabilityCheck(
                name,
                "BLOCKED",
                "not exercised by Bubblewrap option parser unit test",
            ),
        )

    monkeypatch.setattr(execution_backend.sys, "platform", "linux")
    monkeypatch.setattr(execution_backend.platform, "platform", lambda: "Linux test-runner")

    def fake_filter():
        fd = os.open(os.devnull, os.O_RDONLY)
        return fd, "test-digest", ("test-denied-syscall",)

    monkeypatch.setattr(execution_backend, "build_bwrap_filter_fd", fake_filter)

    def fake_run(command, **kwargs):
        if command[-1] == "--version":
            return SimpleNamespace(returncode=0, stdout=b"bwrap 0.9.0", stderr=b"")
        if command[-1] == "--help":
            return help_result
        raise AssertionError(f"unexpected probe command: {command!r}")

    monkeypatch.setattr(execution_backend.subprocess, "run", fake_run)
    return backend


def _option_check(report):
    return next(check for check in report.checks if check.name == "bubblewrap_required_options")


def _extract_builder_options(command):
    """Parse the fixed production argv using explicit option arity, not -- prefixes."""
    arity = {
        "--die-with-parent": 0,
        "--new-session": 0,
        "--unshare-user": 0,
        "--unshare-pid": 0,
        "--unshare-net": 0,
        "--unshare-ipc": 0,
        "--unshare-uts": 0,
        "--disable-userns": 0,
        "--cap-drop": 1,
        "--uid": 1,
        "--gid": 1,
        "--ro-bind": 2,
        "--ro-bind-data": 2,
        "--perms": 1,
        "--dir": 1,
        "--proc": 1,
        "--dev": 1,
        "--size": 1,
        "--tmpfs": 1,
        "--chdir": 1,
        "--clearenv": 0,
        "--setenv": 2,
        "--seccomp": 1,
        "--json-status-fd": 1,
    }
    found = set()
    index = 1
    while index < len(command):
        token = command[index]
        if token == "--":
            break
        assert token in arity, f"unrecognized production builder token at argv[{index}]: {token!r}"
        found.add(token)
        value_count = arity[token]
        values = command[index + 1:index + 1 + value_count]
        assert len(values) == value_count, (
            f"missing value token(s) for {token!r} at argv[{index}]"
        )
        assert all(
            isinstance(value, str) and value and not value.startswith("--")
            for value in values
        ), f"invalid or option-looking value token(s) for {token!r}: {values!r}"
        index += 1 + value_count
    else:
        pytest.fail("production Bubblewrap command has no -- command separator")
    return found


def test_old_implementation_would_fail_on_long_help_output():
    help_text = _long_help_text()
    assert len(help_text) > 1000
    old_tail = help_text[-1000:]
    assert all(option not in old_tail for option in _REQUIRED_OPTIONS)


def test_preflight_recognizes_all_23_required_options_without_claiming_strict_ready(monkeypatch):
    result = SimpleNamespace(returncode=0, stdout=_long_help_text().encode(), stderr=b"")
    report = _make_preflight_backend(monkeypatch, result).preflight()

    assert _option_check(report).status == "PASS"
    assert report.strict_ready is False
    assert {
        "cgroup_v2_delegation",
        "readonly_bind_mount",
        "network_namespace",
        "pid_namespace_private_proc",
        "no_new_privs",
    }.issubset(set(report.blockers))


def test_production_option_manifest_matches_independent_reviewed_policy_anchor():
    assert len(_EXPECTED_POLICY_OPTIONS) == 23
    assert frozenset(_REQUIRED_OPTIONS) == _EXPECTED_POLICY_OPTIONS


def test_required_option_contract_matches_actual_production_builder():
    backend = object.__new__(execution_backend.SandboxExecutionBackend)
    backend.bwrap = "/usr/bin/bwrap"
    backend.limits = SimpleNamespace(tmpfs_max_bytes=16 * 1024 * 1024)
    command = backend._bwrap_command(
        Path("/workspace"),
        seccomp_fd=7,
        status_fd=8,
        mount_worker_seccomp_bpf=True,
        worker_seccomp_fd=17,
        worker_seccomp_sha256="a" * 64,
        worker_seccomp_size=128,
        worker_bootstrap_fd=19,
        worker_bootstrap_sha256="b" * 64,
        worker_bootstrap_size=4096,
        worker_payload_sha256="c" * 64,
        worker_payload_size=1234,
    )

    emitted = _extract_builder_options(command)
    required = set(_REQUIRED_OPTIONS)

    assert len(_REQUIRED_OPTIONS) == 23
    assert emitted == required


@pytest.mark.parametrize(
    "command",
    [
        ["/usr/bin/bwrap", "--uid", "--unshare-user", "--", "true"],
        ["/usr/bin/bwrap", "--uid", "65534", "unconsumed", "--", "true"],
        ["/usr/bin/bwrap", "--uid", "65534"],
    ],
)
def test_builder_option_extractor_rejects_missing_or_unconsumed_values(command):
    with pytest.raises((AssertionError, pytest.fail.Exception)):
        _extract_builder_options(command)


def test_missing_each_required_option_is_reported_as_blocked(monkeypatch):
    for missing in _REQUIRED_OPTIONS:
        help_text = _long_help_text(option for option in _REQUIRED_OPTIONS if option != missing)
        result = SimpleNamespace(returncode=0, stdout=help_text.encode(), stderr=b"")
        report = _make_preflight_backend(monkeypatch, result).preflight()
        check = _option_check(report)

        assert check.status == "BLOCKED"
        assert missing in check.detail
        assert report.strict_ready is False


def test_deeper_indented_continuation_cannot_satisfy_required_option(monkeypatch):
    help_text = _long_help_text().replace(
        "    --unshare-user",
        "        --unshare-user",
    )
    result = SimpleNamespace(returncode=0, stdout=help_text.encode(), stderr=b"")
    report = _make_preflight_backend(monkeypatch, result).preflight()

    assert _option_check(report).status == "BLOCKED"
    assert "--unshare-user" in _option_check(report).detail
    assert report.strict_ready is False


def test_deeper_indented_continuation_is_not_parsed_as_an_option():
    text = (
        "    --unshare-user-try          Try user namespace if possible\n"
        "        --disable-userns is only mentioned in wrapped prose\n"
    )
    assert "--disable-userns" not in execution_backend._parse_bwrap_option_declarations(text)


def test_unindented_description_is_not_parsed_as_option():
    text = (
        "--unshare-user is mentioned in this description\n"
        "This line also mentions --seccomp\n"
    )
    assert execution_backend._parse_bwrap_option_declarations(text) == set()


def test_unshare_user_try_does_not_match_unshare_user():
    options = execution_backend._parse_bwrap_option_declarations(
        "    --unshare-user-try\n"
    )
    assert "--unshare-user" not in options
    assert "--unshare-user-try" in options


def test_option_with_equals_sign_is_extracted_correctly():
    options = execution_backend._parse_bwrap_option_declarations("    --seccomp=FD description\n")
    assert "--seccomp" in options


def test_option_declaration_accepts_tab_argument_separator():
    options = execution_backend._parse_bwrap_option_declarations("    --seccomp\tFD description\n")
    assert "--seccomp" in options


_CAPTURED_BWRAP_0_9_0_HELP_DECLARATIONS = """\
    --die-with-parent            Kills with SIGKILL child process (COMMAND) when bwrap or bwrap's parent dies.
    --new-session                Create a new terminal session
    --unshare-user               Create new user namespace (may be automatically implied if not setuid)
    --unshare-pid                Create new pid namespace
    --unshare-net                Create new network namespace
    --unshare-ipc                Create new ipc namespace
    --unshare-uts                Create new uts namespace
    --disable-userns             Disable further use of user namespaces inside sandbox
    --cap-drop CAP               Drop cap CAP when running as privileged user
    --uid UID                    Custom uid in the sandbox (requires --unshare-user or --userns)
    --gid GID                    Custom gid in the sandbox (requires --unshare-user or --userns)
    --ro-bind SRC DEST           Bind mount the host path SRC on DEST readonly on DEST
    --ro-bind-data FD DEST       Copy from FD to file which is readonly bind-mounted on DEST
    --perms OCTAL                Set permissions of the next file operation
    --dir DEST                   Create dir at DEST
    --proc DEST                  Mount new procfs on DEST
    --dev DEST                   Mount new dev on DEST
    --size BYTES                 Set size of next argument (--tmpfs)
    --tmpfs DEST                 Mount new tmpfs on DEST
    --chdir DIR                  Change directory to DIR
    --clearenv                   Unset all environment variables
    --setenv VAR VALUE           Set an environment variable
    --seccomp FD                 Load and use seccomp rules from FD (not repeatable)
    --json-status-fd FD          Write container status to FD as multiple JSON documents
"""


def test_captured_bwrap_0_9_0_help_layout_covers_all_production_options():
    parsed = execution_backend._parse_bwrap_option_declarations(
        _CAPTURED_BWRAP_0_9_0_HELP_DECLARATIONS
    )
    assert set(_REQUIRED_OPTIONS).issubset(parsed)


def test_command_failure_does_not_produce_option_pass(monkeypatch):
    result = SimpleNamespace(
        returncode=1,
        stdout=_long_help_text().encode(),
        stderr=b"help command failed",
    )
    report = _make_preflight_backend(monkeypatch, result).preflight()

    assert _option_check(report).status == "BLOCKED"
    assert "bwrap --help failed" in _option_check(report).detail
    assert report.strict_ready is False


def test_help_output_in_stderr_is_detected_and_preserves_leading_indent(monkeypatch):
    result = SimpleNamespace(returncode=0, stdout=b"", stderr=_long_help_text().encode())
    report = _make_preflight_backend(monkeypatch, result).preflight()

    assert _option_check(report).status == "PASS"
    assert report.strict_ready is False


def test_missing_option_is_reported_correctly(monkeypatch):
    help_text = _long_help_text().replace("    --seccomp", "    --removed-option")
    result = SimpleNamespace(returncode=0, stdout=help_text.encode(), stderr=b"")
    report = _make_preflight_backend(monkeypatch, result).preflight()

    assert _option_check(report).status == "BLOCKED"
    assert "--seccomp" in _option_check(report).detail


def test_command_probe_default_truncation_is_preserved(monkeypatch):
    output = b"x" * 1200
    monkeypatch.setattr(
        execution_backend.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=output, stderr=b""),
    )
    ok, detail = execution_backend.SandboxExecutionBackend._command_probe(["fake-command"])

    assert ok is True
    assert len(detail) == 1000
    assert detail == output.decode()[-1000:]


def test_command_probe_can_return_complete_output(monkeypatch):
    output = b"x" * 2400
    monkeypatch.setattr(
        execution_backend.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout=output, stderr=b""),
    )
    ok, detail = execution_backend.SandboxExecutionBackend._command_probe(
        ["fake-command"],
        max_output_chars=None,
    )
    assert ok is True
    assert detail == output.decode()


def test_command_probe_zero_output_limit_returns_exit_status(monkeypatch):
    monkeypatch.setattr(
        execution_backend.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=b"command output",
            stderr=b"",
        ),
    )
    ok, detail = execution_backend.SandboxExecutionBackend._command_probe(
        ["fake-command"],
        max_output_chars=0,
    )
    assert ok is True
    assert detail == "exit=0"


@pytest.mark.parametrize("invalid_value", [-1, 1.5, True, "100"])
def test_command_probe_rejects_invalid_output_limits(invalid_value):
    with pytest.raises(ValueError):
        execution_backend.SandboxExecutionBackend._command_probe(
            ["fake-command"],
            max_output_chars=invalid_value,
        )


def test_command_probe_preserves_unterminated_stdout_and_stderr_segments(monkeypatch):
    monkeypatch.setattr(
        execution_backend.subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(
            returncode=0,
            stdout=b"Usage:\n    --unshare-user",
            stderr=b"    --unshare-pid",
        ),
    )
    ok, detail = execution_backend.SandboxExecutionBackend._command_probe(
        ["fake-command"],
        max_output_chars=None,
    )
    options = execution_backend._parse_bwrap_option_declarations(detail)

    assert ok is True
    assert "--unshare-user" in options
    assert "--unshare-pid" in options


def test_stderr_only_option_declaration_is_parsed_without_losing_indent():
    raw = "    --disable-userns     Disable further user namespace use\n"
    combined = "\n".join(part for part in ("", raw) if part).rstrip()
    assert execution_backend._parse_bwrap_option_declarations(combined) == {
        "--disable-userns"
    }



def _identity_backend(binary_path: Path, expected_sha256: str | None = None):
    backend = object.__new__(execution_backend.SandboxExecutionBackend)
    backend.bwrap = str(binary_path)
    backend.bwrap_expected_path = str(binary_path)
    backend.bwrap_expected_sha256 = expected_sha256
    file_stat = binary_path.stat()
    backend.bwrap_expected_dev = file_stat.st_dev
    backend.bwrap_expected_ino = file_stat.st_ino
    backend.bwrap_package = "bubblewrap"
    backend.bwrap_package_version = "0.9.0-1"
    backend.bwrap_package_architecture = "amd64"
    backend.bwrap_anchor_method = "apt-signed-index-extracted-deb-sha256-v1"
    return backend


def test_constructor_uses_verified_identity_pins_from_environment(monkeypatch, tmp_path):
    binary = tmp_path / "bwrap"
    binary.write_bytes(b"trusted test executable")
    binary.chmod(0o755)
    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    metadata = binary.stat()

    monkeypatch.setenv("FRONTIER_BWRAP_PATH", str(binary))
    monkeypatch.setenv("FRONTIER_BWRAP_SHA256", digest)
    monkeypatch.setenv("FRONTIER_BWRAP_ST_DEV", str(metadata.st_dev))
    monkeypatch.setenv("FRONTIER_BWRAP_ST_INO", str(metadata.st_ino))
    monkeypatch.setenv("FRONTIER_BWRAP_PACKAGE", "bubblewrap")
    monkeypatch.setenv("FRONTIER_BWRAP_PACKAGE_VERSION", "0.9.0-1")
    monkeypatch.setenv("FRONTIER_BWRAP_PACKAGE_ARCH", "amd64")
    monkeypatch.setenv(
        "FRONTIER_BWRAP_ANCHOR_METHOD",
        "apt-signed-index-extracted-deb-sha256-v1",
    )

    backend = execution_backend.SandboxExecutionBackend(
        artifact_store=None,
        workspace_root=tmp_path / "workspace",
    )
    check, evidence = backend._inspect_bwrap_binary_identity()

    assert backend.bwrap == str(binary)
    assert backend.bwrap_expected_path == str(binary)
    assert check.status == "PASS"
    assert evidence["actual_sha256"] == digest


def test_constructor_does_not_fall_back_to_path_when_identity_pin_is_absent(
    monkeypatch, tmp_path
):
    for name in (
        "FRONTIER_BWRAP_PATH",
        "FRONTIER_BWRAP_SHA256",
        "FRONTIER_BWRAP_ST_DEV",
        "FRONTIER_BWRAP_ST_INO",
        "FRONTIER_BWRAP_PACKAGE",
        "FRONTIER_BWRAP_PACKAGE_VERSION",
        "FRONTIER_BWRAP_PACKAGE_ARCH",
        "FRONTIER_BWRAP_ANCHOR_METHOD",
    ):
        monkeypatch.delenv(name, raising=False)

    backend = execution_backend.SandboxExecutionBackend(
        artifact_store=None,
        workspace_root=tmp_path / "workspace",
    )
    check, evidence = backend._inspect_bwrap_binary_identity()

    assert check.status == "BLOCKED"
    assert "canonical path" in evidence["error"]


def test_binary_identity_accepts_exact_hash_path_device_and_inode(tmp_path):
    binary = tmp_path / "bwrap"
    binary.write_bytes(b"trusted test executable")
    binary.chmod(0o755)
    expected = hashlib.sha256(binary.read_bytes()).hexdigest()

    check, evidence = _identity_backend(binary, expected)._inspect_bwrap_binary_identity()

    assert check.status == "PASS"
    assert evidence["actual_sha256"] == expected
    assert evidence["st_dev"] == binary.stat().st_dev
    assert evidence["st_ino"] == binary.stat().st_ino


def test_binary_identity_rejects_missing_trust_pins(tmp_path):
    binary = tmp_path / "bwrap"
    binary.write_bytes(b"test")
    binary.chmod(0o755)
    backend = _identity_backend(binary, hashlib.sha256(b"test").hexdigest())
    backend.bwrap_expected_ino = None

    check, evidence = backend._inspect_bwrap_binary_identity()

    assert check.status == "BLOCKED"
    assert "st_ino" in evidence["error"]


def test_binary_identity_rejects_hash_mismatch(tmp_path):
    binary = tmp_path / "bwrap"
    binary.write_bytes(b"not the trusted executable")
    binary.chmod(0o755)
    backend = _identity_backend(binary, "0" * 64)

    check, evidence = backend._inspect_bwrap_binary_identity()

    assert check.status == "BLOCKED"
    assert "SHA-256 mismatch" in evidence["error"]


def test_binary_identity_rejects_device_or_inode_mismatch(tmp_path):
    binary = tmp_path / "bwrap"
    binary.write_bytes(b"trusted test executable")
    binary.chmod(0o755)
    expected = hashlib.sha256(binary.read_bytes()).hexdigest()
    backend = _identity_backend(binary, expected)
    backend.bwrap_expected_ino += 1

    check, evidence = backend._inspect_bwrap_binary_identity()

    assert check.status == "BLOCKED"
    assert "st_dev/st_ino mismatch" in evidence["error"]


def test_binary_identity_rejects_backend_path_divergence(tmp_path):
    binary = tmp_path / "bwrap"
    binary.write_bytes(b"trusted test executable")
    binary.chmod(0o755)
    expected = hashlib.sha256(binary.read_bytes()).hexdigest()
    backend = _identity_backend(binary, expected)
    backend.bwrap = str(tmp_path / "other-bwrap")

    check, evidence = backend._inspect_bwrap_binary_identity()

    assert check.status == "BLOCKED"
    assert "differs from the trusted pinned path" in evidence["error"]


def test_binary_identity_rejects_noncanonical_symlink_path(tmp_path):
    binary = tmp_path / "bwrap-real"
    binary.write_bytes(b"trusted test executable")
    binary.chmod(0o755)
    alias = tmp_path / "bwrap-link"
    alias.symlink_to(binary)
    expected = hashlib.sha256(binary.read_bytes()).hexdigest()
    backend = _identity_backend(alias, expected)
    file_stat = binary.stat()
    backend.bwrap_expected_dev = file_stat.st_dev
    backend.bwrap_expected_ino = file_stat.st_ino

    check, evidence = backend._inspect_bwrap_binary_identity()

    assert check.status == "BLOCKED"
    assert "not canonical" in evidence["error"]


def test_preflight_report_strict_ready_requires_coverage_guard_itself():
    base = [
        execution_backend.CapabilityCheck(name, "PASS", "test")
        for name in execution_backend._REQUIRED_PREFLIGHT_CHECK_IDS
    ]
    coverage = execution_backend.CapabilityCheck(
        "preflight_check_coverage", "PASS", "test"
    )
    complete = execution_backend.PreflightReport(
        "READY", "Linux test", tuple([*base, coverage])
    )
    assert complete.strict_ready is True

    missing_guard = execution_backend.PreflightReport(
        "READY", "Linux test", tuple(base)
    )
    assert missing_guard.strict_ready is False
    assert "preflight_check_coverage" in missing_guard.blockers
    assert missing_guard.as_dict()["status"] == "BLOCKED"


def test_preflight_check_coverage_requires_all_unique_known_ids():
    required = execution_backend._REQUIRED_PREFLIGHT_CHECK_IDS
    complete = [
        execution_backend.CapabilityCheck(name, "PASS", "test")
        for name in required
    ]
    assert execution_backend.SandboxExecutionBackend._preflight_check_coverage(
        complete
    ).status == "PASS"
    assert execution_backend.SandboxExecutionBackend._preflight_check_coverage(
        complete[:-1]
    ).status == "BLOCKED"
    assert execution_backend.SandboxExecutionBackend._preflight_check_coverage(
        complete + [complete[0]]
    ).status == "BLOCKED"
    assert execution_backend.SandboxExecutionBackend._preflight_check_coverage(
        complete + [
            execution_backend.CapabilityCheck("unregistered_check", "PASS", "test")
        ]
    ).status == "BLOCKED"
    assert execution_backend.SandboxExecutionBackend._preflight_check_coverage(
        []
    ).status == "BLOCKED"


def test_preflight_assembly_blocks_when_a_probe_id_is_missing(monkeypatch):
    result = SimpleNamespace(returncode=0, stdout=_long_help_text().encode(), stderr=b"")
    backend = _make_preflight_backend(monkeypatch, result)
    backend._probe_network_namespace = lambda: execution_backend.CapabilityCheck(
        "misnamed_network_check", "PASS", "injected"
    )

    report = backend.preflight()

    coverage = next(
        check for check in report.checks if check.name == "preflight_check_coverage"
    )
    assert coverage.status == "BLOCKED"
    assert report.strict_ready is False
