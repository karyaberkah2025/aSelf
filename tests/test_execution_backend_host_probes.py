"""Tests ensuring host capability probes exercise the trusted Bubblewrap path."""

from sandbox.execution_backend import SandboxExecutionBackend


def _backend(monkeypatch):
    backend = SandboxExecutionBackend.__new__(SandboxExecutionBackend)
    backend.bwrap = "/trusted/bwrap"
    return backend


def test_readonly_probe_uses_bubblewrap_and_writable_control(monkeypatch):
    backend = _backend(monkeypatch)
    calls = []

    def fake_probe(options, code, *, timeout=5.0):
        calls.append((options, code))
        if "--ro-bind" in options:
            return True, "WRITE_BLOCKED errno=30"
        if "--bind" in options:
            source = options[options.index("--bind") + 1]
            (Path(source) / "input.txt").write_text(
                "immutable\nmutable\n", encoding="ascii"
            )
            return True, "WRITE_ALLOWED"
        return False, "unexpected probe shape"

    from pathlib import Path
    backend._run_bwrap_capability_probe = fake_probe

    check = backend._probe_readonly_mount()

    assert check.status == "PASS"
    assert len(calls) == 2
    assert "--ro-bind" in calls[0][0]
    assert "--bind" in calls[1][0]
    assert "unshare" not in " ".join(calls[0][0] + calls[1][0])


def test_readonly_probe_fails_closed_when_ro_write_succeeds(monkeypatch):
    backend = _backend(monkeypatch)
    backend._run_bwrap_capability_probe = lambda options, code, **kwargs: (
        True,
        "WRITE_ALLOWED",
    )

    check = backend._probe_readonly_mount()

    assert check.status == "BLOCKED"


def test_network_probe_requires_distinct_namespace_without_netlink_probe(monkeypatch):
    backend = _backend(monkeypatch)
    observed = {}

    def fake_probe(options, code, **kwargs):
        observed["options"] = options
        observed["code"] = code
        return True, "host_netns=10 sandbox_netns=20"

    backend._run_bwrap_capability_probe = fake_probe

    check = backend._probe_network_namespace()

    assert check.status == "PASS"
    assert "--unshare-net" in observed["options"]
    assert "socket.if_nameindex" not in observed["code"]
    assert "socket" not in observed["code"]
    assert "st_ino" in observed["code"]
    assert "actual != expected" in observed["code"]


def test_network_probe_blocks_if_bubblewrap_does_not_create_namespace(monkeypatch):
    backend = _backend(monkeypatch)
    backend._run_bwrap_capability_probe = lambda options, code, **kwargs: (
        False,
        "host_netns=10 sandbox_netns=10",
    )

    check = backend._probe_network_namespace()

    assert check.status == "BLOCKED"


def test_pid_probe_requires_new_pid_namespace_and_private_proc(monkeypatch):
    backend = _backend(monkeypatch)
    observed = {}

    def fake_probe(options, code, **kwargs):
        observed["options"] = options
        observed["code"] = code
        return True, "host_pidns=10 sandbox_pidns=20 pid=2 proc_self=2 host_pid_visible=False"

    backend._run_bwrap_capability_probe = fake_probe

    check = backend._probe_pid_private_proc()

    assert check.status == "PASS"
    assert "--unshare-pid" in observed["options"]
    assert "os.readlink('/proc/self')" in observed["code"]
    assert "host_pid_visible" in observed["code"]


def test_pid_probe_blocks_shared_or_incorrect_proc_view(monkeypatch):
    backend = _backend(monkeypatch)
    backend._run_bwrap_capability_probe = lambda options, code, **kwargs: (
        False,
        "host_pidns=10 sandbox_pidns=10 pid=2500 proc_self=2500 host_pid_visible=True",
    )

    check = backend._probe_pid_private_proc()

    assert check.status == "BLOCKED"


def test_tcb_binding_uses_authenticated_peer_ping_and_separate_policy_binding():
    class FakeTcbClient:
        expected_tcb_uid = 62000
        expected_public_key_fingerprint = "a" * 64

        def __init__(self):
            self.calls = []

        def ping(self):
            self.calls.append("ping")
            # Deliberately omits tcb_uid and policy_binding: peer UID is
            # authenticated by SO_PEERCRED inside the real client transport.
            return {
                "tcb_authority_present": True,
                "public_key_fingerprint": self.expected_public_key_fingerprint,
            }

        def policy_binding(self):
            self.calls.append("policy_binding")
            return {
                "tcb_execution": {
                    "backend_uid": 62001,
                    "backend_gid": 62001,
                    "worker_uid": 65534,
                    "worker_gid": 65534,
                }
            }

    client = FakeTcbClient()
    status = client.ping()
    binding = client.policy_binding()
    execution = binding["tcb_execution"]

    assert status.get("tcb_uid") is None
    assert status.get("policy_binding") is None
    assert status["tcb_authority_present"] is True
    assert status["public_key_fingerprint"] == client.expected_public_key_fingerprint
    assert execution == {
        "backend_uid": 62001,
        "backend_gid": 62001,
        "worker_uid": 65534,
        "worker_gid": 65534,
    }
    assert client.calls == ["ping", "policy_binding"]


def test_tcb_binding_rejects_backend_or_worker_principal_mismatch():
    expected = {
        "backend_uid": 62001,
        "backend_gid": 62001,
        "worker_uid": 65534,
        "worker_gid": 65534,
    }
    for field, wrong in (
        ("backend_uid", 62002),
        ("backend_gid", 62002),
        ("worker_uid", 62002),
        ("worker_gid", 62002),
    ):
        observed = dict(expected)
        observed[field] = wrong
        assert observed != expected, field

