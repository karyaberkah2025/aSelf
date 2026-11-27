import pytest

from sandbox.execution_backend import _tcb_policy_binding_is_valid


def _binding(*, worker_uid=62002, worker_gid=62002):
    return {
        "tcb_execution": {
            "backend_uid": 62001,
            "backend_gid": 62001,
            "worker_uid": worker_uid,
            "worker_gid": worker_gid,
        }
    }


def _status():
    # ping() intentionally exposes health and the pinned key, not policy details.
    return {
        "tcb_authority_present": True,
        "public_key_fingerprint": "a" * 64,
        "startup_recovery_complete": True,
    }


def _valid(status, binding):
    return _tcb_policy_binding_is_valid(
        status,
        binding,
        expected_tcb_uid=62000,
        expected_public_key_fingerprint="a" * 64,
        backend_uid=62001,
        backend_gid=62001,
    )


def test_authenticated_dynamic_host_worker_principal_is_accepted():
    assert _valid(_status(), _binding(worker_uid=62002, worker_gid=62002))


@pytest.mark.parametrize(
    ("worker_uid", "worker_gid"),
    [
        (62001, 62002),  # worker must not share the backend UID
        (62002, 62001),  # worker must not share the backend GID
        (62000, 62002),  # worker must not share the TCB UID
        (0, 62002),
        (62002, 0),
        (True, 62002),
        (62002, True),
        ([62002], 62002),
        (62002, {"gid": 62002}),
    ],
)
def test_invalid_or_colliding_host_worker_principal_is_rejected(worker_uid, worker_gid):
    assert not _valid(_status(), _binding(worker_uid=worker_uid, worker_gid=worker_gid))


def test_missing_tcb_authority_or_wrong_backend_binding_is_rejected():
    status = _status()
    status["tcb_authority_present"] = False
    assert not _valid(status, _binding())
    binding = _binding()
    binding["tcb_execution"]["backend_uid"] = 99999
    assert not _valid(_status(), binding)


def test_wrong_tcb_trust_anchor_is_rejected():
    status = _status()
    status["public_key_fingerprint"] = "b" * 64
    assert not _valid(status, _binding())
