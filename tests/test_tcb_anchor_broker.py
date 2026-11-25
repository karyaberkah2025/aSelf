from __future__ import annotations

import json
import os
import threading

import pytest

from sandbox.tcb_anchor_broker import AnchorBroker, AnchorBrokerError, AnchorStore


def store(tmp_path):
    return AnchorStore(tmp_path, owner_uid=os.getuid(), owner_gid=os.getgid())


def test_anchor_starts_at_zero_then_advances_only_one_step(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    assert anchor.read_head(run_id) == (0, "0" * 64)
    assert anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64) is True
    assert anchor.read_head(run_id) == (1, "1" * 64)
    assert anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "2" * 64) is False


def test_anchor_rejects_skipped_sequence(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    with pytest.raises(ValueError, match="exactly one"):
        anchor.compare_and_swap(run_id, 0, "0" * 64, 2, "2" * 64)


def test_anchor_detects_modified_or_wrong_owner_record(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    path = tmp_path / f"{run_id}.json"
    record = json.loads(path.read_text())
    record["digest"] = "f" * 64
    path.write_text(json.dumps(record, sort_keys=True, separators=(",", ":")))
    with pytest.raises(AnchorBrokerError, match="tampered"):
        anchor.read_head(run_id)


def test_anchor_rejects_symlink_record(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    path = tmp_path / f"{run_id}.json"
    other = tmp_path / "external.json"
    other.write_bytes(path.read_bytes())
    path.unlink()
    path.symlink_to(other)
    with pytest.raises(AnchorBrokerError, match="cannot be opened safely"):
        anchor.read_head(run_id)


def test_only_one_concurrent_anchor_cas_wins(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    results = []
    guard = threading.Lock()

    def attempt(index):
        value = anchor.compare_and_swap(
            run_id, 0, "0" * 64, 1, f"{index + 1:064x}"
        )
        with guard:
            results.append(value)

    threads = [threading.Thread(target=attempt, args=(i,)) for i in range(8)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert results.count(True) == 1
    assert results.count(False) == 7
    assert anchor.read_head(run_id)[0] == 1


def test_broker_dispatch_read_and_cas_use_exact_shapes(tmp_path):
    anchor = store(tmp_path)
    broker = AnchorBroker(
        {
            "tcb_uid": 1001,
            "tcb_gid": 1002,
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
            "request_timeout_seconds": 1.0,
        },
        store=anchor,
    )
    run_id = "run-" + "a" * 24
    assert broker._dispatch({"op": "read", "run_id": run_id}) == {
        "ok": True, "sequence": 0, "digest": "0" * 64
    }
    result = broker._dispatch({
        "op": "cas",
        "run_id": run_id,
        "expected": {"sequence": 0, "digest": "0" * 64},
        "replacement": {"sequence": 1, "digest": "1" * 64},
    })
    assert result == {"ok": True, "advanced": True}
    assert broker._dispatch({"op": "read", "run_id": run_id}) == {
        "ok": True, "sequence": 1, "digest": "1" * 64
    }
    with pytest.raises(ValueError, match="unknown or malformed"):
        broker._dispatch({"op": "read", "run_id": run_id, "unexpected": True})


def test_anchor_lock_and_record_are_separate_from_tcb_wal(tmp_path):
    anchor = store(tmp_path)
    run_id = "run-" + "a" * 24
    anchor.compare_and_swap(run_id, 0, "0" * 64, 1, "1" * 64)
    assert (tmp_path / ".anchor.lock").is_file()
    assert (tmp_path / f"{run_id}.json").is_file()
    assert not list(tmp_path.glob("*.stop-wal.*"))



def _fake_proc(monkeypatch, *, uid=1001, gid=1002, cgroup="/system.slice/frontier-tcb.service", starttime="777"):
    from pathlib import Path

    original = Path.read_text

    def read_text(path, *args, **kwargs):
        rendered = str(path)
        if rendered == "/proc/321/status":
            return (
                f"Uid:\t{uid}\t{uid}\t{uid}\t{uid}\n"
                f"Gid:\t{gid}\t{gid}\t{gid}\t{gid}\n"
            )
        if rendered == "/proc/321/cgroup":
            return f"0::{cgroup}\n"
        if rendered == "/proc/321/stat":
            return "321 (tcb) " + " ".join(["S"] + ["0"] * 18 + [starttime])
        return original(path, *args, **kwargs)

    monkeypatch.setattr(Path, "read_text", read_text)


def test_anchor_broker_requires_tcb_service_cgroup_configuration(tmp_path):
    with pytest.raises(ValueError, match="tcb_cgroup"):
        AnchorBroker(
            {"tcb_uid": 1001, "tcb_gid": 1002},
            store=store(tmp_path),
        )


def test_anchor_peer_requires_all_credentials_and_exact_tcb_cgroup(tmp_path, monkeypatch):
    _fake_proc(monkeypatch)
    broker = AnchorBroker(
        {
            "tcb_uid": 1001,
            "tcb_gid": 1002,
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
        },
        store=store(tmp_path),
    )
    assert broker._peer_is_authorized(321, 1001, 1002) == (True, "777")


@pytest.mark.parametrize(
    ("uid", "gid", "cgroup"),
    [
        (1002, 1002, "/system.slice/frontier-tcb.service"),
        (1001, 1003, "/system.slice/frontier-tcb.service"),
        (1001, 1002, "/system.slice/attacker.service"),
        (1001, 1002, "/system.slice/frontier-tcb.service/child"),
    ],
)
def test_anchor_peer_rejects_wrong_uid_gid_or_cgroup(tmp_path, monkeypatch, uid, gid, cgroup):
    _fake_proc(monkeypatch, uid=uid, gid=gid, cgroup=cgroup)
    broker = AnchorBroker(
        {
            "tcb_uid": 1001,
            "tcb_gid": 1002,
            "tcb_cgroup": "/system.slice/frontier-tcb.service",
        },
        store=store(tmp_path),
    )
    assert broker._peer_is_authorized(321, 1001, 1002) == (False, None)
