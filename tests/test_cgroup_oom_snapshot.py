from __future__ import annotations

import os
from types import SimpleNamespace

from sandbox.systemd_tcb_controller import SystemdTcbController


def test_pinned_cgroup_snapshot_reads_all_required_oom_counters(tmp_path):
    parent = tmp_path / "parent"
    cgroup = parent / "worker"
    cgroup.mkdir(parents=True)

    contents = {
        "cgroup.events": b"populated 0\nfrozen 0\n",
        "cgroup.procs": b"",
        "pids.current": b"0\n",
        "memory.events": (
            b"low 0\nhigh 0\nmax 0\noom 2\noom_kill 1\noom_group_kill 1\n"
        ),
    }
    proof_fds = {}
    parent_fd = os.open(parent, os.O_RDONLY | os.O_DIRECTORY)
    root_fd = os.open(cgroup, os.O_RDONLY | os.O_DIRECTORY)
    try:
        for name, data in contents.items():
            path = cgroup / name
            path.write_bytes(data)
            fd = os.open(path, os.O_RDONLY)
            st = os.fstat(fd)
            proof_fds[name] = (fd, st.st_dev, st.st_ino)

        root_st = os.fstat(root_fd)
        parent_st = os.fstat(parent_fd)
        handle = SimpleNamespace(
            root_pin=SimpleNamespace(fd=root_fd),
            leaf_fd=root_fd,
            parent_pin=SimpleNamespace(fd=parent_fd),
            identity=SimpleNamespace(
                cgroup_dev=root_st.st_dev,
                cgroup_ino=root_st.st_ino,
                parent_dev=parent_st.st_dev,
                parent_ino=parent_st.st_ino,
            ),
            cgroup_proof_fds=proof_fds,
        )
        controller = SystemdTcbController.__new__(SystemdTcbController)

        snapshot = controller._read_cgroup_proof_snapshot(handle)

        assert snapshot["state"] == "empty"
        assert snapshot["oom_count"] == 2
        assert snapshot["oom_kill_count"] == 1
        assert snapshot["oom_group_kill_count"] == 1
        assert snapshot["memory_events"] == {
            "oom": 2,
            "oom_kill": 1,
            "oom_group_kill": 1,
        }
    finally:
        for fd, _dev, _ino in proof_fds.values():
            os.close(fd)
        os.close(root_fd)
        os.close(parent_fd)
