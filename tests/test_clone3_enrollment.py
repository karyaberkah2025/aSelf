from __future__ import annotations

import ctypes
import os
from pathlib import Path

import pytest

from sandbox import clone3_enrollment as module


def make_cgroup(path):
    path.mkdir()
    (path / "cgroup.type").write_text("domain\n")
    (path / "cgroup.subtree_control").write_text("")
    return path


def test_clone_args_matches_linux_uapi_v0_layout():
    assert ctypes.sizeof(module._CloneArgs) == 88


def test_python_clone3_child_path_is_disabled():
    with pytest.raises(module.Clone3Unavailable, match="native C launcher"):
        module.clone3_into_cgroup(
            cgroup_fd=0,
            executable="/usr/bin/true",
            argv=("/usr/bin/true",),
            env={},
        )


def test_clone3_rejects_non_directory_cgroup_fd(tmp_path):
    file_path = tmp_path / "not-cgroup"
    file_path.write_text("x")
    fd = os.open(file_path, os.O_RDONLY)
    try:
        with pytest.raises(ValueError, match="directory"):
            module.validate_clone3_target(fd)
    finally:
        os.close(fd)


@pytest.mark.parametrize(
    ("executable", "argv", "env"),
    [
        ("relative", ("relative",), {}),
        ("/usr/bin/true", (), {}),
        ("/usr/bin/true", ("/usr/bin/true", "bad\x00arg"), {}),
        ("/usr/bin/true", ("/usr/bin/true",), {"BAD=KEY": "x"}),
    ],
)
def test_clone3_rejects_invalid_exec_contract(tmp_path, executable, argv, env):
    cgroup = make_cgroup(tmp_path / "cgroup")
    fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        with pytest.raises(ValueError):
            module._validate_exec(executable, argv, env)
    finally:
        os.close(fd)


def test_clone3_unavailable_never_falls_back(monkeypatch, tmp_path):
    cgroup = make_cgroup(tmp_path / "cgroup")
    fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    monkeypatch.setattr(
        module,
        "_invoke_clone3",
        lambda args: (_ for _ in ()).throw(module.Clone3Unavailable("ENOSYS")),
    )
    try:
        with pytest.raises(module.Clone3Unavailable):
            module.clone3_into_cgroup(
                cgroup_fd=fd,
                executable="/usr/bin/true",
                argv=("/usr/bin/true",),
                env={},
            )
    finally:
        os.close(fd)

def test_clone3_rejects_target_with_enabled_domain_controllers(tmp_path):
    cgroup = make_cgroup(tmp_path / "cgroup")
    (cgroup / "cgroup.subtree_control").write_text("+cpu +memory\n")
    fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        with pytest.raises(module.Clone3Unavailable, match="leaf"):
            module.validate_clone3_target(fd)
    finally:
        os.close(fd)


def test_clone3_rejects_domain_invalid_target(tmp_path):
    cgroup = make_cgroup(tmp_path / "cgroup")
    (cgroup / "cgroup.type").write_text("domain invalid\n")
    fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        with pytest.raises(module.Clone3Unavailable, match="domain cgroup"):
            module.validate_clone3_target(fd)
    finally:
        os.close(fd)

def test_native_launcher_fails_closed_when_kernel_rejects_non_cgroup_fd(tmp_path):
    launcher = Path(".venv/bin/frontier-clone3-launcher").resolve()
    if not launcher.is_file():
        pytest.skip("native clone3 launcher was not compiled in this environment")
    cgroup = make_cgroup(tmp_path / "not-a-real-cgroup")
    cgroup_fd = os.open(cgroup, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    executable_fd = os.open("/usr/bin/true", os.O_RDONLY)
    try:
        with pytest.raises(module.Clone3Unavailable, match="native clone3 launcher failed"):
            module.launch_with_native_clone3(
                launcher_path=str(launcher),
                cgroup_fd=cgroup_fd,
                executable_fd=executable_fd,
                argv=("/usr/bin/true",),
                uid=65534,
                gid=65534,
                keep_fds=(),
                env={"PATH": "/usr/bin:/bin"},
            )
    finally:
        os.close(cgroup_fd)
        os.close(executable_fd)


@pytest.mark.parametrize(
    "kwargs, message",
    [
        ({"cgroup_fd": 4, "executable_fd": 4, "keep_fds": ()}, "must be distinct"),
        ({"cgroup_fd": 4, "executable_fd": 5, "keep_fds": (4,)}, "must not include cgroup"),
        ({"cgroup_fd": 4, "executable_fd": 5, "keep_fds": (5,)}, "must not include cgroup"),
        ({"cgroup_fd": 4, "executable_fd": 5, "keep_fds": (3,)}, "FD 3 is reserved"),
        ({"cgroup_fd": 0, "executable_fd": 5, "keep_fds": ()}, "FD >= 4"),
        ({"cgroup_fd": 4, "executable_fd": 2, "keep_fds": ()}, "FD >= 4"),
        ({"cgroup_fd": 4, "executable_fd": 5, "keep_fds": (1,)}, "FDs >= 4"),
        ({"cgroup_fd": 4, "executable_fd": 5, "keep_fds": (8, 8)}, "duplicate descriptors"),
        ({"cgroup_fd": True, "executable_fd": 5, "keep_fds": ()}, "exact FDs"),
        ({"cgroup_fd": 4, "executable_fd": 5, "launcher_fd": 4, "keep_fds": ()}, "must be distinct"),
    ],
)
def test_clone3_fd_contract_rejects_privileged_or_ambiguous_fd_aliases(kwargs, message):
    with pytest.raises(ValueError, match=message):
        module.validate_launch_fd_contract(**kwargs)


def test_clone3_fd_contract_accepts_explicit_worker_allowlist():
    assert module.validate_launch_fd_contract(
        cgroup_fd=10,
        executable_fd=11,
        launcher_fd=12,
        keep_fds=(13, 14, 15),
    ) == (13, 14, 15)
