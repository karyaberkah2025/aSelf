from __future__ import annotations

import os

import pytest

from sandbox.safe_probe_dir import PreexistingPathAbort, SafeProbeDir


def test_normal_cleanup_removes_only_registered_entries(tmp_path):
    scratch = SafeProbeDir(tmp_path / "probe")
    with scratch as directory:
        directory.add_file("owned", b"data")
        directory.add_directory("owned-dir")
    assert scratch.cleanup_complete is True
    assert not (tmp_path / "probe").exists()


def test_preexisting_directory_is_never_touched(tmp_path):
    path = tmp_path / "probe"
    path.mkdir()
    keep = path / "keep"
    keep.write_text("preserve")
    scratch = SafeProbeDir(path)
    with pytest.raises(PreexistingPathAbort):
        with scratch:
            pass
    assert keep.read_text() == "preserve"
    assert scratch.cleanup_complete is None


@pytest.mark.parametrize("name", ["../escape", "sub/file", "/absolute", "..", "."])
def test_path_traversal_names_are_rejected(tmp_path, name):
    scratch = SafeProbeDir(tmp_path / "probe")
    with scratch as directory:
        with pytest.raises(ValueError):
            directory.add_file(name, b"outside")
    assert scratch.cleanup_complete is True
    assert not (tmp_path / "escape").exists()


def test_foreign_file_is_preserved_and_cleanup_is_incomplete(tmp_path):
    scratch = SafeProbeDir(tmp_path / "probe")
    with scratch as directory:
        foreign = directory.path / "foreign"
        foreign.write_text("do not delete")
    assert scratch.cleanup_complete is False
    assert foreign.read_text() == "do not delete"
    assert (tmp_path / "probe").exists()


def test_nonempty_owned_child_directory_is_preserved(tmp_path):
    scratch = SafeProbeDir(tmp_path / "probe")
    with scratch as directory:
        child = directory.add_directory("workspaces")
        (child / "unexpected").write_text("preserve")
    assert scratch.cleanup_complete is False
    assert (child / "unexpected").read_text() == "preserve"


def test_swapped_root_path_is_not_removed(tmp_path):
    scratch = SafeProbeDir(tmp_path / "probe")
    with scratch as directory:
        moved = tmp_path / "probe.moved"
        directory.path.rename(moved)
        directory.path.mkdir()
        (directory.path / "foreign").write_text("preserve")
    assert scratch.cleanup_complete is False
    assert (directory.path / "foreign").read_text() == "preserve"
    assert moved.exists()


def test_exception_propagates_after_safe_cleanup(tmp_path):
    scratch = SafeProbeDir(tmp_path / "probe")
    with pytest.raises(ValueError, match="boom"):
        with scratch as directory:
            directory.add_file("owned")
            raise ValueError("boom")
    assert scratch.cleanup_complete is True


def test_tracked_child_directory_can_use_backend_owner(tmp_path):
    scratch = SafeProbeDir(tmp_path / "probe")
    with scratch as directory:
        child = directory.add_directory(
            "workspaces", owner_uid=os.getuid(), owner_gid=os.getgid()
        )
        metadata = child.stat()
        assert metadata.st_uid == os.getuid()
        assert metadata.st_gid == os.getgid()
    assert scratch.cleanup_complete is True
