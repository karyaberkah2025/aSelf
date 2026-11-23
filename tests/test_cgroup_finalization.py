from __future__ import annotations

import os

import pytest

from sandbox.cgroup_finalization import PinnedCgroupEntry


def test_pinned_cgroup_entry_proves_removal_from_original_parent(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    root = parent / "frontier-run-a"
    root.mkdir()
    pin = PinnedCgroupEntry.open(parent, root.name)
    try:
        before = pin.observe_removal()
        assert not before.entry_removed
        assert not before.proves_kernel_subtree_removal

        root.rmdir()
        after = pin.observe_removal()
        assert after.parent_identity_matches
        assert after.root_identity_matches
        assert after.original_entry_was_verified
        assert after.entry_removed
        assert not after.replacement_detected
        assert after.proves_kernel_subtree_removal
    finally:
        pin.close()


def test_pinned_cgroup_entry_rejects_replacement_at_same_name(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    root = parent / "frontier-run-b"
    root.mkdir()
    pin = PinnedCgroupEntry.open(parent, root.name)
    try:
        root.rmdir()
        root.mkdir()
        after = pin.observe_removal()
        assert not after.entry_removed
        assert after.replacement_detected
        assert not after.proves_kernel_subtree_removal
    finally:
        pin.close()


def test_pinned_cgroup_entry_is_bound_to_original_parent_even_if_path_replaced(tmp_path):
    parent = tmp_path / "parent"
    parent.mkdir()
    root = parent / "frontier-run-c"
    root.mkdir()
    pin = PinnedCgroupEntry.open(parent, root.name)
    try:
        moved = tmp_path / "parent-old"
        parent.rename(moved)
        parent.mkdir()
        (parent / root.name).mkdir()
        # The original parent is still pinned and still contains the original
        # cgroup entry. A replacement pathname must not be treated as removal.
        after = pin.observe_removal()
        assert not after.entry_removed
        assert not after.proves_kernel_subtree_removal
    finally:
        pin.close()


@pytest.mark.parametrize("name", ["", ".", "..", "a/b", "a\\b"])
def test_pinned_cgroup_entry_rejects_non_component_names(tmp_path, name):
    with pytest.raises(ValueError, match="one path component"):
        PinnedCgroupEntry.open(tmp_path, name)
