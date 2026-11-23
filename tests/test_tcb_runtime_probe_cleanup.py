from __future__ import annotations

from pathlib import Path

from ci.tcb_runtime_deployment_probe import _remove_owned_path


def test_cleanup_never_removes_a_path_not_created_by_the_probe(tmp_path: Path):
    protected = tmp_path / "preexisting"
    protected.mkdir()
    sentinel = protected / "keep.txt"
    sentinel.write_text("do not delete", encoding="utf-8")
    errors: list[str] = []

    _remove_owned_path(protected, set(), errors)

    assert sentinel.read_text(encoding="utf-8") == "do not delete"
    assert protected.is_dir()
    assert errors == []


def test_cleanup_removes_only_owned_real_directory(tmp_path: Path):
    owned = tmp_path / "owned"
    owned.mkdir()
    (owned / "payload.txt").write_text("temporary", encoding="utf-8")
    errors: list[str] = []
    owned_paths = {owned}

    _remove_owned_path(owned, owned_paths, errors)

    assert not owned.exists()
    assert owned not in owned_paths
    assert errors == []


def test_cleanup_refuses_symlink_replacement_without_touching_target(tmp_path: Path):
    target = tmp_path / "target"
    target.mkdir()
    sentinel = target / "keep.txt"
    sentinel.write_text("preserve", encoding="utf-8")
    link = tmp_path / "owned-link"
    link.symlink_to(target, target_is_directory=True)
    errors: list[str] = []

    _remove_owned_path(link, {link}, errors)

    assert link.is_symlink()
    assert sentinel.read_text(encoding="utf-8") == "preserve"
    assert errors and "symlink" in errors[0]
