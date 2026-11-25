from __future__ import annotations

import pytest

from ci.capture_bubblewrap_identity import parse_authenticated_package_record


INDEX = """Package: bubblewrap
Version: 0.8.0-2ubuntu0.1
Architecture: amd64
Filename: pool/main/b/bubblewrap/bubblewrap_0.8.0-2ubuntu0.1_amd64.deb
SHA256: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa

Package: bubblewrap
Version: 0.8.0-2ubuntu0.1
Architecture: arm64
Filename: pool/main/b/bubblewrap/bubblewrap_0.8.0-2ubuntu0.1_arm64.deb
SHA256: bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
"""


def test_extracted_package_binary_must_match_installed_binary_digest(tmp_path):
    from ci.capture_bubblewrap_identity import _verify_extracted_binary

    root = tmp_path / "package"
    binary = root / "usr" / "bin" / "bwrap"
    binary.parent.mkdir(parents=True)
    binary.write_bytes(b"trusted bubblewrap binary")
    import hashlib

    digest = hashlib.sha256(binary.read_bytes()).hexdigest()
    result = _verify_extracted_binary(root, "/usr/bin/bwrap", digest)
    assert result["package_binary_path"] == "usr/bin/bwrap"
    assert result["package_binary_sha256"] == digest

    with pytest.raises(RuntimeError, match="differs from"):
        _verify_extracted_binary(root, "/usr/bin/bwrap", "0" * 64)


def test_extracted_package_binary_rejects_path_escape(tmp_path):
    from ci.capture_bubblewrap_identity import _verify_extracted_binary

    root = tmp_path / "package"
    (root / "usr" / "bin").mkdir(parents=True)
    outside = tmp_path / "outside"
    outside.write_bytes(b"outside")
    (root / "usr" / "bin" / "bwrap").symlink_to(outside)
    import hashlib

    digest = hashlib.sha256(b"outside").hexdigest()
    with pytest.raises(RuntimeError, match="outside the extracted package root"):
        _verify_extracted_binary(root, "/usr/bin/bwrap", digest)


def test_package_capture_selects_exact_signed_index_version_and_architecture():
    record = parse_authenticated_package_record(
        INDEX, version="0.8.0-2ubuntu0.1", architecture="amd64"
    )
    assert record == {
        "package": "bubblewrap",
        "version": "0.8.0-2ubuntu0.1",
        "architecture": "amd64",
        "deb_sha256": "a" * 64,
        "filename": "pool/main/b/bubblewrap/bubblewrap_0.8.0-2ubuntu0.1_amd64.deb",
    }


def test_package_capture_rejects_unmatched_version_or_architecture():
    with pytest.raises(RuntimeError, match="exactly one matching"):
        parse_authenticated_package_record(
            INDEX, version="0.8.0-2ubuntu0.2", architecture="amd64"
        )


def test_package_capture_rejects_duplicate_matching_index_records():
    duplicate = INDEX + "\n" + INDEX.split("\n\n")[0] + "\n"
    with pytest.raises(RuntimeError, match="exactly one matching"):
        parse_authenticated_package_record(
            duplicate, version="0.8.0-2ubuntu0.1", architecture="amd64"
        )


def test_package_capture_rejects_missing_or_malformed_sha256():
    broken = INDEX.replace("a" * 64, "not-a-digest", 1)
    with pytest.raises(RuntimeError, match="valid SHA256"):
        parse_authenticated_package_record(
            broken, version="0.8.0-2ubuntu0.1", architecture="amd64"
        )


def test_package_capture_rejects_noncanonical_package_filename():
    broken = INDEX.replace(
        "pool/main/b/bubblewrap/bubblewrap_0.8.0-2ubuntu0.1_amd64.deb",
        "../bubblewrap.deb",
        1,
    )
    with pytest.raises(RuntimeError, match="Filename"):
        parse_authenticated_package_record(
            broken, version="0.8.0-2ubuntu0.1", architecture="amd64"
        )
