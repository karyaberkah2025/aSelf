from __future__ import annotations

from pathlib import Path

from ci.verify_junit_no_skips import verify


def _suite(skipped: int = 0, failures: int = 0, errors: int = 0) -> str:
    child = []
    if skipped:
        child.append('<skipped message="environment limitation"/>')
    if failures:
        child.append('<failure message="assertion"/>')
    if errors:
        child.append('<error message="exception"/>')
    return (
        '<testsuites><testsuite name="pytest" tests="1" '
        f'failures="{failures}" errors="{errors}" skipped="{skipped}">'
        '<testcase classname="tests.sample" name="test_one">'
        + "".join(child)
        + '</testcase></testsuite></testsuites>'
    )


def test_junit_no_skips_accepts_a_clean_suite(tmp_path: Path):
    path = tmp_path / "clean.xml"
    path.write_text(_suite(), encoding="utf-8")
    ok, detail = verify(path)
    assert ok is True
    assert "tests=1 passed=1 skipped=0" in detail


def test_junit_no_skips_rejects_any_skip(tmp_path: Path):
    path = tmp_path / "skip.xml"
    path.write_text(_suite(skipped=1), encoding="utf-8")
    ok, detail = verify(path)
    assert ok is False
    assert "skipped tests are not accepted" in detail


def test_junit_no_skips_rejects_failure_and_error(tmp_path: Path):
    for name, content in (
        ("failure.xml", _suite(failures=1)),
        ("error.xml", _suite(errors=1)),
    ):
        path = tmp_path / name
        path.write_text(content, encoding="utf-8")
        ok, detail = verify(path)
        assert ok is False
        assert "tests=1" in detail


def test_junit_no_skips_rejects_empty_and_malformed_reports(tmp_path: Path):
    empty = tmp_path / "empty.xml"
    empty.write_text(
        '<testsuites><testsuite name="empty" tests="0" failures="0" errors="0" skipped="0"/></testsuites>',
        encoding="utf-8",
    )
    ok, detail = verify(empty)
    assert ok is False
    assert "empty" in detail

    malformed = tmp_path / "malformed.xml"
    malformed.write_text("<testsuites", encoding="utf-8")
    ok, detail = verify(malformed)
    assert ok is False
    assert "invalid JUnit XML" in detail
