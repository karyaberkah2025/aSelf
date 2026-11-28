from __future__ import annotations

from pathlib import Path

from ci.check_undefined_globals import find_unbound_globals


ROOT = Path(__file__).resolve().parents[1]


def test_guard_detects_unbound_unit_name_regression():
    candidate = """
run_id = "run-1"
def make_unit(): return "unit"
def verify_unit_lease(run_id, unit_name): return True
def begin_run():
    unit = make_unit()
    return verify_unit_lease(run_id, unit_name)
"""
    findings = find_unbound_globals(candidate, "rt90_candidate.py")
    assert any(name == "unit_name" for _scope, name, _line in findings)


def test_guard_accepts_bound_unit_name():
    candidate = """
run_id = "run-1"
def make_unit(): return "unit"
def verify_unit_lease(run_id, unit_name): return True
def begin_run():
    unit_name = make_unit()
    return verify_unit_lease(run_id, unit_name)
"""
    assert find_unbound_globals(candidate, "candidate.py") == []


def test_guard_scans_active_tcb_controller_without_unbound_globals():
    source = (ROOT / "sandbox" / "systemd_tcb_controller.py").read_text(encoding="utf-8")
    findings = find_unbound_globals(source, "sandbox/systemd_tcb_controller.py")
    assert findings == []


def test_guard_fails_closed_on_syntax_error():
    from ci.check_undefined_globals import main

    import tempfile
    with tempfile.TemporaryDirectory() as temp:
        broken = Path(temp) / "broken.py"
        broken.write_text("def broken(:\n", encoding="utf-8")
        assert main([str(broken)]) == 1