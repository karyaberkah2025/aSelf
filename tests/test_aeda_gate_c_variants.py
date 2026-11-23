from __future__ import annotations

from ci.aeda_gate_c_variants import (
    _extract_errno,
    _extract_label,
    _profile_text,
    _stack_launcher,
)


def test_profile_builder_uses_exact_stack_target_and_exec_mode():
    policy = _profile_text("setup", "Px", "worker")
    assert "/usr/bin/cat Px -> worker," in policy
    assert "change-profile -> &worker" not in policy


def test_profile_builder_rejects_unknown_exec_mode():
    try:
        _profile_text("setup", "unsafe", "worker")
    except ValueError:
        pass
    else:
        raise AssertionError("unsafe AppArmor exec mode accepted")


def test_stack_onexec_profile_uses_change_profile_stack_rule():
    policy = _profile_text("setup", "ix", "worker", stack_onexec=True)
    assert "/usr/bin/cat ix," in policy
    assert "change_profile -> &worker," in policy


def test_stack_launcher_captures_errno_and_execs_cat():
    launcher = _stack_launcher()
    assert "aa_stack_onexec" in launcher
    assert "STACK_ONEXEC_ERRNO=" in launcher
    assert "execl" in launcher


def test_errno_parser_prefers_stack_launcher_errno():
    assert _extract_errno("STACK_ONEXEC_ERRNO=2", "", None) == 2


def test_errno_parser_reads_kernel_audit_errno():
    assert _extract_errno("", "permission denied", 'apparmor="DENIED" error=-13 profile="x"') == 13


def test_label_parser_extracts_kernel_label():
    assert _extract_label("noise\nfrontier-setup//&worker (enforce)\n") == "frontier-setup//&worker (enforce)"


def test_profile_builder_uses_nonstacked_px_target_for_real_profile_transition():
    policy = _profile_text("setup", "Px", "worker")
    assert "/usr/bin/cat Px -> worker," in policy
    assert "/usr/bin/cat Px -> &worker," not in policy


def test_profile_builder_keeps_pix_stack_target_syntax():
    policy = _profile_text("setup", "pix", "worker")
    assert "/usr/bin/cat pix -> &worker," in policy
