from __future__ import annotations

from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]


def test_polkit_tcb_rule_is_not_group_based_and_is_unit_verb_scoped():
    source = (ROOT / "polkit" / "50-frontier-tcb.rules").read_text(encoding="utf-8")
    rule = source.split("polkit.addRule", 1)[1]
    assert 'action.id !== "org.freedesktop.systemd1.manage-units"' in rule
    assert 'subject.user !== "frontier-tcb"' in rule
    assert 'subject.isInGroup(' not in rule
    assert 'action.lookup("unit")' in rule
    assert 'action.lookup("verb")' in rule
    assert r"^frontier-run@run-[0-9a-f]{24}\.service$" in source
    assert '(verb === "start" || verb === "stop" || verb === "ref")' in rule
    # systemd checks Unit.Ref through manage-units with verb=ref. Unref is
    # sender-owned and must not be added as a privileged verb here.
    assert 'verb === "unref"' not in rule
    assert 'verb === "reload"' not in rule
    assert 'verb === "kill"' not in rule
    assert 'manage-unit-files' not in rule
