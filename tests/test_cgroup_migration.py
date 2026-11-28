from __future__ import annotations

import pytest

from sandbox.cgroup_migration import build_migration_plan, is_within_cgroup
from ci.systemd_delegated_migration_probe import enforce_migration_policy


def test_migration_plan_uses_parent_for_sibling_destination():
    plan = build_migration_plan(
        "/sys/fs/cgroup/system.slice/frontier.service/init",
        "/sys/fs/cgroup/system.slice/other.service",
    )
    assert plan.common_ancestor == "/sys/fs/cgroup/system.slice"
    assert plan.required_write_paths == (
        "/sys/fs/cgroup/system.slice/other.service/cgroup.procs",
        "/sys/fs/cgroup/system.slice/cgroup.procs",
    )


def test_migration_plan_uses_higher_ancestor_for_other_top_level_slice():
    plan = build_migration_plan(
        "/sys/fs/cgroup/system.slice/frontier.service/init",
        "/sys/fs/cgroup/user.slice/user-1000.slice",
    )
    assert plan.common_ancestor == "/sys/fs/cgroup"
    assert plan.required_write_paths[1] == "/sys/fs/cgroup/cgroup.procs"


def test_migration_plan_when_destination_is_ancestor():
    plan = build_migration_plan(
        "/sys/fs/cgroup/system.slice/frontier.service/init",
        "/sys/fs/cgroup/system.slice",
    )
    assert plan.common_ancestor == "/sys/fs/cgroup/system.slice"


@pytest.mark.parametrize(
    ("source", "destination"),
    [
        ("relative/source", "/sys/fs/cgroup"),
        ("/sys/fs/cgroup/a/../b", "/sys/fs/cgroup"),
        ("/sys/fs/cgroup", "/sys/fs/cgroup/./child"),
        ("/sys/fs/cgroup/", "/sys/fs/cgroup/child"),
    ],
)
def test_migration_plan_rejects_noncanonical_paths(source, destination):
    with pytest.raises(ValueError, match="canonical|absolute"):
        build_migration_plan(source, destination)


def test_envelope_membership_is_component_aware():
    root = "/sys/fs/cgroup/system.slice/frontier.service"
    assert is_within_cgroup(root, root)
    assert is_within_cgroup(root + "/init", root)
    assert not is_within_cgroup("/sys/fs/cgroup/system.slice/frontier.service-evil", root)
    assert not is_within_cgroup("/sys/fs/cgroup/user.slice", root)

def test_migration_policy_accepts_expected_inside_move():
    enforce_migration_policy(
        expected_inside=True,
        actual_attempt={"result": "migrated", "stage": "write"},
        label="inside",
    )


def test_migration_policy_rejects_deliberately_writable_outside_move():
    with pytest.raises(RuntimeError, match="outside-envelope migration was not denied"):
        enforce_migration_policy(
            expected_inside=False,
            actual_attempt={"result": "migrated", "stage": "write"},
            label="positive-control",
        )


def test_migration_policy_rejects_inconclusive_outside_errno():
    with pytest.raises(RuntimeError, match="outside-envelope migration was not denied"):
        enforce_migration_policy(
            expected_inside=False,
            actual_attempt={"result": "write_failed", "errno": 22},
            label="invalid-target",
        )
