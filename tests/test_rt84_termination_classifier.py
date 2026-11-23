from sandbox.run_envelope import classify_envelope_termination


def test_rt84_zombie_control_is_verified_when_envelope_empty_and_pidfd_readable():
    # An exited child may still be present as a zombie in the process table.
    # cgroup populated=0 plus pidfd readability proves exit and closure.
    assert classify_envelope_termination(
        populated=False,
        cgroup_root_removed=False,
        launcher_pidfd_readable=True,
    ) is True


def test_rt84_live_sibling_control_is_not_verified_even_when_launcher_exited():
    # Launcher pidfd readability alone is not descendant completeness.
    assert classify_envelope_termination(
        populated=True,
        cgroup_root_removed=False,
        launcher_pidfd_readable=True,
    ) is False


def test_rt84_unknown_population_requires_kernel_root_removal_evidence():
    assert classify_envelope_termination(
        populated=None,
        cgroup_root_removed=False,
        launcher_pidfd_readable=True,
    ) is False
    assert classify_envelope_termination(
        populated=None,
        cgroup_root_removed=True,
        launcher_pidfd_readable=True,
    ) is True


def test_rt84_live_launcher_blocks_even_if_envelope_appears_empty():
    assert classify_envelope_termination(
        populated=False,
        cgroup_root_removed=False,
        launcher_pidfd_readable=False,
    ) is False
