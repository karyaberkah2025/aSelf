import pytest

from sandbox.setup_worker_cgroup import _unified_cgroup_path


def test_worker_cgroup_helper_resolves_only_the_exact_run_unit_control_subgroup():
    raw = (
        "0::/system.slice/system-frontierdeadbeef01.slice/"
        "frontier-run@run-0123456789abcdef01234567.service/.control\n"
    )
    assert _unified_cgroup_path(raw) == (
        "/system.slice/system-frontierdeadbeef01.slice/"
        "frontier-run@run-0123456789abcdef01234567.service"
    )


def test_worker_cgroup_helper_accepts_production_runtime_slice():
    raw = (
        "0::/system.slice/system-frontierruntime.slice/"
        "frontier-run@run-0123456789abcdef01234567.service/.control\n"
    )
    assert _unified_cgroup_path(raw).endswith(
        "/frontier-run@run-0123456789abcdef01234567.service"
    )


@pytest.mark.parametrize(
    "raw",
    [
        "0::/system.slice/system-frontierdeadbeef01.slice/frontier-run@run-0123456789abcdef01234567.service\n",
        "0::/system.slice/system-frontierdeadbeef01.slice/frontier-run@run-0123456789abcdef01234567.service/worker\n",
        "0::/system.slice/system-frontierdeadbeef01.slice/other.service/.control\n",
        "0::/system.slice/system-frontierdeadbeef01.slice/../frontier-run@run-0123456789abcdef01234567.service/.control\n",
        "0::/user.slice/system-frontierdeadbeef01.slice/frontier-run@run-0123456789abcdef01234567.service/.control\n",
        "0::/system.slice/system-frontierdeadbeef01.slice/frontier-run@run-0123456789abcdef01234567.service/.control\n1:cpu:/legacy\n",
    ],
)
def test_worker_cgroup_helper_rejects_untrusted_or_ambiguous_cgroup_paths(raw):
    with pytest.raises(RuntimeError):
        _unified_cgroup_path(raw)
