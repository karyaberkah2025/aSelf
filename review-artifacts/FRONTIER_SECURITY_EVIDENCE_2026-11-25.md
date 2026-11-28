# FRONTIER — Raw Local Security Evidence
Date: 2026-11-25
Branch under review: `security/sandbox-hardening-2026-11-25`
Environment: Python 3.13.5, pytest 9.0.2, Linux x86_64
GitHub Actions: NOT RUN

## 1. Focused adversarial tests
SHA-256: `41b6b87a4c971ebb0a77ac6de8ec980e92fa41dfe7e7022daa11fa5d05338a1e`

```text
.....s............ssssssssssssssssssss.................................. [ 35%]
................................................s....................... [ 71%]
.........................................................                [100%]
=========================== short test summary info ============================
SKIPPED [1] tests/test_systemd_tcb_controller.py:132: host does not expose the expected system.slice cgroup tree
SKIPPED [1] tests/test_systemd_unit_pin.py:122: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:133: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:148: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:165: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:175: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:183: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:192: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:199: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:207: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:215: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:226: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:236: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:246: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:264: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:280: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:289: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:298: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:308: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:317: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:340: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_clone3_enrollment.py:107: native clone3 launcher was not compiled in this environment
179 passed, 22 skipped in 1.12s
```

## 2. Broad suite excluding the JUnit verifier module
SHA-256: `89c19f17eff10ee06d1858aa79f52c559ce39b2d25f4f1f3990fbe6db0770af6`

```text
........................................................................ [ 15%]
........................................................................ [ 30%]
..s..........................................................sssss.sssss [ 45%]
........................................................................ [ 60%]
...........................................s............................ [ 75%]
..............ssssssssssssssssssss...................................... [ 91%]
................................sss.......                               [100%]
=========================== short test summary info ============================
SKIPPED [1] tests/test_clone3_enrollment.py:107: native clone3 launcher was not compiled in this environment
SKIPPED [3] tests/test_lifecycle_exit_signal.py:18: FRONTIER_CGROUP_PARENT is not set
SKIPPED [2] tests/test_lifecycle_fd_pinning.py:20: FRONTIER_CGROUP_PARENT is not set
SKIPPED [1] tests/test_lifecycle_full.py:120: full strict prerequisites unavailable: bubblewrap_binary_identity; bubblewrap; bubblewrap_required_options; cgroup_v2_delegation; readonly_bind_mount; network_namespace; pid_namespace_private_proc; bubblewrap_identity_stable
SKIPPED [1] tests/test_lifecycle_primitive.py:64: FRONTIER_CGROUP_PARENT is not set
SKIPPED [3] tests/test_lifecycle_resource_enforcement.py:18: FRONTIER_CGROUP_PARENT is not set
SKIPPED [1] tests/test_systemd_tcb_controller.py:132: host does not expose the expected system.slice cgroup tree
SKIPPED [1] tests/test_systemd_unit_pin.py:122: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:133: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:148: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:165: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:175: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:183: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:192: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:199: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:207: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:215: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:226: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:236: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:246: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:264: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:280: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:289: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:298: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:308: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:317: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:340: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_worker_seccomp_bpf.py:274: Bubblewrap is not installed
SKIPPED [1] tests/test_worker_seccomp_bpf.py:367: CI trusted worker bootstrap installation is not present
SKIPPED [1] tests/test_worker_seccomp_bpf.py:389: Bubblewrap or root-owned worker bootstrap is unavailable
439 passed, 35 skipped in 5.01s
```

## 3. Test collection ratchet
SHA-256: `5d28176b2ed84ccaec65dd9d2d55980256a803836af587716eeb2ba4e787fdac`

```text
COLLECTION_BASELINE=security-sandbox-hardening-2026-11-25-p3
EXPECTED_NODE_IDS=502
ACTUAL_NODE_IDS=502
REMOVED_NODE_IDS=0
ADDED_NODE_IDS=0
COLLECTION_RATCHET_PASS
```

## 4. Independent Pyflakes gate
SHA-256: `13476dc2de3ec70d06a5d7c6bc72803bb5356d173567b8542a9857520de0b0b3`

```text
PYFLAKES_GATE_BLOCKED: ModuleNotFoundError: No module named 'pyflakes'
```

## 5. Interpretation

- These logs are local candidate evidence, not GitHub Actions results.
- The broad suite explicitly excludes `tests/test_verify_lifecycle_junit.py`; it is not a full-suite pass.
- The focused suite includes critical TCB/UnitPin tests, but the 20 real D-Bus tests remain NOT_RUN because hash-locked Jeepney 0.9.0 is unavailable.
- The strict systemd255/cgroup/AppArmor/polkit VM profile remains NOT_RUN.
- A skipped test is never counted as PASS.


## 5. JUnit verifier module — split execution
The module's 28 tests were executed in two disjoint invocations because the combined module invocation did not terminate within the tool's timeout:
- 27 passed, 1 deselected (the final comments/processing-instructions case): SHA-256 `600e0157dac7a72a5253afde967ba7cd4e3deb7868bcc98b82275e8c2d911fdf`.

```text
...........................                                              [100%]
27 passed, 1 deselected in 31.96s
```

- Final case separately: 1 passed in 1.27s: SHA-256 `a16353b8dc4c6f9e52d17bebe630d48503c3c8c6f5ac659eb0bfd2d527739fb4`.

```text
.                                                                        [100%]
1 passed in 1.27s
```

Across the disjoint broad-suite and JUnit selections, all 502 collected node IDs were covered: **467 passed, 35 skipped, 0 failed**. This aggregate is across separate pytest invocations, not one monolithic invocation. The 35 skipped remain NOT_RUN and block runtime qualification.


## 6. P4 validation after the additional TCB fail-closed fixes
The P4 change makes a missing D-Bus property key BLOCKED instead of coercing it to an empty string, and treats a locally closed proof FD (`EBADF`) as UNKNOWN rather than proof of cgroup removal.

### Collection ratchet
SHA-256: `5f47dba00b843c5efb5ff18d411047a263ef32b5fd0e43ef1e7a0a100b2f3db0`

```text
COLLECTION_BASELINE=security-sandbox-hardening-2026-11-25-p4
EXPECTED_NODE_IDS=503
ACTUAL_NODE_IDS=503
REMOVED_NODE_IDS=0
ADDED_NODE_IDS=0
COLLECTION_RATCHET_PASS
```

### Broad suite excluding JUnit verifier module
SHA-256: `d10b1842692f3960b8cb56a857ac51704b3c628061e9cafaf3f2c36d29d72a94`

```text
........................................................................ [ 15%]
........................................................................ [ 30%]
..s..........................................................sssss.sssss [ 45%]
........................................................................ [ 60%]
...........................................s............................ [ 75%]
...............ssssssssssssssssssss..................................... [ 90%]
.................................sss.......                              [100%]
=========================== short test summary info ============================
SKIPPED [1] tests/test_clone3_enrollment.py:107: native clone3 launcher was not compiled in this environment
SKIPPED [3] tests/test_lifecycle_exit_signal.py:18: FRONTIER_CGROUP_PARENT is not set
SKIPPED [2] tests/test_lifecycle_fd_pinning.py:20: FRONTIER_CGROUP_PARENT is not set
SKIPPED [1] tests/test_lifecycle_full.py:120: full strict prerequisites unavailable: bubblewrap_binary_identity; bubblewrap; bubblewrap_required_options; cgroup_v2_delegation; readonly_bind_mount; network_namespace; pid_namespace_private_proc; bubblewrap_identity_stable
SKIPPED [1] tests/test_lifecycle_primitive.py:64: FRONTIER_CGROUP_PARENT is not set
SKIPPED [3] tests/test_lifecycle_resource_enforcement.py:18: FRONTIER_CGROUP_PARENT is not set
SKIPPED [1] tests/test_systemd_tcb_controller.py:133: host does not expose the expected system.slice cgroup tree
SKIPPED [1] tests/test_systemd_unit_pin.py:122: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:133: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:148: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:165: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:175: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:183: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:192: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:199: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:207: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:215: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:226: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:236: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:246: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:264: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:280: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:289: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:298: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:308: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:317: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_systemd_unit_pin.py:340: real Jeepney 0.9.0 from requirements-tcb-dbus.txt is unavailable; D-Bus cases NOT_RUN
SKIPPED [1] tests/test_worker_seccomp_bpf.py:274: Bubblewrap is not installed
SKIPPED [1] tests/test_worker_seccomp_bpf.py:367: CI trusted worker bootstrap installation is not present
SKIPPED [1] tests/test_worker_seccomp_bpf.py:389: Bubblewrap or root-owned worker bootstrap is unavailable
440 passed, 35 skipped in 6.78s
```

### TCB controller guard tests
SHA-256: `38adc3d3a7a7475fbf77ebfbc1504abb6ea58da5c86fc37b32bd95b305d99192`

```text
.....s.............                                                      [100%]
18 passed, 1 skipped in 0.20s
```

Across the broad suite and the split JUnit verifier tests, all 503 frozen node IDs were covered: **468 passed, 35 skipped, 0 failed** across disjoint selections. The 35 skips remain NOT_RUN and block runtime qualification.
