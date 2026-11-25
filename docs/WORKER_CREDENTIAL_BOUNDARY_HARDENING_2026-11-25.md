# FRONTIER — Worker credential-boundary hardening

Date: 2026-11-25
Repository: `karyaberkah2025/aSelf`
Branch: `integration/worker-credential-boundary-2026-11-25`
Base: `integration/actions-cleanup-regression-2026-11-25`

## Scope

This increment closes one explicit gap in the worker-identity evidence and native
clone3 launcher contract. It does not claim strict Linux runtime acceptance.

## Findings

1. The host supervisor previously treated `CapEff == 0` as equivalent to all
   capability authority being dropped. That overlooks the other Linux capability
   sets: inheritable, permitted, bounding, and ambient.
2. The worker evidence omitted `Groups:` from `/proc/<pid>/status`. UID/GID
   equality does not prove that supplementary group authority is absent.
3. The native launcher accepted a missing error-pipe FD (represented by -1),
   and its descriptor-role checks did not reject standard I/O FDs as privileged
   inputs.
4. The native child attempted setgroups/setresgid/setresuid only when the
   requested GID differed. That could preserve supplementary groups when the
   requested identity already matched the inherited primary identity.

## Changes

- Require the native launcher to receive four distinct, open descriptors at
  FD >= 4: cgroup directory, pinned executable, AF_UNIX SOCK_SEQPACKET notify
  socket, and error pipe. Verify descriptor types before clone3.
- Require the launching process to be non-root, have real/effective/saved UID
  and GID all identical to the requested worker-launch identity, and have zero
  supplementary groups. Repeat the check in the post-clone child. The launcher
  now rejects an unsafe inherited identity rather than attempting an unreliable
  privilege transition.
- Tighten Python-side FD validation to the same FD >= 4 contract.
- Collect and validate `Groups`, `CapInh`, `CapPrm`, `CapEff`, `CapBnd`,
  and `CapAmb`. Missing/malformed fields or non-empty supplementary groups
  make the observation incomplete; every capability set must be zero.
- Add a hardened native-build entry point that stages the exact source bytes,
  compiles with a fixed argument vector (no shell), verifies ELF output and
  installs it atomically as mode 0555. Add negative CLI checks that do not
  invoke clone3.

## Evidence status

- Source finding: CONFIRMED by reading the pre-change implementation.
- Patch status: committed on this isolated branch.
- Runtime build/pytest: NOT_RUN in this GitHub branch session. The repository's
  current contribution rules prohibit GitHub Actions runs and require separate
  owner authorization plus an account-usage/budget check. No workflow files
  were changed and no Actions were triggered.
- Host-level clone3/cgroup mutation: NOT_RUN. It requires the guarded disposable
  Ubuntu 24.04/systemd 255 VM; this increment deliberately avoids running a
  destructive or privileged host probe in an unqualified environment.

## Residual work

- Verify the deployed `frontier-backend` account has no supplementary group
  memberships. The launcher now blocks if it does; do not solve this by
  widening cgroup permissions.
- Provision both `worker_bootstrap.py` and `cgroup_exec.py` as verified
  root-owned read-only inputs; the current cleanup workflow provisions only
  the former.
- Wire apt-signed Bubblewrap package identity and delegated cgroup lifecycle
  into a separately authorized Linux runtime lane.
- Run the native build test, strict lifecycle suite, and adversarial
  positive/negative controls on the exact committed source in the disposable VM.
- Keep supplementary groups, capability sets, descriptor inventory, cgroup
  identity, network egress, and credentials in the independent OS-evidence
  acceptance contract.
