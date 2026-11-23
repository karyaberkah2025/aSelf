# TCB — Trusted Computing Base

Planned areas: daemon, supervisor, systemd integration, leases/WAL, revocation, and recovery.

The current reconstruction records unresolved systemd identity and recovery issues. Keep fail-closed checks intact; do not relax InvocationID or process-termination verification to obtain a passing status.