# Implementation Status

Updated 2026-12-20 from the current working tree. No commit or push was made.

| Product outcome | Status | Evidence and remaining work |
| --- | --- | --- |
| Centralized management | Partial | Dashboard covers lab rename/archive, machines, enrollment, profile versioning/assignment, scan queueing/cancellation, readiness and report history. Machine and lab retirement are soft, audited, and tested; CSV export has date/lab/machine/profile/readiness filters and formula protection. Daily report-count trends are implemented; structured subject metadata remains. |
| Automatic enrollment | Implemented — not fully verified | Single-use enrollment, admin approval, SHA-256 credential verifiers, protected delivery, immediate revocation, idempotent/concurrent revoke tests, and decommission are present. Windows DPAPI/process behavior was previously locally exercised; service identity and LAN enrollment remain unverified. |
| Continuous monitoring | Partial | Agent foreground loop sends heartbeat, claims typed jobs and reports. Lease/retry tests pass. Rustls HTTPS Agent serving and CA-configurable Agent verification are implemented; Windows service and automatic periodic scans are not present. |
| Intelligent readiness | Partial | Readiness combines typed check evidence, diagnostic age and connectivity. Profiles can be inspected and published as immutable next versions, and typed parameters are validated. Requirement source traceability, subject metadata, unsupported/manual requirement catalog and syllabus import are not implemented. |
| Automated reporting | Partial | Run history/detail, readiness summary, daily report-count trends and filtered CSV evidence export are implemented. Recurring issue analytics, pagination and browser acceptance remain. |
| Deployable college solution | Blocked | Admin remains loopback-only. Rustls HTTPS/trust passed local valid, untrusted, hostname-mismatch and expiry checks. Central served built assets from `BENCHCHECK_WEB_ROOT`. Backup/verify/restore-to-new-path commands and pre-migration backups are implemented and tested. A reproducible unsigned portable package exists; Windows services/installers, scheduled backup retention, tested binary rollback, browser visual acceptance and second-PC LAN acceptance remain absent. |

## Verification in this working session

- `cargo fmt --all -- --check`: passed.
- `cargo test --workspace --offline`: 86 passed, 0 failed (20 Agent, 4 Core, 62 Server).
- `cargo clippy --workspace --all-targets`: passed with no warnings.
- `cargo build --workspace --release --offline`: passed.
- `cargo check --workspace --target x86_64-pc-windows-msvc --offline`: passed (target installed).
- `npm run lint` and `npm run build` from `dashboard`: passed.
- `git diff --check`: passed; Git printed only existing LF-to-CRLF working-copy notices.
- Local TLS process smoke test: trusted certificate succeeded; untrusted CA, hostname mismatch and expired certificate were rejected. A disposable database path was printed in Central startup logs. No second Windows workstation or campus network was tested.
- Production asset process smoke test: Central served the built dashboard with HTTP 200; the Admin API rejected a request without `X-Benchcheck-Request` (403) and returned 200 with the required marker. A disposable database path was printed in startup output.
- Disposable database lifecycle test: verified automatic backup before migration, backup integrity/foreign keys, restore to a new file with preserved row data, rejection of overwrites, and rejection of a corrupt SQLite file.
- Focused tests cover revocation and concurrency, machine/lab lifecycle, immutable profile versions, scan cancellation, typed threshold validation, database-path configuration on disposable paths, migrations through 0008, and filtered CSV encoding/formula mitigation.
- Existing DB and backup were not opened by test code. Only filesystem metadata was inspected; their recorded size and UTC timestamps remained as previously observed in this session.

## Migration sequence

Migrations `0001`–`0008` are ordered and forward-only. Migration 0007 adds nullable machine decommission time; migration 0008 adds nullable lab archive time. Both lifecycle operations preserve history and cancel affected active jobs.

## Release decision

This checkout is **not ready for a college LAN pilot**. Use the loopback smoke procedure in [PILOT_RUNBOOK.md](PILOT_RUNBOOK.md) with a disposable database only. Do not expose Agent port 8081 or the Admin port to a LAN.
