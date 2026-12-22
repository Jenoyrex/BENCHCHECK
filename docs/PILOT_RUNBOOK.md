# BENCHCHECK College Pilot Runbook

## Release status

This checkout is suitable for **loopback development and local TLS smoke testing only**. Central can serve a built dashboard from `BENCHCHECK_WEB_ROOT`, but the release is not ready for a college LAN pilot: Windows service wrappers, installers, automated database lifecycle operations and packaged production assets are absent, and no second-PC test has been completed. Do not expose it as an installed college service.

## Local smoke workflow

Prerequisites: Windows, Rust toolchain, Node.js/npm, and a non-administrator user account. Use a new disposable directory for test data. Do not point this command at an existing database or backup.

```powershell
$pilotRoot = Join-Path $env:TEMP ("benchcheck-smoke-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $pilotRoot | Out-Null
$env:BENCHCHECK_DATABASE_PATH = Join-Path $pilotRoot 'benchcheck.sqlite'
cargo run -p benchcheck-server
```

Central binds the administrator API to `127.0.0.1:8080` and the separate Agent API to `127.0.0.1:8081`. Both are loopback-only. In another terminal:

```powershell
Set-Location dashboard
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Create a lab, create a typed diagnostic profile, and assign it to the lab. In a third terminal, enroll a local Agent against `http://127.0.0.1:8081`, approve the pending workstation in the dashboard, then run `benchcheck-agent run`. Credentials are protected for the current Windows user with DPAPI; use that same account for enrollment and Agent execution. Queue a scan, confirm its report and readiness, then export report history from the overview.

The disposable database can be removed after Central is stopped if it contains no data to retain. The smoke command above creates an isolated path and does not use `data\benchcheck.db`.

## College LAN release gates

Before a controlled LAN pilot, complete and test each remaining item:

1. Configure Central's HTTPS Agent listener with a certificate whose SAN matches the Agent URL. Distribute the issuing CA through a managed, authenticated channel. Local tests rejected untrusted, wrong-host and expired certificates; repeat with the college-issued certificate.
2. Keep the administrator API on `127.0.0.1:8080`. Do not expose it through a reverse proxy or firewall rule.
3. Use the HTTPS-only Agent port, scoped to the lab subnet. Non-loopback `BENCHCHECK_AGENT_BIND` requires both TLS certificate and key variables; Agents must trust the issuing CA.
4. Install Central and Agents as least-privilege Windows services. Preserve the service identity and DPAPI profile across restart and upgrade.
5. Use signed installers from a trusted distribution channel. Test install, service recovery, upgrade, rollback and data-preserving uninstall on a disposable VM before pilot machines.
6. Take an offline, integrity-checked SQLite backup before upgrades. Restore only into a separate test path first; never restore over the live DB as an exploratory test.

## First 5–10 workstation onboarding (after gates pass)

1. Install Central on the designated host and verify its HTTPS certificate and database backup.
2. Create a lab, validate a subject/practical profile with the faculty owner, then assign the approved version. Publish edits as new immutable versions; keep older versions for report interpretation.
3. Generate one short-lived enrollment code per onboarding batch. Enter it locally on each workstation and verify the hostname and lab before approval.
4. Approve only recognized machines. Confirm heartbeat, assigned profile and a first report before enrolling the next batch.
5. Review offline/stale state and failed/unknown evidence. Export CSV reports for the agreed review period.
6. Cancel obsolete queued or leased jobs from workstation details. Decommission retired machines in the dashboard and confirm the Agent is rejected while report history remains available. Archive labs only after reviewing their machines; archiving cancels pending work and blocks new enrollment/scans without deleting history.

Do not use BENCHCHECK for remote desktop, arbitrary shell/PowerShell, software installation, or file transfer. The Agent accepts only typed allowlisted diagnostic profiles.

## Backup and restore

Central verifies an automatic sibling backup before applying pending migrations to an existing BENCHCHECK schema. Operators can verify, back up and restore to a new path with `benchcheck-server db-verify <absolute-path>`, `benchcheck-server db-backup <source> <new-destination>` and `benchcheck-server db-restore <backup> <new-destination>`. Destinations must not exist. For a rollback, stop Central and set `BENCHCHECK_DATABASE_PATH` to the separately restored path; do not overwrite the current database. Test restore and upgrade procedures on disposable data first.

Scheduled backup rotation, installer upgrade/rollback and service recovery are not implemented in this checkout.
