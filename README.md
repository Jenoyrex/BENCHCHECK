# BENCHCHECK

BENCHCHECK is a local-first computer laboratory management and workstation-readiness system. Central stores lab inventory, approved typed diagnostic profiles, enrollment records, scan results, and audit events in SQLite. Agents run supported checks locally and report structured results. It is not a remote desktop or arbitrary command execution tool.

## Current capabilities

- Manage laboratories, machines, profiles, diagnostic history, and audit events.
- Generate short-lived one-time enrollment codes, review pending Agents, approve them into a lab, or reject requests.
- Run an Agent in foreground mode. It sends heartbeat metadata, claims only its own approved scan jobs, runs the assigned typed profile, and reports results.
- Display current connectivity separately from diagnostic readiness.
- Persist Central data using forward-only SQLx migrations.

The dashboard includes laboratory rename/archive, profile creation and immutable version editing, enrollment review, machine credential revocation/decommission, profile assignment, scan queue/cancellation, report history, filtered CSV export, and daily report-count trends. Structured subject metadata is not implemented.

## Development setup

Requirements: Rust toolchain and Node.js/npm. From the repository root:

```powershell
$testRoot = Join-Path $env:TEMP ("benchcheck-dev-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testRoot | Out-Null
$env:BENCHCHECK_DATABASE_PATH = Join-Path $testRoot 'benchcheck.sqlite'
cargo run -p benchcheck-server
```

This starts the administrator API at `http://127.0.0.1:8080` and the separately routed Agent API at `http://127.0.0.1:8081`. Both listeners bind loopback by default. A non-loopback Agent bind requires both `BENCHCHECK_AGENT_TLS_CERT_PATH` and `BENCHCHECK_AGENT_TLS_KEY_PATH`; Central then serves HTTPS on that listener and fails closed on incomplete TLS configuration. Keep the Admin API loopback-only. Start the dashboard in another terminal:

```powershell
cd dashboard
npm ci
npm run dev
```

Open `http://127.0.0.1:5173`. Create a lab and a profile in the dashboard, assign the profile to the lab, then create an enrollment code. On a local workstation, run `benchcheck-agent enroll --server http://127.0.0.1:8081`; the code is read from hidden terminal input. For LAN use, configure HTTPS and set `BENCHCHECK_CA_CERT_PATH` to a PEM CA certificate that issued the Central certificate, then enroll using `https://central-hostname:8081`. Approve the request in the dashboard, then run `benchcheck-agent run`. Enrollment credentials use Windows DPAPI under the current user profile.

For local production-asset smoke testing, build the dashboard and let Central serve `dashboard/dist` directly:

```powershell
Set-Location dashboard
npm ci
npm run build
Set-Location ..
$env:BENCHCHECK_WEB_ROOT = (Resolve-Path 'dashboard/dist').Path
$env:BENCHCHECK_DATABASE_PATH = Join-Path $env:TEMP ('benchcheck-prod-ui-' + [guid]::NewGuid() + '.sqlite')
cargo run -p benchcheck-server
```

Open `http://127.0.0.1:8080`. This is a same-host production-asset check; the dashboard is not yet included in a Windows installer.

The server defaults to relative `data\benchcheck.db` when `BENCHCHECK_DATABASE_PATH` is not set. Set an isolated absolute path for development; do not point it at an existing database or backup. For Rust/dashboard checks and manual acceptance, see [docs/TESTING.md](docs/TESTING.md) and [docs/PILOT_RUNBOOK.md](docs/PILOT_RUNBOOK.md).

Central automatically creates and verifies a timestamped sibling backup before applying pending migrations to an existing BENCHCHECK schema. Manual operations are available without starting listeners: `benchcheck-server db-verify <absolute-db-path>`, `benchcheck-server db-backup <absolute-source> <new-absolute-destination>`, and `benchcheck-server db-restore <absolute-backup> <new-absolute-destination>`. These commands never overwrite an existing destination. See [docs/DEPLOYMENT_WINDOWS.md](docs/DEPLOYMENT_WINDOWS.md) for an upgrade and rollback procedure.

## Security boundaries and limits

Administrator routes require loopback socket access, a loopback Host authority, and `X-Benchcheck-Request: 1`. Agent routes are mounted on a separate router and use endpoint-appropriate Bearer or polling-token authentication. Configured non-loopback Agent listeners use HTTPS. Windows service installation, installers, automated backup/restore and production dashboard packaging remain release blockers, so this is not yet an installable college pilot release.

Only explicit `CheckKind` diagnostic types run. The Agent does not execute server-supplied shell commands or downloaded scripts. Product status and operational instructions are in [docs/IMPLEMENTATION_STATUS.md](docs/IMPLEMENTATION_STATUS.md).
