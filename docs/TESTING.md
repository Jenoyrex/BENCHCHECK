# Testing and Acceptance

## Automated checks

From repository root:

```powershell
cargo fmt --all -- --check
cargo test --workspace
cargo clippy --workspace --all-targets
cargo build --workspace --release
```

Dashboard scripts in `dashboard/package.json`:

```powershell
npm run lint
npm run build
```

There is no frontend unit-test script currently.

Backend tests use temporary SQLite databases and controllable stored timestamps. They cover migration creation/upgrades, hash constraints, code expiry/revocation/single-use concurrency, approval, credential delivery cleanup, heartbeat metadata, scan lease claim/reclaim, job report transaction, readiness, and admin/Agent router separation.

Current lifecycle/report coverage also includes immediate and repeated Agent credential revocation, concurrent revocation idempotency, soft machine decommission and lab archive, immutable profile versions, scan cancellation, typed threshold validation, absolute/invalid database path handling against temporary paths, and filtered CSV export with spreadsheet formula neutralization. Migrations through 0008 are applied by migration tests. Do not start Central against the repository's default database during tests; use a new absolute `BENCHCHECK_DATABASE_PATH` under a disposable directory.

## Manual local acceptance

1. Start Central and the dashboard on the same Windows computer.
2. Create a lab and a typed Python profile, then assign it to the lab.
3. Create a pairing code in Enrollment and enter it in `benchcheck-agent enroll --server http://127.0.0.1:8081`.
4. Approve the pending workstation and verify the Agent reports DPAPI credential storage.
5. Start `benchcheck-agent run`; queue a scan for the enrolled machine in the dashboard.
6. Verify Agent heartbeat time, scan job completion, latest diagnostic result, readiness state, and report detail in the dashboard.

The route-level end-to-end test simulates these handler operations with temporary SQLite. A live browser-driven Central/Agent process acceptance run has not yet been performed.

### Local process acceptance (2026-12-19)

Central, the Vite dashboard server, and Agent commands were launched as separate processes against a fresh isolated SQLite database. Agent enrollment, approval, DPAPI credential persistence and reload, authenticated heartbeat, typed scan execution, report persistence, and the Vite-proxied readiness/history responses passed. Live HTTP checks also rejected invalid, expired, and replayed pairing codes, invalid/expired polling credentials, missing/invalid Agent credentials, reclaimed an expired job lease, failed an exhausted lease, and rejected a `0.0.0.0` Agent bind. The report was `ready` and connectivity was `online`.

The browser bridge was unavailable during that run, so the dashboard was exercised through its HTTP proxy rather than by browser interaction. Visual layout, browser console, responsive behavior and interactive form behavior remain unverified. That process run predates the current decommission/export changes; those new routes were verified by temporary-database handler tests, not a second live process run.

## Not verified / blocked

Local TLS process smoke tests were run using disposable server certificates and databases: the actual Agent client accepted a trusted CA/valid hostname, rejected an untrusted issuer, rejected a hostname mismatch, and rejected an expired leaf certificate. A separate Central process served the built dashboard (200); Admin API requests without the custom marker were denied (403), and with the marker succeeded (200). These checks did not exercise a second host or campus network. Windows service lifecycle, installer upgrade/uninstall, firewall scope, certificate rotation and production identity/ACL acceptance remain untested. Do not treat local TLS smoke results as a LAN pilot pass.
