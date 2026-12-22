# Security Notes

## Trust boundaries

The administrator API binds only to `127.0.0.1:8080` and checks the peer loopback address, a single valid loopback Host authority, and `X-Benchcheck-Request: 1`. Agent APIs are mounted separately. The Agent API defaults to `127.0.0.1:8081` over loopback HTTP for local development. A non-loopback `BENCHCHECK_AGENT_BIND` requires both `BENCHCHECK_AGENT_TLS_CERT_PATH` and `BENCHCHECK_AGENT_TLS_KEY_PATH`; without them startup fails. Configured LAN traffic is served by Rustls over TLS, not plaintext HTTP.

BENCHCHECK is a diagnostic management tool. Agents execute only the closed, typed `CheckKind` set in `benchcheck-core`. They do not accept arbitrary shell/PowerShell, remote desktop, arbitrary file transfer, or generic command execution.

## Credentials and lifecycle

Pairing codes, polling tokens and Agent credentials come from the OS CSPRNG. Central stores SHA-256 verifiers, not plaintext credential tokens. Credential issuance is the one-time plaintext response. Enrollment delivery is protected with Windows current-user DPAPI and cleared after an authenticated heartbeat. Revoked or expired credentials are rejected by heartbeat, polling and report authentication. Machine decommission is soft: it revokes active credentials, cancels queued/leased work, and keeps reports/audit history. Repeated decommission and revocation are idempotent; lifecycle changes are audited without token material.

The Agent protects persisted credentials with DPAPI for the current Windows user. Central DPAPI delivery also depends on the user profile running Central. No Windows service identity/ACL design has been implemented or verified.

## Data and configuration

`BENCHCHECK_DATABASE_PATH`, when set, must be an absolute path. The default is relative `data/benchcheck.db`; set the environment variable explicitly for development and service deployments. Use a separate disposable file for tests and smoke runs. Stop Central before manual SQLite copies. See [PILOT_RUNBOOK.md](PILOT_RUNBOOK.md) for conservative backup/restore guidance.

Enrollment submission has process-local per-peer throttling. It is not distributed rate limiting. SQLite is the local system of record. No automated backup rotation, encryption-at-rest policy, remote administration or signed update framework is provided.

## LAN deployment

For LAN use, Central requires a PEM certificate chain and matching PKCS#8 PEM private key. Agent clients perform normal chain, validity-period and hostname/SAN verification. Provision the issuing CA certificate to each Agent and set `BENCHCHECK_CA_CERT_PATH` to its PEM file before enrollment and service start. Never disable certificate validation or send bearer credentials over cleartext HTTP. Rotate the Central certificate/key files as a matched pair and restart Central; distribute the new trusted CA before switching issuers. Keep Admin access local. Local smoke tests rejected untrusted, wrong-host and expired certificates; separate workstation/LAN acceptance remains outstanding.

## Diagnostics and evidence

Report CSV output quotes fields and prefixes formula-leading values to reduce spreadsheet injection. Reports may include workstation names, inventory and diagnostic evidence; store exports using the college's normal access and retention controls. No syllabus text is executed or automatically interpreted. Configure requirements explicitly and treat unsupported requirements as unverified.
