# BENCHCHECK Product Architecture

**Implementation status:** Local development implementation with a TLS-protected Agent listener available when configured; LAN pilot deployment remains blocked on services, installers, dashboard hosting and live network acceptance.

## Product purpose and outcomes

BENCHCHECK is an intelligent college computer-lab management and workstation-readiness platform. It helps administrators and faculty understand whether lab workstations meet explicitly configured practical requirements. It is not a remote desktop or general-purpose remote administration product.

The six product outcomes are centralized lab management, approved Agent enrollment and lifecycle, continuous monitoring, evidence-based readiness, automated reporting, and a secure/installable college deployment. The current implementation is partial against those outcomes; see [IMPLEMENTATION_STATUS.md](IMPLEMENTATION_STATUS.md) for the evidence and gaps.

Agents may run only allowlisted typed diagnostics. Do not add arbitrary shell/PowerShell execution, remote desktop, unrestricted file transfer, or silent software installation. Requirements must be explicitly configured; no supplied syllabus is automatically interpreted.

## Components and data flow

- **Central API:** Rust, Axum 0.8, Tokio, SQLx, and SQLite. It owns lab/profile configuration, enrollment state, agent credentials, scan leases, reports, and audit events.
- **Dashboard:** React, TypeScript, Vite, Tailwind. Development Vite serves at loopback port 5173 and proxies API requests to Central on loopback port 8080.
- **Agent:** Rust CLI supporting manual `scan`, report `upload`, interactive `enroll`, protected `status`, and foreground `run` mode. Agent runs only typed checks defined in `benchcheck-core`.

Enrollment flow: Admin creates a short-lived code; Central stores SHA-256 only. Agent posts inventory; a conditional update consumes the code in a transaction and creates a pending row with a separate polling-token hash. Admin approval assigns a lab, creates the machine and credential, and transactionally records audit events. The credential delivery copy is protected with current-user Windows DPAPI until the Agent's authenticated heartbeat acknowledges receipt. Central stores the normal credential verifier as SHA-256.

Approved lab profiles refer to immutable `(profile_id, version)` records. Scan jobs reference an exact profile version. An authenticated Agent claims a job for its own machine using a conditional update and bounded lease. The job report and job completion are committed with the report data in one transaction.

## Trust boundaries

- Administrator listener: `127.0.0.1:8080`, admin routes only. Each admin route validates the peer socket, Host authority, and `X-Benchcheck-Request: 1`.
- Agent listener: configurable by `BENCHCHECK_AGENT_BIND`, Agent routes only. Loopback defaults to HTTP for local development; non-loopback binds require a Rustls certificate chain and PKCS#8 key via `BENCHCHECK_AGENT_TLS_CERT_PATH` and `BENCHCHECK_AGENT_TLS_KEY_PATH`. A 256 KiB JSON body limit and 30-second handler timeout are configured; enrollment is limited to 10 attempts per peer per minute in process memory.
- No route accepts arbitrary commands or binaries. Agent diagnostic requests are `Profile` values containing the supported `CheckKind` enum.

Connectivity uses authenticated heartbeat/report receipt time (online ≤5 minutes, stale ≤30 minutes, then offline). Diagnostic freshness is independent (24 hours). A machine cannot be represented as Ready if it has no diagnostic history, stale evidence, or non-online connectivity.

## Database

SQLx migrations 0001–0008 define core lab/report storage, communication timestamp, enrollment records, lab profile assignment and scan jobs, Agent metadata, encrypted credential-delivery storage, soft machine decommissioning, and soft lab archiving. New migrations are forward-only. Legacy schema validation remains in `db.rs` before initial migration adoption. Machine decommissioning and lab archiving cancel affected work while preserving historical reports.

## Not implemented

Profiles can be inspected and published as the next immutable version; typed parameters and thresholds are validated. Machine job status/cancellation, lab rename/archive, filtered CSV export and daily report-count trends are available. Agent clients can add a PEM CA with `BENCHCHECK_CA_CERT_PATH` and validate HTTPS hostnames and expiry through reqwest/Rustls. No Central installer, Agent installer, Windows service wrapper, automated backup/restore, automatic update system, syllabus parser or structured subject metadata exists yet. See deployment and status documents before planning a college deployment.
