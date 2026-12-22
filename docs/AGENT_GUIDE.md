# Agent Guide

## Current commands

- `benchcheck-agent scan --profile <path> --output <path>`: run a local profile and save a diagnostic report.
- `benchcheck-agent upload --server <url> --report <path>`: upload a report using `BENCHCHECK_AGENT_TOKEN` (manual compatibility path).
- `benchcheck-agent enroll --server <url>`: collect inventory and prompt for the one-time code without echo on a Windows console; poll with bounded exponential backoff until approval or expiry.
- `benchcheck-agent status`: show the locally stored machine ID and Central URL, never the credential.
- `benchcheck-agent run`: foreground runtime with configurable heartbeat and job polling cadence.

On Windows, credentials and Central configuration are protected with DPAPI for the current user and stored below `%LOCALAPPDATA%\BENCHCHECK\agent.dat`. There is no plaintext fallback. Other platforms currently cannot save enrollment credentials and are unsupported for persistent Agent mode.

The runtime sends heartbeat metadata independently from diagnostic runs. It claims jobs for its authenticated machine, executes the approved versioned typed profile, and posts results. Retries are bounded; expired job leases can be claimed again within the server's maximum-attempt limit. The runtime is not installed as a Windows service yet; keep the foreground process open for operation.

Use `http://localhost:8081` only for same-computer development. For a TLS Central endpoint, set `BENCHCHECK_CA_CERT_PATH` to the trusted CA PEM before enrollment and execution, and use the DNS name present in the Central certificate SAN. Agent requests use normal chain, hostname and expiry checks. Never put credentials in command-line arguments, logs, issue reports, or screenshots. The Agent does not accept shell commands or arbitrary binaries from Central. Windows service mode is not implemented.
