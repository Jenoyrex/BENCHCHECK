# Administrator Guide

## Local development

Start Central with a disposable DB path (see [README.md](../README.md)), then run `npm run dev` from `dashboard` and open `http://127.0.0.1:5173`. Admin API remains loopback-only.

## Basic workflow

1. Create a laboratory and a typed profile. The creation form provides a Python-availability profile; the API accepts the closed `benchcheck-core` check types. Use **Edit as new version** to inspect/edit its JSON definition and publish the next immutable version. Central validates typed parameters and thresholds.
2. Assign a profile version to the laboratory.
3. In **Agent enrollment**, generate a pairing code, provide it to the intended workstation operator, and use it once before expiry.
4. Review pending inventory, select a lab, then approve or reject. Approval issues the Agent credential.
5. Keep the Agent foreground process running. Queue a scan from the workstation list, then inspect report history and check evidence.
6. Export report history from the readiness overview. The API also supports date, lab, machine, profile and readiness filters; CSV fields are quoted and formula-leading values are neutralized.

To revoke all active credentials without deleting history, open a workstation and choose **Revoke Agent credentials**. To retire it, choose **Decommission workstation**. Decommissioning also cancels queued/leased jobs, prevents further Agent authentication, and retains reports. Both actions require confirmation in the UI and write audit events. Repeated requests are idempotent.

Laboratories can be renamed or archived. Archive preserves machine/report history and cancels outstanding jobs, while preventing new enrollment approval, profile assignment and scans. It does not delete machines.

Pairing codes are shown only in the creation response and current UI state. The Agent credential is delivered in the authenticated polling response until heartbeat acknowledgement; on Windows the Agent stores it with current-user DPAPI. Never share codes or credentials in logs, screenshots or tickets.

Connectivity and diagnostic readiness are separate. A newly connected Agent may be online with no diagnostic result. Offline/stale devices and stale diagnostic evidence must not be treated as currently ready.

## Pilot limitation

The dashboard and Central are currently run as development processes; no production dashboard package, service or installer is supplied. The Agent API has an optional TLS listener for LAN testing when Central certificate/key files and Agent CA trust are configured. This is not a deployment-ready service package. See [DEPLOYMENT_WINDOWS.md](DEPLOYMENT_WINDOWS.md) and [PILOT_RUNBOOK.md](PILOT_RUNBOOK.md) for TLS configuration and remaining release gates.
