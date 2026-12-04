# BENCHCHECK - Product Architecture

**Status:** Accepted product direction  
**Date:** 2026-12-04

## 1. Product vision

BENCHCHECK verifies whether college laboratory workstations are ready
to perform their required practical work.

It is an evidence-based workstation readiness platform, not a remote
computer-control or employee-monitoring product.

## 2. Two separate applications

BENCHCHECK will be distributed as two separately installable Windows
applications from the project's GitHub Releases.

### BENCHCHECK Central

Installed on one administrator computer or designated lab server.

Responsibilities:
- Host the administrator dashboard.
- Run the Central API service.
- Store machine records, diagnostic history and reports locally.
- Manage laboratories, machines and diagnostic profiles.
- Enroll and authenticate workstation agents.
- Create and dispatch approved diagnostic jobs.
- Display readiness, historical comparisons and audit records.

The dashboard will be accessed through a web browser on the local
college network. It will not require a cloud account.

### BENCHCHECK Agent

Installed on each laboratory workstation.

Responsibilities:
- Run approved diagnostics locally.
- Report machine information and diagnostic results to Central.
- Receive only authorized, predefined diagnostic jobs.
- Operate as a Windows background service when that capability
  is implemented.

The Agent must not expose an administrative remote-control interface.

### Planned release downloads

- `BENCHCHECK-Central-Setup-x64.exe`
- `BENCHCHECK-Agent-Setup-x64.msi`

These are planned filenames. Installers do not exist yet.

## 3. Deployment and connectivity

- Central runs on one designated computer in the college LAN.
- Agents run on individual laboratory workstations.
- Agents initiate outbound connections to Central.
- Workstations do not need inbound ports opened for remote control.
- The dashboard is accessed through the Central computer's LAN address.
- Normal operations must work without internet access.
- GitHub is used for source code, installation downloads and updates,
  not for normal diagnostic traffic or report storage.
- Diagnostic history is stored by Central locally.

The current development server remains bound to localhost until
authentication, secure enrollment, HTTPS, network restrictions and
audit protections are implemented and tested.

## 4. Diagnostic workflow

The intended workflow is:

1. An administrator selects a laboratory or workstation.
2. The administrator selects an approved diagnostic profile.
3. Central creates a typed, authorized diagnostic job.
4. The Agent retrieves the job over its connection to Central.
5. The Agent executes supported checks locally.
6. The Agent sends its structured report to Central.
7. Central validates and stores the report.
8. The dashboard displays the result and historical comparison.

The current prototype supports local scans and authenticated report
uploads. Central-driven job dispatch is future work.

## 5. Diagnostics and permissions

- Only predefined, explicitly supported diagnostic checks are allowed.
- Each check has a known type and documented purpose.
- No arbitrary shell commands, PowerShell scripts or remote code execution.
- No remote desktop, remote file deletion or unapproved software installation.
- Reports must show expected values, observed values, status and explanation.
- Missing evidence must never be presented as a successful check.

## 6. Offline-first operation

Normal laboratory operations must not depend on public internet access.

An external internet connectivity test must not be a mandatory condition
for a workstation to be considered ready for offline practical work.

The prototype currently includes a TCP check to `example.com:443`.
This check must become optional or be replaced by a configurable local
network/service check before offline-first operation is declared complete.

Downloads and updates may require internet access, but running scans,
communicating over the college LAN and viewing stored reports must not.

## 7. Machine state and evidence

Readiness and connectivity are different concepts.

- Ready: the required diagnostic evidence passed.
- Needs attention: one or more checks need attention.
- Blocked: a required check failed or could not be completed as defined.
- Unknown: there is not enough evidence to determine readiness.
- Offline or stale: Central has not received recent communication from
  the workstation within the configured threshold.
- Not checked: no relevant diagnostic result exists.

An offline workstation must never automatically be labelled Ready.
A powered-off machine cannot perform a new diagnostic scan.

## 8. Security requirements

Before Central is exposed to the LAN:

- Administrator authentication and authorization must be implemented.
- Agent enrollment must use expiring, single-use invitations.
- Administrators must be able to approve enrolled machines.
- Each machine must have a unique credential.
- Raw agent credentials must never be stored in reports or logs.
- Agent-to-Central traffic must use HTTPS.
- Jobs must be authorized, typed and auditable.
- Network binding and firewall guidance must restrict access to the
  intended private network.
- Security-sensitive actions must create audit records.

## 9. Development and release direction

The project will remain in one GitHub repository with two separately
packaged applications.

The implementation order is:

1. Record and preserve the architecture and security boundaries.
2. Build the secure Central LAN foundation.
3. Implement secure Agent enrollment and approval.
4. Implement Central-to-Agent diagnostic job dispatch.
5. Implement the Windows background Agent service.
6. Build separate Central and Agent installers.
7. Publish versioned GitHub Releases and installation documentation.
8. Pilot with a small number of workstations before wider deployment.

## 10. Definition of success

A laboratory administrator can install Central once, install Agents on
workstations, enroll them securely, initiate approved scans, and view
trustworthy readiness reports and history over the college LAN,
without requiring public internet access during normal operation.
