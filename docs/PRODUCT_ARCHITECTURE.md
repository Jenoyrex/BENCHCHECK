# BENCHCHECK Product Architecture

**Status:** Accepted product direction  
**Updated:** 2026-12-04

## Product purpose

BENCHCHECK verifies whether college laboratory workstations are ready
to perform their required practical work.

It is an evidence-based readiness platform, not a remote-control
or employee-monitoring product.

## Two separate applications

### BENCHCHECK Central

Installed on the designated administrator PC.

- Opens directly into the local administrator console.
- Manages laboratories and connected workstations.
- Generates short-lived workstation pairing codes.
- Uploads and manages syllabus documents.
- Extracts candidate practical requirements for review.
- Lets administrators enable, disable and configure supported checks.
- Dispatches approved diagnostic jobs.
- Stores reports, history and audit events locally.
- Displays laboratory readiness and analysis.

There is no mandatory BENCHCHECK username/password login screen.
The designated Windows user account is the local administrative
access boundary.

Administrative API routes must accept local loopback requests only.

### BENCHCHECK Agent

Installed separately on each workstation.

- Accepts the Central address and a one-time pairing code.
- Connects to Central through the college LAN.
- Receives its own unique machine credential after approval.
- Retrieves approved diagnostic jobs.
- Runs supported checks locally.
- Sends structured diagnostic reports to Central.

Agents must not expose remote desktop, arbitrary shell commands,
remote PowerShell, software installation or file deletion.

## Pairing workflow

1. Central generates a short-lived, single-use enrollment code.
2. The administrator enters the Central address and code in Agent.
3. Central validates the code and records the workstation as pending.
4. The administrator reviews and approves the workstation.
5. Central provisions a unique machine credential.
6. The enrollment code is invalidated.

Enrollment codes are not permanent machine credentials.

## Connectivity

- Central and Agents communicate over the private college LAN.
- Normal operations must not require public internet access.
- Agent connections are authenticated using machine-specific credentials.
- Agent-to-Central communication must use HTTPS before LAN release.
- Administrative API endpoints are local-only.
- GitHub is used for downloads, source code and updates, not normal
  diagnostic traffic or report storage.

## Syllabus-driven diagnostics

Central accepts syllabus documents for local processing.

The workflow is:

1. Administrator uploads a syllabus.
2. Central extracts readable text and candidate requirements.
3. The administrator reviews and edits the extracted requirements.
4. Each approved requirement is mapped to an explicitly supported
   diagnostic check.
5. The administrator chooses required/optional status and thresholds.
6. Central versions the resulting diagnostic profile.
7. Agents run only the approved profile.

Syllabus text must never be treated as executable code or arbitrary
diagnostic instructions. Unsupported requirements must be marked
manual or unsupported, not falsely reported as passed.

## Diagnostic evidence

Every diagnostic result must include expected value, observed value,
status and explanatory message.

Readiness states:
- Ready
- Needs attention
- Blocked
- Unknown

Connectivity state is separate from readiness:
- Online
- Offline
- Stale
- Not yet connected

An offline machine must never automatically be labelled Ready.

## Security boundaries

- Local administrative APIs accept loopback connections only.
- Agent endpoints use machine-specific credentials.
- Pairing codes expire and are single-use.
- Credentials are stored as hashes centrally wherever possible.
- Raw credentials must not appear in reports or ordinary logs.
- Agent jobs are typed, predefined and auditable.
- Network deployment requires HTTPS and private-network restrictions.
- Local Windows account access protects the Central console.

## UI direction

The Central interface is a professional laboratory operations console.

- Dense but readable data tables.
- Clear readiness states and evidence.
- Strong typography and restrained color.
- No generic gradient-heavy AI landing page styling.
- No decorative charts or unnecessary animation.
- Use shadcn/ui for foundational components.
- Use Motion Primitives for restrained transitions.
- Use React Bits only where a component has a clear functional purpose
  and compatible licensing.

## Release direction

One GitHub repository, two separately downloadable applications:

- BENCHCHECK-Central-Setup-x64.exe
- BENCHCHECK-Agent-Setup-x64.msi

Installers, enrollment, LAN job dispatch and background service
capabilities remain planned until implemented and tested.