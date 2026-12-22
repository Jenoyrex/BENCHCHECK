# Windows Deployment Status

## Current development launch

Use a disposable absolute database path to avoid accidentally opening a valuable local database:

```powershell
$testRoot = Join-Path $env:TEMP ("benchcheck-dev-" + [guid]::NewGuid())
New-Item -ItemType Directory -Path $testRoot | Out-Null
$env:BENCHCHECK_DATABASE_PATH = Join-Path $testRoot 'benchcheck.sqlite'
cargo run -p benchcheck-server
```

Central binds Admin to `127.0.0.1:8080` and Agent API to `127.0.0.1:8081`. Vite runs from `dashboard` on `127.0.0.1:5173`. Set the same Central database environment variable in the Central process environment. Agent enrollment and execution commands are in [AGENT_GUIDE.md](AGENT_GUIDE.md).

For a same-host production dashboard asset check, run `npm ci; npm run build` in `dashboard`, then set `BENCHCHECK_WEB_ROOT` to the absolute `dashboard/dist` path before starting Central. Central serves those files on the loopback Admin listener and returns the SPA entry point for non-API client routes. An invalid configured root prevents startup. This removes Vite from runtime but does not create an installer or allow remote Admin access.

## LAN Agent HTTPS configuration and remaining release blockers

Rustls HTTPS is implemented for the Agent API listener. A non-loopback `BENCHCHECK_AGENT_BIND` requires both server TLS files; missing or invalid configuration prevents startup. Obtain a Central server certificate from the college's managed CA with a SAN matching the DNS name Agents will use. Configure the Central certificate chain as PEM and the matching PKCS#8 private key as PEM. Restrict private-key file ACLs to the Central identity and administrators. Provision the issuing CA PEM to Agents; do not distribute the private key.

```powershell
$env:BENCHCHECK_DATABASE_PATH = 'C:\ProgramData\BENCHCHECK\central.sqlite'
$env:BENCHCHECK_AGENT_BIND = '0.0.0.0:8081'
$env:BENCHCHECK_AGENT_TLS_CERT_PATH = 'C:\ProgramData\BENCHCHECK\tls\central-chain.pem'
$env:BENCHCHECK_AGENT_TLS_KEY_PATH = 'C:\ProgramData\BENCHCHECK\tls\central-key-pkcs8.pem'
cargo run -p benchcheck-server
```

On an Agent, set `BENCHCHECK_CA_CERT_PATH` to the issuing CA PEM before enrollment and execution, then use the matching HTTPS hostname:

```powershell
$env:BENCHCHECK_CA_CERT_PATH = 'C:\ProgramData\BENCHCHECK\tls\college-root-ca.pem'
benchcheck-agent enroll --server 'https://benchcheck-central.college.example:8081'
benchcheck-agent run
```

Agent HTTPS performs certificate chain, expiry and hostname/SAN checks. Replace certificate and key together, restart Central, and distribute a new CA before changing issuers. Restrict a TCP 8081 firewall rule to the intended private lab subnet; never expose TCP 8080. This configuration is not a finished service deployment: Windows service integration, installers, production dashboard hosting, firewall automation and service identity/ACL verification are still absent. Do not deploy this checkout to campus workstations yet.

### Certificate request and checks

Use the college's certificate enrollment process to issue a server-auth certificate with the Central DNS hostname in SAN. Keep the private key generated on the Central host. If the college's approved tooling uses OpenSSL, an example key and CSR setup is:

```powershell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out central-key-pkcs8.pem
openssl req -new -key central-key-pkcs8.pem -out central.csr -config central-san.cnf
```

The `central-san.cnf` file must specify the actual DNS SAN and an appropriate server-auth EKU; the college CA should return the leaf and intermediate certificates. Assemble the PEM chain in leaf-then-intermediate order. Distribute only the CA certificate to Agents. Check the leaf name and expiry with `openssl x509 -in central-leaf.pem -noout -ext subjectAltName -enddate` and verify it against the college root/intermediate using the CA's approved chain-verification command. Do not use a self-signed leaf for production workstations. Keep the key out of the Agent package, dashboard, Git tree and logs.

On renewal, obtain the replacement before expiry, confirm SAN and chain, distribute any new CA first, update the Central certificate and key as one change, restart Central, and verify an Agent heartbeat over the HTTPS hostname. Revoke the old CA trust only after all Agents have moved to the replacement chain. Certificate files and CA installation are not automated by this code.

Before pilot release, repeat TLS tests with the college-issued certificate, verify the renewal runbook, and implement least-privilege service identities that preserve DPAPI access, narrow firewall scope, installer upgrade/rollback and data-preserving uninstall. The Admin API must remain loopback-only.

## Backup and update handling

Set `BENCHCHECK_DATABASE_PATH` to an absolute path. Central creates a verified sibling backup before migrating an existing BENCHCHECK database when pending migrations exist. For manual operations, stop Central before taking an operator-selected copy:

```powershell
target\release\benchcheck-server.exe db-verify 'C:\ProgramData\BENCHCHECK\central.sqlite'
target\release\benchcheck-server.exe db-backup 'C:\ProgramData\BENCHCHECK\central.sqlite' 'C:\ProgramData\BENCHCHECK\backups\central-before-upgrade.sqlite'
target\release\benchcheck-server.exe db-verify 'C:\ProgramData\BENCHCHECK\backups\central-before-upgrade.sqlite'
target\release\benchcheck-server.exe db-restore 'C:\ProgramData\BENCHCHECK\backups\central-before-upgrade.sqlite' 'C:\ProgramData\BENCHCHECK\central-restore-check.sqlite'
```

Backup and restore destinations must be new absolute paths in an existing directory; existing files are never overwritten. Restore verifies source and copied destination with `PRAGMA integrity_check` and `PRAGMA foreign_key_check`. A restore is copied to a new path: after stopping Central, point `BENCHCHECK_DATABASE_PATH` at that reviewed restore path to roll back. Keep the original database and backup untouched until the rollback is accepted. Migration pre-backups are retained beside the database; rotate them according to college retention policy. Installer upgrade, automated retention and service recovery remain unimplemented.

For a local-only smoke run and the first-lab checklist, see [PILOT_RUNBOOK.md](PILOT_RUNBOOK.md). This is not an installation guide for production LAN use.
