# BENCHCHECK Portable Windows x64 Installation

This is a portable process-based deployment guide, not a Windows service installer. The current packages do not register services, configure firewall rules, or set system ACLs. Use a standard user for local evaluation. A college LAN pilot still requires separately implemented and tested services/installers.

## Central

1. Extract `benchcheck-v0.1.0-win-x64-Central-portable.zip` into a reviewed directory.
2. Create `C:\ProgramData\BENCHCHECK` and restrict it to the operator and Administrators. Put the database and backups there. Put the TLS key in a directory readable only by the Central runtime identity and Administrators.
3. Copy `central.env.example` to an untracked local file and set `BENCHCHECK_DATABASE_PATH`, `BENCHCHECK_WEB_ROOT` to the extracted `dashboard` directory, and `BENCHCHECK_AGENT_BIND=127.0.0.1:8081` for local evaluation.
4. In a PowerShell process, load only the reviewed key/value settings into that process environment and run `benchcheck-server.exe`. Open `http://127.0.0.1:8080` on that computer.
5. Before a LAN test, use a college-issued server certificate with a matching DNS SAN and configured CA trust. Set both TLS paths and a reviewed LAN bind. Do not expose Admin port 8080. Add a firewall rule only after the college network owner approves the exact subnet and TCP 8081 scope.

Central starts the configured SQLite database and automatically makes a verified sibling backup before pending migrations to an existing BENCHCHECK schema. Keep external backups and perform restore tests only into a new destination path.

## Agent

1. Extract `benchcheck-v0.1.0-win-x64-Agent-portable.zip` into a reviewed directory.
2. Copy `agent.env.example` to a local configuration file and set `BENCHCHECK_CA_CERT_PATH` to the CA PEM that issued Central's server certificate. Never put the Central private key on an Agent.
3. In the Agent PowerShell process, set the CA path and run `benchcheck-agent.exe enroll --server https://<central-certificate-san-hostname>:8081`.
4. Enter the one-time pairing code at the hidden prompt, approve the request on the local dashboard, then run `benchcheck-agent.exe run`.
5. Credentials are protected using the current Windows user's DPAPI scope. Keep enrollment and Agent execution under that same user. No Windows service identity is included in this portable package.

## Update, rollback and removal

For an update, stop Central and foreground Agents, preserve their extracted folders, database, TLS files, and Agent credential files, and unpack the new version into a new directory. Point Central at the same database only after making and verifying a separate backup. On startup, Central makes another pre-migration backup. For rollback, stop the new Central process, restore the pre-upgrade backup to a new path with `db-restore`, and point the old Central binary at that new path. This procedure is documented but rollback across actual released binaries has not been exercised here.

To remove the portable files, stop the foreground processes and remove only the extracted release directory and ZIP archives after review. This guide's default preserves database, backups, TLS files and Agent credentials. It does not supply a GUI uninstaller.
