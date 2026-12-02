CREATE TABLE IF NOT EXISTS labs (
    lab_id TEXT PRIMARY KEY,
    name TEXT NOT NULL UNIQUE,
    created_at_unix_seconds INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS machines (
    machine_id TEXT PRIMARY KEY,

    lab_id TEXT
        REFERENCES labs(lab_id)
        ON DELETE SET NULL,

    hostname TEXT NOT NULL,
    operating_system TEXT NOT NULL,
    architecture TEXT NOT NULL,

    logical_cpu_count INTEGER NOT NULL,
    total_memory_bytes INTEGER NOT NULL,

    first_seen_unix_seconds INTEGER NOT NULL,
    last_seen_unix_seconds INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_machines_lab_id
    ON machines(lab_id);

CREATE INDEX IF NOT EXISTS idx_machines_hostname
    ON machines(hostname);


CREATE TABLE IF NOT EXISTS profiles (
    profile_id TEXT NOT NULL,
    version INTEGER NOT NULL,

    name TEXT NOT NULL,
    definition_json TEXT NOT NULL,

    created_at_unix_seconds INTEGER NOT NULL,

    PRIMARY KEY (profile_id, version)
);


CREATE TABLE IF NOT EXISTS check_runs (
    run_id TEXT PRIMARY KEY,

    machine_id TEXT NOT NULL
        REFERENCES machines(machine_id)
        ON DELETE CASCADE,

    profile_id TEXT NOT NULL,
    profile_version INTEGER NOT NULL,

    readiness TEXT NOT NULL
        CHECK (readiness IN (
            'ready',
            'needs_attention',
            'blocked',
            'unknown'
        )),

    generated_at_unix_seconds INTEGER NOT NULL,
    received_at_unix_seconds INTEGER NOT NULL,

    FOREIGN KEY (profile_id, profile_version)
        REFERENCES profiles(profile_id, version)
);

CREATE INDEX IF NOT EXISTS idx_check_runs_machine
    ON check_runs(machine_id);

CREATE INDEX IF NOT EXISTS idx_check_runs_generated
    ON check_runs(generated_at_unix_seconds);


CREATE TABLE IF NOT EXISTS check_results (
    result_id INTEGER PRIMARY KEY AUTOINCREMENT,

    run_id TEXT NOT NULL
        REFERENCES check_runs(run_id)
        ON DELETE CASCADE,

    check_id TEXT NOT NULL,
    check_name TEXT NOT NULL,

    required INTEGER NOT NULL
        CHECK (required IN (0, 1)),

    status TEXT NOT NULL
        CHECK (status IN ('pass', 'warn', 'fail', 'error')),

    expected TEXT NOT NULL,
    observed TEXT NOT NULL,
    message TEXT NOT NULL
);


CREATE TABLE IF NOT EXISTS agent_credentials (
    credential_id TEXT PRIMARY KEY,

    machine_id TEXT NOT NULL
        REFERENCES machines(machine_id)
        ON DELETE CASCADE,

    token_hash BLOB NOT NULL UNIQUE,

    created_at_unix_seconds INTEGER NOT NULL,
    expires_at_unix_seconds INTEGER,
    revoked_at_unix_seconds INTEGER
);


CREATE TABLE IF NOT EXISTS audit_events (
    event_id INTEGER PRIMARY KEY AUTOINCREMENT,

    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    details_json TEXT NOT NULL,

    created_at_unix_seconds INTEGER NOT NULL
);