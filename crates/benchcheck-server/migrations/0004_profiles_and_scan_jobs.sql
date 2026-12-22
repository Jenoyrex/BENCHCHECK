CREATE TABLE lab_profiles (
    lab_id TEXT PRIMARY KEY
        REFERENCES labs(lab_id)
        ON DELETE CASCADE,
    profile_id TEXT NOT NULL,
    profile_version INTEGER NOT NULL,
    assigned_at_unix_seconds INTEGER NOT NULL,
    FOREIGN KEY (profile_id, profile_version)
        REFERENCES profiles(profile_id, version)
);

CREATE TABLE scan_jobs (
    job_id TEXT PRIMARY KEY,
    machine_id TEXT
        REFERENCES machines(machine_id)
        ON DELETE SET NULL,
    profile_id TEXT NOT NULL,
    profile_version INTEGER NOT NULL,
    status TEXT NOT NULL
        CHECK (status IN ('queued', 'leased', 'completed', 'failed', 'cancelled')),
    attempt_count INTEGER NOT NULL DEFAULT 0 CHECK (attempt_count >= 0),
    max_attempts INTEGER NOT NULL DEFAULT 3 CHECK (max_attempts > 0),
    created_at_unix_seconds INTEGER NOT NULL,
    lease_expires_at_unix_seconds INTEGER,
    completed_at_unix_seconds INTEGER,
    last_error TEXT,
    FOREIGN KEY (profile_id, profile_version)
        REFERENCES profiles(profile_id, version),
    CHECK (
        status != 'leased'
        OR lease_expires_at_unix_seconds IS NOT NULL
    )
);

CREATE INDEX idx_scan_jobs_machine_status
    ON scan_jobs(machine_id, status, created_at_unix_seconds);

CREATE INDEX idx_scan_jobs_lease
    ON scan_jobs(status, lease_expires_at_unix_seconds);
