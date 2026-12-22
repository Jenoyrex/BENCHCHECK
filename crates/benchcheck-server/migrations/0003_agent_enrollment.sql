CREATE TABLE enrollment_codes (
    code_id TEXT PRIMARY KEY,
    code_hash BLOB NOT NULL UNIQUE
        CHECK (typeof(code_hash) = 'blob' AND length(code_hash) = 32),
    created_by TEXT NOT NULL,
    created_at_unix_seconds INTEGER NOT NULL,
    expires_at_unix_seconds INTEGER NOT NULL,
    consumed_at_unix_seconds INTEGER,
    revoked_at_unix_seconds INTEGER,
    CHECK (expires_at_unix_seconds > created_at_unix_seconds),
    CHECK (
        consumed_at_unix_seconds IS NULL
        OR consumed_at_unix_seconds >= created_at_unix_seconds
    ),
    CHECK (
        revoked_at_unix_seconds IS NULL
        OR revoked_at_unix_seconds >= created_at_unix_seconds
    )
);

CREATE INDEX idx_enrollment_codes_expiration
    ON enrollment_codes(expires_at_unix_seconds);

CREATE TABLE pending_machines (
    pending_machine_id TEXT PRIMARY KEY,
    enrollment_code_id TEXT NOT NULL UNIQUE
        REFERENCES enrollment_codes(code_id),
    request_token_hash BLOB NOT NULL UNIQUE
        CHECK (typeof(request_token_hash) = 'blob' AND length(request_token_hash) = 32),
    hostname TEXT NOT NULL,
    operating_system TEXT NOT NULL,
    architecture TEXT NOT NULL,
    logical_cpu_count INTEGER NOT NULL CHECK (logical_cpu_count > 0),
    total_memory_bytes INTEGER NOT NULL CHECK (total_memory_bytes > 0),
    status TEXT NOT NULL
        CHECK (status IN ('pending', 'approved', 'rejected', 'expired')),
    requested_at_unix_seconds INTEGER NOT NULL,
    expires_at_unix_seconds INTEGER NOT NULL,
    last_polled_at_unix_seconds INTEGER,
    reviewed_at_unix_seconds INTEGER,
    reviewed_by TEXT,
    assigned_lab_id TEXT
        REFERENCES labs(lab_id)
        ON DELETE SET NULL,
    machine_id TEXT UNIQUE
        REFERENCES machines(machine_id)
        ON DELETE SET NULL,
    CHECK (expires_at_unix_seconds > requested_at_unix_seconds),
    CHECK (
        last_polled_at_unix_seconds IS NULL
        OR last_polled_at_unix_seconds >= requested_at_unix_seconds
    ),
    CHECK (
        reviewed_at_unix_seconds IS NULL
        OR reviewed_at_unix_seconds >= requested_at_unix_seconds
    )
);

CREATE INDEX idx_pending_machines_status_requested
    ON pending_machines(status, requested_at_unix_seconds);

CREATE INDEX idx_pending_machines_expiration
    ON pending_machines(expires_at_unix_seconds);

CREATE INDEX idx_pending_machines_assigned_lab
    ON pending_machines(assigned_lab_id);
