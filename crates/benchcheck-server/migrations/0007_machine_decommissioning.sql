ALTER TABLE machines
    ADD COLUMN decommissioned_at_unix_seconds INTEGER;

CREATE INDEX idx_machines_active_lab
    ON machines(lab_id, hostname)
    WHERE decommissioned_at_unix_seconds IS NULL;
