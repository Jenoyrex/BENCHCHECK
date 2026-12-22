ALTER TABLE labs
    ADD COLUMN archived_at_unix_seconds INTEGER;

CREATE INDEX idx_labs_active_name
    ON labs(name)
    WHERE archived_at_unix_seconds IS NULL;
