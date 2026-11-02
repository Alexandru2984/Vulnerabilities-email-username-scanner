CREATE TABLE IF NOT EXISTS audit_events (
    id UUID PRIMARY KEY,
    event_type VARCHAR(64) NOT NULL,
    outcome VARCHAR(16) NOT NULL,
    scan_id UUID,
    actor_id VARCHAR(64) NOT NULL,
    request_id VARCHAR(64) NOT NULL,
    occurred_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT audit_events_type_length CHECK (char_length(event_type) BETWEEN 1 AND 64),
    CONSTRAINT audit_events_outcome_check CHECK (outcome IN ('accepted', 'denied', 'error')),
    CONSTRAINT audit_events_actor_length CHECK (char_length(actor_id) BETWEEN 1 AND 64),
    CONSTRAINT audit_events_request_length CHECK (char_length(request_id) BETWEEN 1 AND 64)
);

CREATE INDEX IF NOT EXISTS idx_audit_events_occurred_at
ON audit_events(occurred_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_audit_events_scan_id
ON audit_events(scan_id)
WHERE scan_id IS NOT NULL;
