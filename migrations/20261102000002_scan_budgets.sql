ALTER TABLE scans DROP CONSTRAINT IF EXISTS scans_status_check;

ALTER TABLE scans
ADD CONSTRAINT scans_status_check
CHECK (status IN ('running', 'completed', 'partial', 'failed', 'cancelled'));
