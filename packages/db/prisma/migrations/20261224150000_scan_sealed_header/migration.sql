-- Scans behind a login (FR-126): the encrypted request header of a test account. Only the scan
-- server can open it.
ALTER TABLE "ScanRun" ADD COLUMN "sealedHeader" JSONB;

-- A run that has ended can never hold it, whatever ended the run.
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_sealedHeader_active_check"
  CHECK ("sealedHeader" IS NULL OR "status" IN ('QUEUED', 'RUNNING'));
