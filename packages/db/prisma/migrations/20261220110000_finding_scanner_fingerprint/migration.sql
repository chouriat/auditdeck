-- PLAN 8.2 scanner import: remember which scanner rule produced a finding.
ALTER TABLE "Finding" ADD COLUMN "scannerFingerprint" TEXT;

CREATE INDEX "Finding_auditId_scannerFingerprint_idx" ON "Finding"("auditId", "scannerFingerprint");
