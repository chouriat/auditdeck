-- CVSS 4.0 and finding proof (FR-112): CWE identifier, structured affected locations, and redacted HTTP request/response proof.
ALTER TABLE "Finding" ADD COLUMN "cweId" TEXT,
ADD COLUMN "affectedLocations" JSONB NOT NULL DEFAULT '[]',
ADD COLUMN "proofRequest" TEXT,
ADD COLUMN "proofResponse" TEXT;
