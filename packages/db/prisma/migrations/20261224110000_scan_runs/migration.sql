-- Built-in scanning (FR-121): one row per automated scan.

-- CreateEnum
CREATE TYPE "ScanKind" AS ENUM ('KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE', 'WEBSITE_ACTIVE', 'OPEN_PORTS', 'SIGNED_IN');

-- CreateEnum
CREATE TYPE "ScanRunStatus" AS ENUM ('QUEUED', 'RUNNING', 'COMPLETED', 'STOPPED', 'FAILED');

-- CreateTable
CREATE TABLE "ScanRun" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "kind" "ScanKind" NOT NULL,
    "status" "ScanRunStatus" NOT NULL DEFAULT 'QUEUED',
    "endReason" TEXT,
    "startedById" TEXT,
    "stopRequestedById" TEXT,
    "plan" JSONB NOT NULL,
    "resolvedAddresses" JSONB,
    "toolVersions" JSONB,
    "requestCount" INTEGER,
    "partial" BOOLEAN NOT NULL DEFAULT false,
    "evidenceId" TEXT,
    "resultCounts" JSONB,
    "leaseHash" TEXT,
    "heartbeatAt" TIMESTAMP(3),
    "queuedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "endedAt" TIMESTAMP(3),

    CONSTRAINT "ScanRun_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "ScanRun_orgId_idx" ON "ScanRun"("orgId");

-- CreateIndex
CREATE INDEX "ScanRun_auditId_queuedAt_idx" ON "ScanRun"("auditId", "queuedAt");

-- CreateIndex
CREATE INDEX "ScanRun_targetId_idx" ON "ScanRun"("targetId");

-- CreateIndex
CREATE INDEX "ScanRun_status_queuedAt_idx" ON "ScanRun"("status", "queuedAt");

-- CreateIndex
CREATE INDEX "ScanRun_startedById_idx" ON "ScanRun"("startedById");

-- CreateIndex
CREATE INDEX "ScanRun_stopRequestedById_idx" ON "ScanRun"("stopRequestedById");

-- CreateIndex
CREATE INDEX "ScanRun_evidenceId_idx" ON "ScanRun"("evidenceId");

-- AddForeignKey
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_startedById_fkey" FOREIGN KEY ("startedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_stopRequestedById_fkey" FOREIGN KEY ("stopRequestedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanRun" ADD CONSTRAINT "ScanRun_evidenceId_fkey" FOREIGN KEY ("evidenceId") REFERENCES "Evidence"("id") ON DELETE SET NULL ON UPDATE CASCADE;
