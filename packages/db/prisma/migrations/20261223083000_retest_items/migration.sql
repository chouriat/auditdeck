-- Re-test flow (FR-113): per-finding re-test items seeded on RETEST follow-up audits.

-- CreateEnum
CREATE TYPE "RetestOutcome" AS ENUM ('PENDING', 'FIXED', 'PARTIALLY_FIXED', 'NOT_FIXED', 'NOT_TESTED');

-- CreateTable
CREATE TABLE "RetestItem" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "sourceFindingId" TEXT,
    "sourceSnapshot" JSONB NOT NULL,
    "outcome" "RetestOutcome" NOT NULL DEFAULT 'PENDING',
    "notes" TEXT,
    "evidenceIds" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[],
    "testedById" TEXT,
    "testedAt" TIMESTAMP(3),
    "appliedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "RetestItem_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "RetestItem_orgId_idx" ON "RetestItem"("orgId");

-- CreateIndex
CREATE INDEX "RetestItem_sourceFindingId_idx" ON "RetestItem"("sourceFindingId");

-- CreateIndex
CREATE INDEX "RetestItem_testedById_idx" ON "RetestItem"("testedById");

-- CreateIndex
CREATE UNIQUE INDEX "RetestItem_auditId_sourceFindingId_key" ON "RetestItem"("auditId", "sourceFindingId");

-- AddForeignKey
ALTER TABLE "RetestItem" ADD CONSTRAINT "RetestItem_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RetestItem" ADD CONSTRAINT "RetestItem_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RetestItem" ADD CONSTRAINT "RetestItem_sourceFindingId_fkey" FOREIGN KEY ("sourceFindingId") REFERENCES "Finding"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RetestItem" ADD CONSTRAINT "RetestItem_testedById_fkey" FOREIGN KEY ("testedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
