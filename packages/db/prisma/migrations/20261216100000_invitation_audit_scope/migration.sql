-- AlterTable
ALTER TABLE "Invitation" ADD COLUMN "auditId" TEXT;

-- CreateIndex
CREATE INDEX "Invitation_auditId_idx" ON "Invitation"("auditId");

-- AddForeignKey
ALTER TABLE "Invitation" ADD CONSTRAINT "Invitation_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;
