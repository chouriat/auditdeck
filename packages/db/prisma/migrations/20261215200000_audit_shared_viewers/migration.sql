-- AlterTable
ALTER TABLE "Audit" ADD COLUMN "sharedWithViewerIds" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[];
