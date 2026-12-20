-- AI assist (FR-82): audit summary overview and AI-draft markers.
ALTER TABLE "Audit" ADD COLUMN "summaryOverview" TEXT,
ADD COLUMN "summaryOverviewIsAiDraft" BOOLEAN NOT NULL DEFAULT false;

ALTER TABLE "Finding" ADD COLUMN "remediationIsAiDraft" BOOLEAN NOT NULL DEFAULT false;
