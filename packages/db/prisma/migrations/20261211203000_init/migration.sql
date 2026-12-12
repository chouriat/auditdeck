-- CreateSchema
CREATE SCHEMA IF NOT EXISTS "public";

-- CreateEnum
CREATE TYPE "Role" AS ENUM ('OWNER', 'LEAD_AUDITOR', 'AUDITOR', 'VIEWER', 'AUDITEE_RESPONDER');

-- CreateEnum
CREATE TYPE "TargetType" AS ENUM ('WEBSITE', 'WEB_API', 'MOBILE_IOS', 'MOBILE_ANDROID', 'INFRASTRUCTURE', 'ORGANIZATION', 'OTHER');

-- CreateEnum
CREATE TYPE "AuditStatus" AS ENUM ('DRAFT', 'IN_PROGRESS', 'IN_REVIEW', 'PUBLISHED', 'CLOSED', 'ARCHIVED');

-- CreateEnum
CREATE TYPE "ItemResult" AS ENUM ('NOT_STARTED', 'PASS', 'FAIL', 'PARTIAL', 'NA', 'NEEDS_REVIEW');

-- CreateEnum
CREATE TYPE "RiskLevel" AS ENUM ('LOW', 'MEDIUM', 'HIGH', 'CRITICAL');

-- CreateEnum
CREATE TYPE "FindingStatus" AS ENUM ('OPEN', 'IN_REMEDIATION', 'FIXED', 'VERIFIED', 'ACCEPTED_RISK', 'FALSE_POSITIVE');

-- CreateEnum
CREATE TYPE "ActionStatus" AS ENUM ('TODO', 'IN_PROGRESS', 'DONE', 'BLOCKED');

-- CreateEnum
CREATE TYPE "AuditParty" AS ENUM ('INTERNAL', 'SECOND_PARTY', 'EXTERNAL');

-- CreateEnum
CREATE TYPE "AuditObjective" AS ENUM ('COMPLIANCE', 'VULNERABILITY_CONFIGURATION', 'PENETRATION_SOCIAL_ENGINEERING', 'RISK_ASSESSMENT', 'EVENT_DRIVEN');

-- CreateEnum
CREATE TYPE "FindingClassification" AS ENUM ('MAJOR_NONCONFORMITY', 'MINOR_NONCONFORMITY', 'OBSERVATION', 'OPPORTUNITY_FOR_IMPROVEMENT');

-- CreateEnum
CREATE TYPE "ControlStatus" AS ENUM ('MET', 'PARTIALLY_MET', 'NOT_MET', 'NOT_ASSESSED', 'NOT_COVERED');

-- CreateEnum
CREATE TYPE "EvidenceRequestStatus" AS ENUM ('REQUESTED', 'PROVIDED', 'ACCEPTED', 'REJECTED');

-- CreateEnum
CREATE TYPE "CapDecision" AS ENUM ('PENDING', 'ACCEPTED', 'REJECTED');

-- CreateEnum
CREATE TYPE "RiskTreatment" AS ENUM ('MITIGATE', 'TRANSFER', 'AVOID', 'ACCEPT');

-- CreateEnum
CREATE TYPE "RiskStatus" AS ENUM ('OPEN', 'TREATING', 'CLOSED');

-- CreateEnum
CREATE TYPE "SeCampaignType" AS ENUM ('PHISHING', 'VISHING', 'SMISHING', 'PHYSICAL', 'PRETEXTING');

-- CreateEnum
CREATE TYPE "ScheduledAuditKind" AS ENUM ('RETEST', 'PERIODIC');

-- CreateEnum
CREATE TYPE "FrameworkKind" AS ENUM ('STANDARD', 'ATTESTATION', 'REGULATION', 'CONTRACT', 'CUSTOM');

-- CreateTable
CREATE TABLE "Organization" (
    "id" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "slug" TEXT NOT NULL,
    "settings" JSONB NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Organization_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "User" (
    "id" TEXT NOT NULL,
    "email" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "mfaEnabled" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "User_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Membership" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "role" "Role" NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Membership_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Auditee" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "isSelf" BOOLEAN NOT NULL DEFAULT false,
    "contacts" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Auditee_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Target" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditeeId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" "TargetType" NOT NULL,
    "identifiers" JSONB NOT NULL,
    "environment" TEXT NOT NULL,
    "techStack" JSONB,
    "ownerContact" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Target_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Template" (
    "id" TEXT NOT NULL,
    "orgId" TEXT,
    "key" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "description" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Template_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TemplateVersion" (
    "id" TEXT NOT NULL,
    "templateId" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "content" JSONB NOT NULL,
    "locked" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "TemplateVersion_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Audit" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditeeId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "status" "AuditStatus" NOT NULL DEFAULT 'DRAFT',
    "leadId" TEXT NOT NULL,
    "party" "AuditParty" NOT NULL,
    "objectives" "AuditObjective"[],
    "partyDetails" JSONB NOT NULL,
    "objectiveDetails" JSONB NOT NULL,
    "opinion" JSONB,
    "scope" JSONB NOT NULL,
    "authorization" JSONB,
    "methodology" TEXT,
    "toolsUsed" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "publishedAt" TIMESTAMP(3),
    "closedAt" TIMESTAMP(3),
    "deletedAt" TIMESTAMP(3),

    CONSTRAINT "Audit_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditTarget" (
    "auditId" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,

    CONSTRAINT "AuditTarget_pkey" PRIMARY KEY ("auditId","targetId")
);

-- CreateTable
CREATE TABLE "AuditTemplate" (
    "auditId" TEXT NOT NULL,
    "templateVersionId" TEXT NOT NULL,
    "sortOrder" INTEGER NOT NULL,

    CONSTRAINT "AuditTemplate_pkey" PRIMARY KEY ("auditId","templateVersionId")
);

-- CreateTable
CREATE TABLE "AuditAssignee" (
    "auditId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,

    CONSTRAINT "AuditAssignee_pkey" PRIMARY KEY ("auditId","userId")
);

-- CreateTable
CREATE TABLE "AuditResponder" (
    "auditId" TEXT NOT NULL,
    "userId" TEXT NOT NULL,

    CONSTRAINT "AuditResponder_pkey" PRIMARY KEY ("auditId","userId")
);

-- CreateTable
CREATE TABLE "AuditItem" (
    "id" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "templateKey" TEXT,
    "areaKey" TEXT NOT NULL,
    "itemKey" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "guidance" JSONB NOT NULL,
    "isCustom" BOOLEAN NOT NULL DEFAULT false,
    "result" "ItemResult" NOT NULL DEFAULT 'NOT_STARTED',
    "notes" TEXT,
    "testedById" TEXT,
    "testedAt" TIMESTAMP(3),
    "sortOrder" INTEGER NOT NULL,

    CONSTRAINT "AuditItem_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Finding" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "code" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT NOT NULL,
    "affectedAsset" TEXT,
    "areaKey" TEXT NOT NULL,
    "likelihood" INTEGER NOT NULL,
    "impact" INTEGER NOT NULL,
    "riskScore" INTEGER NOT NULL,
    "riskLevel" "RiskLevel" NOT NULL,
    "cvssVector" TEXT,
    "cvssScore" DOUBLE PRECISION,
    "classification" "FindingClassification",
    "sharedWithAuditee" BOOLEAN NOT NULL DEFAULT false,
    "stepsToReproduce" TEXT,
    "remediation" TEXT,
    "references" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "status" "FindingStatus" NOT NULL DEFAULT 'OPEN',
    "manuallyVerified" BOOLEAN NOT NULL DEFAULT false,
    "verifiedById" TEXT,
    "internalOnly" BOOLEAN NOT NULL DEFAULT false,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Finding_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "FindingItem" (
    "findingId" TEXT NOT NULL,
    "auditItemId" TEXT NOT NULL,

    CONSTRAINT "FindingItem_pkey" PRIMARY KEY ("findingId","auditItemId")
);

-- CreateTable
CREATE TABLE "Evidence" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "auditItemId" TEXT,
    "findingId" TEXT,
    "storageKey" TEXT NOT NULL,
    "fileName" TEXT NOT NULL,
    "contentType" TEXT NOT NULL,
    "size" INTEGER NOT NULL,
    "sha256" TEXT NOT NULL,
    "internalOnly" BOOLEAN NOT NULL DEFAULT false,
    "uploadedById" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Evidence_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Action" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT,
    "ownerUserId" TEXT,
    "ownerExternal" JSONB,
    "dueDate" TIMESTAMP(3) NOT NULL,
    "resources" TEXT,
    "status" "ActionStatus" NOT NULL DEFAULT 'TODO',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Action_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ActionFinding" (
    "actionId" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,

    CONSTRAINT "ActionFinding_pkey" PRIMARY KEY ("actionId","findingId")
);

-- CreateTable
CREATE TABLE "ScheduledAudit" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "targetId" TEXT NOT NULL,
    "sourceAuditId" TEXT,
    "kind" "ScheduledAuditKind" NOT NULL,
    "dueDate" TIMESTAMP(3) NOT NULL,
    "createdAuditId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ScheduledAudit_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ReportSnapshot" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "version" INTEGER NOT NULL,
    "data" JSONB NOT NULL,
    "markdown" TEXT NOT NULL,
    "htmlKey" TEXT,
    "pdfKey" TEXT,
    "publishedById" TEXT NOT NULL,
    "publishedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ReportSnapshot_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ShareLink" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "reportId" TEXT NOT NULL,
    "tokenHash" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "revokedAt" TIMESTAMP(3),
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ShareLink_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Framework" (
    "id" TEXT NOT NULL,
    "orgId" TEXT,
    "key" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "kind" "FrameworkKind" NOT NULL,
    "version" INTEGER NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Framework_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "FrameworkControl" (
    "id" TEXT NOT NULL,
    "frameworkId" TEXT NOT NULL,
    "controlId" TEXT NOT NULL,
    "title" TEXT NOT NULL,

    CONSTRAINT "FrameworkControl_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AuditFramework" (
    "auditId" TEXT NOT NULL,
    "frameworkId" TEXT NOT NULL,

    CONSTRAINT "AuditFramework_pkey" PRIMARY KEY ("auditId","frameworkId")
);

-- CreateTable
CREATE TABLE "AuditControlStatus" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "frameworkControlId" TEXT NOT NULL,
    "derivedStatus" "ControlStatus" NOT NULL,
    "overrideStatus" "ControlStatus",
    "overrideJustification" TEXT,
    "overriddenById" TEXT,

    CONSTRAINT "AuditControlStatus_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EvidenceRequest" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "description" TEXT,
    "controlRefs" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "auditItemIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "requestedFromUserId" TEXT,
    "requestedFromName" TEXT,
    "dueDate" TIMESTAMP(3),
    "status" "EvidenceRequestStatus" NOT NULL DEFAULT 'REQUESTED',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "EvidenceRequest_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "EvidenceRequestEvidence" (
    "evidenceRequestId" TEXT NOT NULL,
    "evidenceId" TEXT NOT NULL,

    CONSTRAINT "EvidenceRequestEvidence_pkey" PRIMARY KEY ("evidenceRequestId","evidenceId")
);

-- CreateTable
CREATE TABLE "CorrectiveActionPlan" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "findingId" TEXT NOT NULL,
    "submittedById" TEXT NOT NULL,
    "plannedAction" TEXT NOT NULL,
    "ownerName" TEXT NOT NULL,
    "targetDate" TIMESTAMP(3) NOT NULL,
    "comment" TEXT,
    "decision" "CapDecision" NOT NULL DEFAULT 'PENDING',
    "decisionComment" TEXT,
    "decidedById" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "CorrectiveActionPlan_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "AttackStep" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "order" INTEGER NOT NULL,
    "at" TIMESTAMP(3),
    "description" TEXT NOT NULL,
    "findingIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "evidenceIds" TEXT[] DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "AttackStep_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "SocialEngineeringCampaign" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "type" "SeCampaignType" NOT NULL,
    "approval" JSONB NOT NULL,
    "startAt" TIMESTAMP(3),
    "endAt" TIMESTAMP(3),
    "populationSize" INTEGER NOT NULL,
    "metrics" JSONB NOT NULL,
    "notes" TEXT,

    CONSTRAINT "SocialEngineeringCampaign_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Asset" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditeeId" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "type" TEXT NOT NULL,
    "owner" TEXT,
    "confidentiality" INTEGER NOT NULL,
    "integrity" INTEGER NOT NULL,
    "availability" INTEGER NOT NULL,

    CONSTRAINT "Asset_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RiskEntry" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "code" TEXT NOT NULL,
    "title" TEXT NOT NULL,
    "assetIds" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "threat" TEXT NOT NULL,
    "vulnerability" TEXT NOT NULL,
    "existingControls" TEXT,
    "inherentLikelihood" INTEGER NOT NULL,
    "inherentImpact" INTEGER NOT NULL,
    "residualLikelihood" INTEGER NOT NULL,
    "residualImpact" INTEGER NOT NULL,
    "treatment" "RiskTreatment",
    "treatmentDetails" TEXT,
    "ownerName" TEXT,
    "dueDate" TIMESTAMP(3),
    "acceptedById" TEXT,
    "acceptedByExternal" TEXT,
    "acceptedAt" TIMESTAMP(3),
    "status" "RiskStatus" NOT NULL DEFAULT 'OPEN',
    "findingIds" TEXT[] DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "RiskEntry_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "TimelineEntry" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "at" TIMESTAMP(3) NOT NULL,
    "description" TEXT NOT NULL,
    "source" TEXT,
    "evidenceIds" TEXT[] DEFAULT ARRAY[]::TEXT[],

    CONSTRAINT "TimelineEntry_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "Comment" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "auditId" TEXT NOT NULL,
    "auditItemId" TEXT,
    "findingId" TEXT,
    "authorId" TEXT NOT NULL,
    "body" TEXT NOT NULL,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "Comment_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ActivityLog" (
    "id" TEXT NOT NULL,
    "orgId" TEXT NOT NULL,
    "actorId" TEXT,
    "action" TEXT NOT NULL,
    "entityType" TEXT NOT NULL,
    "entityId" TEXT NOT NULL,
    "meta" JSONB,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,

    CONSTRAINT "ActivityLog_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "Organization_slug_key" ON "Organization"("slug");

-- CreateIndex
CREATE UNIQUE INDEX "User_email_key" ON "User"("email");

-- CreateIndex
CREATE INDEX "Membership_orgId_idx" ON "Membership"("orgId");

-- CreateIndex
CREATE INDEX "Membership_userId_idx" ON "Membership"("userId");

-- CreateIndex
CREATE UNIQUE INDEX "Membership_orgId_userId_key" ON "Membership"("orgId", "userId");

-- CreateIndex
CREATE INDEX "Auditee_orgId_idx" ON "Auditee"("orgId");

-- CreateIndex
CREATE INDEX "Target_orgId_idx" ON "Target"("orgId");

-- CreateIndex
CREATE INDEX "Target_auditeeId_idx" ON "Target"("auditeeId");

-- CreateIndex
CREATE INDEX "Template_orgId_idx" ON "Template"("orgId");

-- CreateIndex
CREATE INDEX "Template_key_idx" ON "Template"("key");

-- CreateIndex
CREATE UNIQUE INDEX "Template_orgId_key_key" ON "Template"("orgId", "key");

-- CreateIndex
CREATE INDEX "TemplateVersion_templateId_idx" ON "TemplateVersion"("templateId");

-- CreateIndex
CREATE UNIQUE INDEX "TemplateVersion_templateId_version_key" ON "TemplateVersion"("templateId", "version");

-- CreateIndex
CREATE INDEX "Audit_orgId_idx" ON "Audit"("orgId");

-- CreateIndex
CREATE INDEX "Audit_orgId_status_idx" ON "Audit"("orgId", "status");

-- CreateIndex
CREATE INDEX "Audit_orgId_party_idx" ON "Audit"("orgId", "party");

-- CreateIndex
CREATE INDEX "Audit_auditeeId_idx" ON "Audit"("auditeeId");

-- CreateIndex
CREATE INDEX "Audit_leadId_idx" ON "Audit"("leadId");

-- CreateIndex
CREATE INDEX "AuditTarget_auditId_idx" ON "AuditTarget"("auditId");

-- CreateIndex
CREATE INDEX "AuditTarget_targetId_idx" ON "AuditTarget"("targetId");

-- CreateIndex
CREATE INDEX "AuditTemplate_auditId_idx" ON "AuditTemplate"("auditId");

-- CreateIndex
CREATE INDEX "AuditTemplate_templateVersionId_idx" ON "AuditTemplate"("templateVersionId");

-- CreateIndex
CREATE INDEX "AuditAssignee_auditId_idx" ON "AuditAssignee"("auditId");

-- CreateIndex
CREATE INDEX "AuditAssignee_userId_idx" ON "AuditAssignee"("userId");

-- CreateIndex
CREATE INDEX "AuditResponder_auditId_idx" ON "AuditResponder"("auditId");

-- CreateIndex
CREATE INDEX "AuditResponder_userId_idx" ON "AuditResponder"("userId");

-- CreateIndex
CREATE INDEX "AuditItem_auditId_idx" ON "AuditItem"("auditId");

-- CreateIndex
CREATE INDEX "AuditItem_testedById_idx" ON "AuditItem"("testedById");

-- CreateIndex
CREATE UNIQUE INDEX "AuditItem_auditId_itemKey_key" ON "AuditItem"("auditId", "itemKey");

-- CreateIndex
CREATE INDEX "Finding_orgId_idx" ON "Finding"("orgId");

-- CreateIndex
CREATE INDEX "Finding_orgId_status_riskLevel_idx" ON "Finding"("orgId", "status", "riskLevel");

-- CreateIndex
CREATE INDEX "Finding_auditId_idx" ON "Finding"("auditId");

-- CreateIndex
CREATE INDEX "Finding_verifiedById_idx" ON "Finding"("verifiedById");

-- CreateIndex
CREATE UNIQUE INDEX "Finding_auditId_code_key" ON "Finding"("auditId", "code");

-- CreateIndex
CREATE INDEX "FindingItem_findingId_idx" ON "FindingItem"("findingId");

-- CreateIndex
CREATE INDEX "FindingItem_auditItemId_idx" ON "FindingItem"("auditItemId");

-- CreateIndex
CREATE INDEX "Evidence_orgId_idx" ON "Evidence"("orgId");

-- CreateIndex
CREATE INDEX "Evidence_auditId_idx" ON "Evidence"("auditId");

-- CreateIndex
CREATE INDEX "Evidence_auditItemId_idx" ON "Evidence"("auditItemId");

-- CreateIndex
CREATE INDEX "Evidence_findingId_idx" ON "Evidence"("findingId");

-- CreateIndex
CREATE INDEX "Evidence_uploadedById_idx" ON "Evidence"("uploadedById");

-- CreateIndex
CREATE INDEX "Action_orgId_idx" ON "Action"("orgId");

-- CreateIndex
CREATE INDEX "Action_orgId_status_dueDate_idx" ON "Action"("orgId", "status", "dueDate");

-- CreateIndex
CREATE INDEX "Action_auditId_idx" ON "Action"("auditId");

-- CreateIndex
CREATE INDEX "Action_ownerUserId_idx" ON "Action"("ownerUserId");

-- CreateIndex
CREATE INDEX "ActionFinding_actionId_idx" ON "ActionFinding"("actionId");

-- CreateIndex
CREATE INDEX "ActionFinding_findingId_idx" ON "ActionFinding"("findingId");

-- CreateIndex
CREATE INDEX "ScheduledAudit_orgId_idx" ON "ScheduledAudit"("orgId");

-- CreateIndex
CREATE INDEX "ScheduledAudit_orgId_dueDate_idx" ON "ScheduledAudit"("orgId", "dueDate");

-- CreateIndex
CREATE INDEX "ScheduledAudit_targetId_idx" ON "ScheduledAudit"("targetId");

-- CreateIndex
CREATE INDEX "ScheduledAudit_sourceAuditId_idx" ON "ScheduledAudit"("sourceAuditId");

-- CreateIndex
CREATE INDEX "ScheduledAudit_createdAuditId_idx" ON "ScheduledAudit"("createdAuditId");

-- CreateIndex
CREATE INDEX "ReportSnapshot_orgId_idx" ON "ReportSnapshot"("orgId");

-- CreateIndex
CREATE INDEX "ReportSnapshot_auditId_idx" ON "ReportSnapshot"("auditId");

-- CreateIndex
CREATE INDEX "ReportSnapshot_publishedById_idx" ON "ReportSnapshot"("publishedById");

-- CreateIndex
CREATE UNIQUE INDEX "ReportSnapshot_auditId_version_key" ON "ReportSnapshot"("auditId", "version");

-- CreateIndex
CREATE UNIQUE INDEX "ShareLink_tokenHash_key" ON "ShareLink"("tokenHash");

-- CreateIndex
CREATE INDEX "ShareLink_orgId_idx" ON "ShareLink"("orgId");

-- CreateIndex
CREATE INDEX "ShareLink_reportId_idx" ON "ShareLink"("reportId");

-- CreateIndex
CREATE INDEX "Framework_orgId_idx" ON "Framework"("orgId");

-- CreateIndex
CREATE INDEX "Framework_key_idx" ON "Framework"("key");

-- CreateIndex
CREATE UNIQUE INDEX "Framework_orgId_key_version_key" ON "Framework"("orgId", "key", "version");

-- CreateIndex
CREATE INDEX "FrameworkControl_frameworkId_idx" ON "FrameworkControl"("frameworkId");

-- CreateIndex
CREATE UNIQUE INDEX "FrameworkControl_frameworkId_controlId_key" ON "FrameworkControl"("frameworkId", "controlId");

-- CreateIndex
CREATE INDEX "AuditFramework_auditId_idx" ON "AuditFramework"("auditId");

-- CreateIndex
CREATE INDEX "AuditFramework_frameworkId_idx" ON "AuditFramework"("frameworkId");

-- CreateIndex
CREATE INDEX "AuditControlStatus_orgId_idx" ON "AuditControlStatus"("orgId");

-- CreateIndex
CREATE INDEX "AuditControlStatus_auditId_idx" ON "AuditControlStatus"("auditId");

-- CreateIndex
CREATE INDEX "AuditControlStatus_frameworkControlId_idx" ON "AuditControlStatus"("frameworkControlId");

-- CreateIndex
CREATE INDEX "AuditControlStatus_overriddenById_idx" ON "AuditControlStatus"("overriddenById");

-- CreateIndex
CREATE UNIQUE INDEX "AuditControlStatus_auditId_frameworkControlId_key" ON "AuditControlStatus"("auditId", "frameworkControlId");

-- CreateIndex
CREATE INDEX "EvidenceRequest_orgId_idx" ON "EvidenceRequest"("orgId");

-- CreateIndex
CREATE INDEX "EvidenceRequest_auditId_idx" ON "EvidenceRequest"("auditId");

-- CreateIndex
CREATE INDEX "EvidenceRequest_requestedFromUserId_idx" ON "EvidenceRequest"("requestedFromUserId");

-- CreateIndex
CREATE INDEX "EvidenceRequestEvidence_evidenceRequestId_idx" ON "EvidenceRequestEvidence"("evidenceRequestId");

-- CreateIndex
CREATE INDEX "EvidenceRequestEvidence_evidenceId_idx" ON "EvidenceRequestEvidence"("evidenceId");

-- CreateIndex
CREATE INDEX "CorrectiveActionPlan_orgId_idx" ON "CorrectiveActionPlan"("orgId");

-- CreateIndex
CREATE INDEX "CorrectiveActionPlan_orgId_decision_idx" ON "CorrectiveActionPlan"("orgId", "decision");

-- CreateIndex
CREATE INDEX "CorrectiveActionPlan_findingId_idx" ON "CorrectiveActionPlan"("findingId");

-- CreateIndex
CREATE INDEX "CorrectiveActionPlan_submittedById_idx" ON "CorrectiveActionPlan"("submittedById");

-- CreateIndex
CREATE INDEX "CorrectiveActionPlan_decidedById_idx" ON "CorrectiveActionPlan"("decidedById");

-- CreateIndex
CREATE INDEX "AttackStep_orgId_idx" ON "AttackStep"("orgId");

-- CreateIndex
CREATE INDEX "AttackStep_auditId_order_idx" ON "AttackStep"("auditId", "order");

-- CreateIndex
CREATE INDEX "SocialEngineeringCampaign_orgId_idx" ON "SocialEngineeringCampaign"("orgId");

-- CreateIndex
CREATE INDEX "SocialEngineeringCampaign_auditId_idx" ON "SocialEngineeringCampaign"("auditId");

-- CreateIndex
CREATE INDEX "Asset_orgId_idx" ON "Asset"("orgId");

-- CreateIndex
CREATE INDEX "Asset_auditeeId_idx" ON "Asset"("auditeeId");

-- CreateIndex
CREATE INDEX "RiskEntry_orgId_idx" ON "RiskEntry"("orgId");

-- CreateIndex
CREATE INDEX "RiskEntry_auditId_idx" ON "RiskEntry"("auditId");

-- CreateIndex
CREATE INDEX "RiskEntry_acceptedById_idx" ON "RiskEntry"("acceptedById");

-- CreateIndex
CREATE UNIQUE INDEX "RiskEntry_auditId_code_key" ON "RiskEntry"("auditId", "code");

-- CreateIndex
CREATE INDEX "TimelineEntry_orgId_idx" ON "TimelineEntry"("orgId");

-- CreateIndex
CREATE INDEX "TimelineEntry_auditId_at_idx" ON "TimelineEntry"("auditId", "at");

-- CreateIndex
CREATE INDEX "Comment_orgId_idx" ON "Comment"("orgId");

-- CreateIndex
CREATE INDEX "Comment_auditId_idx" ON "Comment"("auditId");

-- CreateIndex
CREATE INDEX "Comment_auditItemId_idx" ON "Comment"("auditItemId");

-- CreateIndex
CREATE INDEX "Comment_findingId_idx" ON "Comment"("findingId");

-- CreateIndex
CREATE INDEX "Comment_authorId_idx" ON "Comment"("authorId");

-- CreateIndex
CREATE INDEX "ActivityLog_orgId_createdAt_idx" ON "ActivityLog"("orgId", "createdAt");

-- CreateIndex
CREATE INDEX "ActivityLog_orgId_entityType_entityId_idx" ON "ActivityLog"("orgId", "entityType", "entityId");

-- CreateIndex
CREATE INDEX "ActivityLog_actorId_idx" ON "ActivityLog"("actorId");

-- AddForeignKey
ALTER TABLE "Membership" ADD CONSTRAINT "Membership_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Membership" ADD CONSTRAINT "Membership_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Auditee" ADD CONSTRAINT "Auditee_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Target" ADD CONSTRAINT "Target_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Target" ADD CONSTRAINT "Target_auditeeId_fkey" FOREIGN KEY ("auditeeId") REFERENCES "Auditee"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Template" ADD CONSTRAINT "Template_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TemplateVersion" ADD CONSTRAINT "TemplateVersion_templateId_fkey" FOREIGN KEY ("templateId") REFERENCES "Template"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Audit" ADD CONSTRAINT "Audit_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Audit" ADD CONSTRAINT "Audit_auditeeId_fkey" FOREIGN KEY ("auditeeId") REFERENCES "Auditee"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Audit" ADD CONSTRAINT "Audit_leadId_fkey" FOREIGN KEY ("leadId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditTarget" ADD CONSTRAINT "AuditTarget_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditTarget" ADD CONSTRAINT "AuditTarget_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditTemplate" ADD CONSTRAINT "AuditTemplate_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditTemplate" ADD CONSTRAINT "AuditTemplate_templateVersionId_fkey" FOREIGN KEY ("templateVersionId") REFERENCES "TemplateVersion"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditAssignee" ADD CONSTRAINT "AuditAssignee_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditAssignee" ADD CONSTRAINT "AuditAssignee_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditResponder" ADD CONSTRAINT "AuditResponder_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditResponder" ADD CONSTRAINT "AuditResponder_userId_fkey" FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditItem" ADD CONSTRAINT "AuditItem_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditItem" ADD CONSTRAINT "AuditItem_testedById_fkey" FOREIGN KEY ("testedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Finding" ADD CONSTRAINT "Finding_verifiedById_fkey" FOREIGN KEY ("verifiedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FindingItem" ADD CONSTRAINT "FindingItem_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FindingItem" ADD CONSTRAINT "FindingItem_auditItemId_fkey" FOREIGN KEY ("auditItemId") REFERENCES "AuditItem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Evidence" ADD CONSTRAINT "Evidence_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Evidence" ADD CONSTRAINT "Evidence_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Evidence" ADD CONSTRAINT "Evidence_auditItemId_fkey" FOREIGN KEY ("auditItemId") REFERENCES "AuditItem"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Evidence" ADD CONSTRAINT "Evidence_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Evidence" ADD CONSTRAINT "Evidence_uploadedById_fkey" FOREIGN KEY ("uploadedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Action" ADD CONSTRAINT "Action_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Action" ADD CONSTRAINT "Action_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Action" ADD CONSTRAINT "Action_ownerUserId_fkey" FOREIGN KEY ("ownerUserId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ActionFinding" ADD CONSTRAINT "ActionFinding_actionId_fkey" FOREIGN KEY ("actionId") REFERENCES "Action"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ActionFinding" ADD CONSTRAINT "ActionFinding_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScheduledAudit" ADD CONSTRAINT "ScheduledAudit_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScheduledAudit" ADD CONSTRAINT "ScheduledAudit_targetId_fkey" FOREIGN KEY ("targetId") REFERENCES "Target"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScheduledAudit" ADD CONSTRAINT "ScheduledAudit_sourceAuditId_fkey" FOREIGN KEY ("sourceAuditId") REFERENCES "Audit"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScheduledAudit" ADD CONSTRAINT "ScheduledAudit_createdAuditId_fkey" FOREIGN KEY ("createdAuditId") REFERENCES "Audit"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ReportSnapshot" ADD CONSTRAINT "ReportSnapshot_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ReportSnapshot" ADD CONSTRAINT "ReportSnapshot_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ReportSnapshot" ADD CONSTRAINT "ReportSnapshot_publishedById_fkey" FOREIGN KEY ("publishedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ShareLink" ADD CONSTRAINT "ShareLink_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ShareLink" ADD CONSTRAINT "ShareLink_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "ReportSnapshot"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Framework" ADD CONSTRAINT "Framework_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "FrameworkControl" ADD CONSTRAINT "FrameworkControl_frameworkId_fkey" FOREIGN KEY ("frameworkId") REFERENCES "Framework"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditFramework" ADD CONSTRAINT "AuditFramework_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditFramework" ADD CONSTRAINT "AuditFramework_frameworkId_fkey" FOREIGN KEY ("frameworkId") REFERENCES "Framework"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditControlStatus" ADD CONSTRAINT "AuditControlStatus_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditControlStatus" ADD CONSTRAINT "AuditControlStatus_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditControlStatus" ADD CONSTRAINT "AuditControlStatus_frameworkControlId_fkey" FOREIGN KEY ("frameworkControlId") REFERENCES "FrameworkControl"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AuditControlStatus" ADD CONSTRAINT "AuditControlStatus_overriddenById_fkey" FOREIGN KEY ("overriddenById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvidenceRequest" ADD CONSTRAINT "EvidenceRequest_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvidenceRequest" ADD CONSTRAINT "EvidenceRequest_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvidenceRequest" ADD CONSTRAINT "EvidenceRequest_requestedFromUserId_fkey" FOREIGN KEY ("requestedFromUserId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvidenceRequestEvidence" ADD CONSTRAINT "EvidenceRequestEvidence_evidenceRequestId_fkey" FOREIGN KEY ("evidenceRequestId") REFERENCES "EvidenceRequest"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "EvidenceRequestEvidence" ADD CONSTRAINT "EvidenceRequestEvidence_evidenceId_fkey" FOREIGN KEY ("evidenceId") REFERENCES "Evidence"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CorrectiveActionPlan" ADD CONSTRAINT "CorrectiveActionPlan_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CorrectiveActionPlan" ADD CONSTRAINT "CorrectiveActionPlan_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CorrectiveActionPlan" ADD CONSTRAINT "CorrectiveActionPlan_submittedById_fkey" FOREIGN KEY ("submittedById") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "CorrectiveActionPlan" ADD CONSTRAINT "CorrectiveActionPlan_decidedById_fkey" FOREIGN KEY ("decidedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AttackStep" ADD CONSTRAINT "AttackStep_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "AttackStep" ADD CONSTRAINT "AttackStep_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SocialEngineeringCampaign" ADD CONSTRAINT "SocialEngineeringCampaign_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "SocialEngineeringCampaign" ADD CONSTRAINT "SocialEngineeringCampaign_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Asset" ADD CONSTRAINT "Asset_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Asset" ADD CONSTRAINT "Asset_auditeeId_fkey" FOREIGN KEY ("auditeeId") REFERENCES "Auditee"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskEntry" ADD CONSTRAINT "RiskEntry_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskEntry" ADD CONSTRAINT "RiskEntry_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RiskEntry" ADD CONSTRAINT "RiskEntry_acceptedById_fkey" FOREIGN KEY ("acceptedById") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TimelineEntry" ADD CONSTRAINT "TimelineEntry_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "TimelineEntry" ADD CONSTRAINT "TimelineEntry_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Comment" ADD CONSTRAINT "Comment_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Comment" ADD CONSTRAINT "Comment_auditId_fkey" FOREIGN KEY ("auditId") REFERENCES "Audit"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Comment" ADD CONSTRAINT "Comment_auditItemId_fkey" FOREIGN KEY ("auditItemId") REFERENCES "AuditItem"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Comment" ADD CONSTRAINT "Comment_findingId_fkey" FOREIGN KEY ("findingId") REFERENCES "Finding"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "Comment" ADD CONSTRAINT "Comment_authorId_fkey" FOREIGN KEY ("authorId") REFERENCES "User"("id") ON DELETE RESTRICT ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ActivityLog" ADD CONSTRAINT "ActivityLog_orgId_fkey" FOREIGN KEY ("orgId") REFERENCES "Organization"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ActivityLog" ADD CONSTRAINT "ActivityLog_actorId_fkey" FOREIGN KEY ("actorId") REFERENCES "User"("id") ON DELETE SET NULL ON UPDATE CASCADE;
