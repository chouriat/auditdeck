import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  type AuditDetailResponse,
  type AuditFindingResponse,
  type CorrectiveActionPlanResponse,
  type ResponderPortalAuditDetailResponse,
} from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  CapDecision,
  computeCapDeadlineInfo,
  FindingStatus,
  resolveProfile,
  RiskLevel,
  Role,
  summarizeEvidenceRequests,
  TargetType,
  TemplateContentSchema,
} from '@auditdeck/core';

import { AuditWorkspaceClient } from '../src/components/audits/workspace/AuditWorkspaceClient';
import { CorrectiveActionPlansWorkspacePanel } from '../src/components/audits/workspace/CorrectiveActionPlansWorkspacePanel';
import { FindingsWorkspacePanel } from '../src/components/audits/workspace/FindingsWorkspacePanel';
import { ResponderAuditDetailClient } from '../src/components/responder/ResponderAuditDetailClient';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);
const webTemplate = TemplateContentSchema.parse(
  parse(
    readFileSync(
      path.join(repoRoot, 'content', 'templates', 'web-app-security-audit.yaml'),
      'utf8',
    ),
  ),
);

function makeSampleAudit(
  party: AuditParty,
  objectives: readonly AuditObjective[],
): AuditDetailResponse {
  return {
    id: 'aud_t57_01',
    orgId: 'org_01',
    auditeeId: 'auditee_sup_01',
    auditee: {
      id: 'auditee_sup_01',
      name: 'Acme Payments Supplier Ltd',
      isSelf: party === 'INTERNAL',
    },
    lead: { id: 'usr_lead', name: 'Ada Lead' },
    leadEmail: 'ada@example.test',
    title: 'Q4 Supplier Payment Gateway Assessment',
    status: AuditStatus.IN_PROGRESS,
    party,
    objectives,
    partyDetails:
      party === 'SECOND_PARTY'
        ? {
            contractReference: 'DPA-2026-09',
            dataShared: ['Cardholder tokens'],
            contractualRequirements: ['mTLS on all webhooks'],
            correctiveActionDeadlineDays: 21,
          }
        : {},
    objectiveDetails: {},
    opinion: null,
    opinionDecidedBy: null,
    scope: { inScope: ['https://pay.supplier.example'], outOfScope: [] },
    authorization: { name: 'VP Procurement', role: 'VP', date: '2026-12-01' },
    methodology: null,
    toolsUsed: [],
    startedAt: '2026-12-02T09:00:00.000Z',
    publishedAt: null,
    closedAt: null,
    targets: [
      {
        id: 'tgt_01',
        name: 'Supplier Webhook API',
        type: TargetType.WEB_API,
        environment: 'production',
      },
    ],
    templates: [
      {
        templateVersionId: 'tv_01',
        templateId: 'tpl_01',
        key: webTemplate.key,
        name: webTemplate.name,
        version: 1,
        sortOrder: 0,
        content: webTemplate,
      },
    ],
    frameworks: [],
    assignees: [{ id: 'usr_lead', name: 'Ada Lead', email: 'ada@example.test' }],
    itemCount: 1,
    findingCount: 1,
    actionCount: 0,
    createdAt: '2026-12-01T09:00:00.000Z',
  };
}

const sampleSharedFinding: AuditFindingResponse = {
  id: 'find_shared_01',
  orgId: 'org_01',
  auditId: 'aud_t57_01',
  code: 'F-001',
  title: 'Inbound supplier webhook lacks HMAC signature verification',
  description: 'Webhook endpoint accepts unsigned JSON payloads.',
  affectedAsset: 'https://pay.supplier.example/webhooks',
  areaKey: webTemplate.areas[0]!.key,
  linkedItemIds: [],
  linkedItems: [],
  likelihood: 4,
  impact: 4,
  riskScore: 16,
  riskLevel: RiskLevel.HIGH,
  cvssVector: null,
  cvssScore: null,
  cvssSeverity: null,
  cweId: null,
  affectedLocations: [],
  proofRequest: null,
  proofResponse: null,
  classification: null,
  sharedWithAuditee: true,
  stepsToReproduce: null,
  remediation: 'Verify HMAC-SHA256 signatures and reject unsigned requests.',
  references: [],
  status: FindingStatus.OPEN,
  manuallyVerified: true,
  verifiedBy: { id: 'usr_lead', name: 'Ada Lead' },
  internalOnly: false,
  evidenceCount: 0,
  commentCount: 0,
  createdAt: '2026-12-05T10:00:00.000Z',
};

const samplePendingCap: CorrectiveActionPlanResponse = {
  id: 'cap_01',
  orgId: 'org_01',
  findingId: 'find_shared_01',
  auditId: 'aud_t57_01',
  findingCode: 'F-001',
  findingTitle: sampleSharedFinding.title,
  findingRiskLevel: RiskLevel.HIGH,
  findingRiskScore: 16,
  findingClassification: null,
  findingStatus: FindingStatus.OPEN,
  submittedBy: { id: 'usr_resp_01', name: 'Nadia Khelifi' },
  plannedAction: 'Deploy HMAC-SHA256 verification middleware across all webhook routes.',
  ownerName: 'Nadia Khelifi',
  targetDate: '2026-12-28T00:00:00.000Z',
  comment: 'Tracked under supplier change request SUP-441.',
  decision: CapDecision.PENDING,
  decisionComment: null,
  decidedBy: null,
  createdAt: '2026-12-10T14:00:00.000Z',
};

describe('Second-party corrective action plans SSR markup (Task 5.7 / FR-94)', () => {
  it('gates the Corrective action plans workspace tab strictly via ResolvedProfile.modules', () => {
    const secondPartyProfile = resolveProfile(profilesConfig, AuditParty.SECOND_PARTY, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    const internalTechProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    const externalComplianceProfile = resolveProfile(profilesConfig, AuditParty.EXTERNAL, [
      AuditObjective.COMPLIANCE,
    ]);

    const baseProps = {
      initialGateSnapshot: {
        findings: [],
        controlStatuses: [],
        riskEntries: [],
        seCampaigns: [],
      },
      initialItems: [],
      initialFindings: [sampleSharedFinding],
      initialActions: [],
      initialComments: [],
      initialEvidence: [],
      initialActivity: [],
      initialCorrectiveActionPlans: [samplePendingCap],
      assignableMembers: [],
      actionOwnerMembers: [],
      slaDays: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180 },
      currentUser: { id: 'usr_lead', name: 'Ada Lead' },
      actorRole: Role.LEAD_AUDITOR,
      isAssignedToAudit: true,
      canUpdateItems: true,
      canCreateCustomItems: true,
      canCreateComments: true,
      canUploadEvidence: true,
      canCreateFindings: true,
      canUpdateFindings: true,
      canDeleteFindings: true,
      canVerifyFindings: true,
      canManageActions: true,
      canUpdateActionStatus: true,
      canAssignAuditors: true,
      canUpdateAudit: true,
      canTransitionAudit: true,
    } as const;

    const secondPartyHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit(AuditParty.SECOND_PARTY, [
          AuditObjective.VULNERABILITY_CONFIGURATION,
        ])}
        profile={secondPartyProfile}
      />,
    );
    expect(secondPartyHtml).toContain('workspace-tab-auditee-responses');
    expect(secondPartyHtml).toMatch(/Corrective action plans(?:<!-- -->)? <span[^>]*>1<\/span>/);
    expect(secondPartyHtml).toContain('data-testid="audit-responders-summary"');

    const internalHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit(AuditParty.INTERNAL, [AuditObjective.VULNERABILITY_CONFIGURATION])}
        profile={internalTechProfile}
      />,
    );
    expect(internalHtml).not.toContain('workspace-tab-auditee-responses');

    const externalComplianceHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit(AuditParty.EXTERNAL, [AuditObjective.COMPLIANCE])}
        profile={externalComplianceProfile}
      />,
    );
    expect(externalComplianceHtml).not.toContain('workspace-tab-auditee-responses');
    expect(externalComplianceHtml).toContain('workspace-tab-evidence-requests');
  });

  it('renders the Share with auditee toggle on findings for Lead Auditors and hides toggle button for Auditors', () => {
    const secondPartyProfile = resolveProfile(profilesConfig, AuditParty.SECOND_PARTY, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    const secondPartyAudit = makeSampleAudit(AuditParty.SECOND_PARTY, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    const leadHtml = renderToStaticMarkup(
      <FindingsWorkspacePanel
        audit={secondPartyAudit}
        profile={secondPartyProfile}
        items={[]}
        findings={[sampleSharedFinding]}
        comments={[]}
        evidenceList={[]}
        actorRole={Role.LEAD_AUDITOR}
        isEditableAudit={true}
        canCreateFindings={true}
        canUpdateFindings={true}
        canDeleteFindings={true}
        canVerifyFindings={true}
        canManageEvidence={true}
        pendingDraft={null}
        focusedFindingId={null}
        onConsumePendingDraft={() => {}}
        onConsumeFocusedFinding={() => {}}
        onFindingCreated={() => {}}
        onFindingUpdated={() => {}}
        onFindingDeleted={() => {}}
        onFindingVerified={() => {}}
        onEvidenceCreated={() => {}}
        onEvidenceUpdated={() => {}}
        onEvidenceDownloaded={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );
    expect(leadHtml).toContain('finding-auditee-sharing-panel');
    expect(leadHtml).toContain('toggle-share-with-auditee-btn');
    expect(leadHtml).toContain('finding-share-with-auditee-checkbox');
    expect(leadHtml).toContain('finding-row-shared-F-001');
    expect(leadHtml).not.toContain('style=');

    const auditorHtml = renderToStaticMarkup(
      <FindingsWorkspacePanel
        audit={secondPartyAudit}
        profile={secondPartyProfile}
        items={[]}
        findings={[sampleSharedFinding]}
        comments={[]}
        evidenceList={[]}
        actorRole={Role.AUDITOR}
        isEditableAudit={true}
        canCreateFindings={true}
        canUpdateFindings={true}
        canDeleteFindings={false}
        canVerifyFindings={true}
        canManageEvidence={true}
        pendingDraft={null}
        focusedFindingId={null}
        onConsumePendingDraft={() => {}}
        onConsumeFocusedFinding={() => {}}
        onFindingCreated={() => {}}
        onFindingUpdated={() => {}}
        onFindingDeleted={() => {}}
        onFindingVerified={() => {}}
        onEvidenceCreated={() => {}}
        onEvidenceUpdated={() => {}}
        onEvidenceDownloaded={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );
    expect(auditorHtml).toContain('finding-auditee-sharing-panel');
    expect(auditorHtml).not.toContain('toggle-share-with-auditee-btn');
    expect(auditorHtml).toContain('Lead Auditor / Owner only');
  });

  it('renders CorrectiveActionPlansWorkspacePanel with Lead decision controls and hides decision buttons for read-only Auditors', () => {
    const leadHtml = renderToStaticMarkup(
      <CorrectiveActionPlansWorkspacePanel
        auditId="aud_t57_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        auditeeName="Acme Payments Supplier Ltd"
        publishedAt={null}
        partyDetails={{ correctiveActionDeadlineDays: 21 }}
        findings={[sampleSharedFinding]}
        correctiveActionPlans={[samplePendingCap]}
        responders={[
          { userId: 'usr_resp_01', name: 'Nadia Khelifi', email: 'nadia@supplier.test' },
        ]}
        pendingInvitations={[]}
        canShareFindingsWithAuditee={true}
        canDecideCaps={true}
        canManageResponders={true}
        onCapsChange={() => {}}
        onFindingUpdated={() => {}}
        onActionCreatedFromCap={() => {}}
        onRespondersChange={() => {}}
        onJumpToFinding={() => {}}
        onJumpToNextSteps={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );

    expect(leadHtml).toContain('workspace-cap-panel');
    expect(leadHtml).toContain('21 days from report publication');
    expect(leadHtml).toContain('cap-decision-controls-cap_01');
    expect(leadHtml).toContain('accept-cap-btn-cap_01');
    expect(leadHtml).toContain('reject-cap-btn-cap_01');
    expect(leadHtml).not.toContain('style=');

    const auditorHtml = renderToStaticMarkup(
      <CorrectiveActionPlansWorkspacePanel
        auditId="aud_t57_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        auditeeName="Acme Payments Supplier Ltd"
        publishedAt={null}
        partyDetails={{ correctiveActionDeadlineDays: 21 }}
        findings={[sampleSharedFinding]}
        correctiveActionPlans={[samplePendingCap]}
        responders={[]}
        pendingInvitations={[]}
        canShareFindingsWithAuditee={false}
        canDecideCaps={false}
        canManageResponders={false}
        onCapsChange={() => {}}
        onFindingUpdated={() => {}}
        onActionCreatedFromCap={() => {}}
        onRespondersChange={() => {}}
        onJumpToFinding={() => {}}
        onJumpToNextSteps={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );
    expect(auditorHtml).not.toContain('accept-cap-btn-cap_01');
    expect(auditorHtml).not.toContain('reject-cap-btn-cap_01');
  });

  it('renders the Responder Portal CAP form on shared findings, hides it while PENDING, and offers resubmission after REJECTED', () => {
    const capDeadline = computeCapDeadlineInfo({
      publishedAt: '2026-12-01T10:00:00.000Z',
      partyDetails: { correctiveActionDeadlineDays: 30 },
      now: new Date('2026-12-10T10:00:00.000Z'),
    });

    const makePortalData = (
      caps: readonly CorrectiveActionPlanResponse[],
    ): ResponderPortalAuditDetailResponse => ({
      organizationName: 'Assurance Customer Org',
      responder: {
        id: 'usr_resp_01',
        name: 'Nadia Khelifi',
        email: 'nadia@supplier.test',
      },
      audit: {
        id: 'aud_t57_01',
        title: 'Q4 Supplier Payment Gateway Assessment',
        status: AuditStatus.IN_PROGRESS,
        party: AuditParty.SECOND_PARTY,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        auditee: { id: 'auditee_sup_01', name: 'Acme Payments Supplier Ltd' },
        lead: { id: 'usr_lead', name: 'Ada Lead' },
        targets: [
          {
            id: 'tgt_01',
            name: 'Supplier Webhook API',
            type: TargetType.WEB_API,
            environment: 'production',
          },
        ],
        canUploadResponses: true,
        canSubmitCaps: true,
        capDeadline,
      },
      summary: summarizeEvidenceRequests([]),
      evidenceRequests: [],
      sharedFindings: [
        {
          id: sampleSharedFinding.id,
          code: sampleSharedFinding.code,
          title: sampleSharedFinding.title,
          description: sampleSharedFinding.description,
          affectedAsset: sampleSharedFinding.affectedAsset,
          areaKey: sampleSharedFinding.areaKey,
          riskLevel: sampleSharedFinding.riskLevel,
          riskScore: sampleSharedFinding.riskScore,
          classification: null,
          remediation: sampleSharedFinding.remediation,
          status: sampleSharedFinding.status,
          evidence: [],
          correctiveActionPlans: caps,
          createdAt: sampleSharedFinding.createdAt,
        },
      ],
    });

    const initialFormHtml = renderToStaticMarkup(
      <ResponderAuditDetailClient initialData={makePortalData([])} />,
    );
    expect(initialFormHtml).toContain('responder-cap-deadline-banner');
    expect(initialFormHtml).toContain('2026-12-31');
    expect(initialFormHtml).toContain('responder-cap-form-find_shared_01');
    expect(initialFormHtml).toContain('Submit corrective action plan');
    expect(initialFormHtml).not.toContain('style=');

    const pendingCapHtml = renderToStaticMarkup(
      <ResponderAuditDetailClient initialData={makePortalData([samplePendingCap])} />,
    );
    expect(pendingCapHtml).toContain('responder-cap-card-cap_01');
    expect(pendingCapHtml).toContain('Pending review');
    expect(pendingCapHtml).not.toContain('responder-cap-form-find_shared_01');

    const rejectedCapHtml = renderToStaticMarkup(
      <ResponderAuditDetailClient
        initialData={makePortalData([
          {
            ...samplePendingCap,
            decision: CapDecision.REJECTED,
            decisionComment: 'Please pull target date inside 14-day window.',
            decidedBy: { id: 'usr_lead', name: 'Ada Lead' },
          },
        ])}
      />,
    );
    expect(rejectedCapHtml).toContain('Please pull target date inside 14-day window.');
    expect(rejectedCapHtml).toContain('responder-cap-form-find_shared_01');
    expect(rejectedCapHtml).toContain('Submit revised corrective action plan');
  });
});
