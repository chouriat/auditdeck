import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  type AuditDetailResponse,
  type AuditEvidenceResponse,
  type SeCampaignResponse,
} from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  resolveProfile,
  Role,
  SeCampaignType,
  TargetType,
  TemplateContentSchema,
} from '@auditdeck/core';

import { AuditWorkspaceClient } from '../src/components/audits/workspace/AuditWorkspaceClient';
import { SeCampaignsWorkspacePanel } from '../src/components/audits/workspace/SeCampaignsWorkspacePanel';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);
const seTemplate = TemplateContentSchema.parse(
  parse(
    readFileSync(path.join(repoRoot, 'content', 'templates', 'social-engineering.yaml'), 'utf8'),
  ),
);

function makeSampleAudit(objectives: readonly AuditObjective[]): AuditDetailResponse {
  return {
    id: 'aud_t59_01',
    orgId: 'org_01',
    auditeeId: 'auditee_self_01',
    auditee: {
      id: 'auditee_self_01',
      name: 'Acme Engineering',
      isSelf: true,
    },
    lead: { id: 'usr_lead', name: 'Alex Lead' },
    leadEmail: 'alex@example.test',
    title: 'Q4 Workforce Phishing & Vishing Assessment',
    status: AuditStatus.IN_PROGRESS,
    party: AuditParty.INTERNAL,
    objectives,
    partyDetails: {
      purpose: 'ROUTINE_CONTROL_CHECK',
      independenceNote: 'Independent red team.',
    },
    objectiveDetails: objectives.includes(AuditObjective.PENETRATION_SOCIAL_ENGINEERING)
      ? {
          PENETRATION_SOCIAL_ENGINEERING: {
            testApproach: 'BLACK_BOX',
            rulesOfEngagement: {
              allowedTechniques: ['Simulated phishing'],
              forbiddenTechniques: ['Personal email targeting'],
              emergencyStopContact: 'soc@example.test',
              dataHandling: 'Aggregate counts only.',
              signedBy: 'Dana Director',
              signedDate: '2026-12-10',
              documentEvidenceId: 'ev_approval_01',
            },
          },
        }
      : {},
    opinion: null,
    opinionDecidedBy: null,
    scope: { inScope: ['Corporate employees'], outOfScope: [] },
    authorization: { name: 'Dana Director', role: 'VP Security', date: '2026-12-10' },
    methodology: null,
    toolsUsed: [],
    startedAt: '2026-12-11T09:00:00.000Z',
    publishedAt: null,
    closedAt: null,
    targets: [
      {
        id: 'tgt_01',
        name: 'Acme Corporate Workforce',
        type: TargetType.ORGANIZATION,
        environment: 'production',
      },
    ],
    templates: [
      {
        templateVersionId: 'tv_01',
        templateId: 'tpl_01',
        key: seTemplate.key,
        name: seTemplate.name,
        version: 1,
        sortOrder: 0,
        content: seTemplate,
      },
    ],
    frameworks: [],
    assignees: [{ id: 'usr_lead', name: 'Alex Lead', email: 'alex@example.test' }],
    itemCount: 1,
    findingCount: 0,
    actionCount: 0,
    followUpOrigin: null,
    createdAt: '2026-12-10T09:00:00.000Z',
  };
}

const sampleEvidence: AuditEvidenceResponse = {
  id: 'ev_approval_01',
  auditId: 'aud_t59_01',
  auditItemId: null,
  auditItem: null,
  findingId: null,
  finding: null,
  fileName: 'phishing-approval.png',
  contentType: 'image/png',
  size: 1024,
  sha256: 'a'.repeat(64),
  internalOnly: false,
  uploadedBy: { id: 'usr_lead', name: 'Alex Lead' },
  createdAt: '2026-12-10T10:00:00.000Z',
};

const unapprovedCampaign: SeCampaignResponse = {
  id: 'camp_unapproved_01',
  orgId: 'org_01',
  auditId: 'aud_t59_01',
  type: SeCampaignType.VISHING,
  isApproved: false,
  approval: null,
  approvalEvidence: null,
  startAt: '2026-12-12T00:00:00.000Z',
  endAt: '2026-12-14T00:00:00.000Z',
  populationSize: 50,
  metrics: null,
  rates: null,
  notes: 'Helpdesk callback verification cohort.',
};

const approvedMeasuredCampaign: SeCampaignResponse = {
  id: 'camp_approved_01',
  orgId: 'org_01',
  auditId: 'aud_t59_01',
  type: SeCampaignType.PHISHING,
  isApproved: true,
  approval: {
    name: 'Dana Director',
    role: 'VP Security',
    date: '2026-12-10',
    evidenceId: 'ev_approval_01',
  },
  approvalEvidence: {
    id: 'ev_approval_01',
    fileName: 'phishing-approval.png',
    contentType: 'image/png',
    size: 1024,
    internalOnly: false,
  },
  startAt: '2026-12-11T00:00:00.000Z',
  endAt: '2026-12-15T00:00:00.000Z',
  populationSize: 200,
  metrics: {
    populationSize: 200,
    sent: 200,
    delivered: 160,
    opened: 80,
    clicked: 40,
    submitted: 8,
    reported: 64,
    minutesToFirstReport: 4,
  },
  rates: {
    deliveryRate: 80,
    openRate: 50,
    clickRate: 25,
    submitRate: 5,
    reportRate: 40,
  },
  notes: 'Quarterly SSO lure simulation.',
};

describe('Social engineering campaigns SSR markup (Task 5.9 / FR-99)', () => {
  it('gates the SE campaigns workspace tab strictly via ResolvedProfile.modules', () => {
    const pentestProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.PENETRATION_SOCIAL_ENGINEERING,
    ]);
    const vulnProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    const baseProps = {
      initialGateSnapshot: {
        findings: [],
        controlStatuses: [],
        riskEntries: [],
        seCampaigns: [],
      },
      initialItems: [],
      initialFindings: [],
      initialActions: [],
      initialComments: [],
      initialEvidence: [sampleEvidence],
      initialActivity: [],
      initialSeCampaigns: [approvedMeasuredCampaign],
      assignableMembers: [],
      actionOwnerMembers: [],
      slaDays: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180 },
      currentUser: { id: 'usr_lead', name: 'Alex Lead' },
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

    const pentestHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit([AuditObjective.PENETRATION_SOCIAL_ENGINEERING])}
        profile={pentestProfile}
      />,
    );
    expect(pentestHtml).toContain('workspace-tab-se-campaigns');
    expect(pentestHtml).toMatch(/SE campaigns(?:<!-- -->)? <span[^>]*>1<\/span>/);

    const vulnHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit([AuditObjective.VULNERABILITY_CONFIGURATION])}
        profile={vulnProfile}
      />,
    );
    expect(vulnHtml).not.toContain('workspace-tab-se-campaigns');
  });

  it('renders locked metrics state before approval and funnel rate cards once approved & measured', () => {
    const html = renderToStaticMarkup(
      <SeCampaignsWorkspacePanel
        auditId="aud_t59_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        campaigns={[unapprovedCampaign, approvedMeasuredCampaign]}
        evidenceList={[sampleEvidence]}
        isEditableAudit={true}
        canManageSeCampaigns={true}
        canManageEvidence={true}
        onCampaignsChange={() => {}}
        onEvidenceCreated={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );

    expect(html).toContain('se-aggregate-only-notice');
    expect(html).toContain(`se-metrics-locked-${unapprovedCampaign.id}`);
    expect(html).toContain('Pending approval — metrics locked');
    expect(html).toContain(`se-rates-${approvedMeasuredCampaign.id}`);
    expect(html).toContain('80%');
    expect(html).toContain('25%');
    expect(html).toContain('4 min');
  });
});
