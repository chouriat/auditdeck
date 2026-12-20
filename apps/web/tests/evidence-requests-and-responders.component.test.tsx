import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  type AuditDetailResponse,
  type EvidenceRequestResponse,
  type ResponderPortalAuditDetailResponse,
  type ResponderPortalOverviewResponse,
} from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  EvidenceRequestStatus,
  FindingStatus,
  resolveProfile,
  RiskLevel,
  Role,
  summarizeEvidenceRequests,
  TargetType,
  TemplateContentSchema,
} from '@auditdeck/core';

import { AuditWorkspaceClient } from '../src/components/audits/workspace/AuditWorkspaceClient';
import { EvidenceRequestsWorkspacePanel } from '../src/components/audits/workspace/EvidenceRequestsWorkspacePanel';
import { ResponderAuditDetailClient } from '../src/components/responder/ResponderAuditDetailClient';
import { ResponderPortalOverviewClient } from '../src/components/responder/ResponderPortalOverviewClient';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);
const complianceTemplate = TemplateContentSchema.parse(
  parse(
    readFileSync(
      path.join(repoRoot, 'content', 'templates', 'security-program-compliance.yaml'),
      'utf8',
    ),
  ),
);

function makeSampleAudit(
  party: AuditParty,
  objectives: readonly AuditObjective[],
): AuditDetailResponse {
  return {
    id: 'aud_t56_01',
    orgId: 'org_01',
    auditeeId: 'auditee_01',
    auditee: { id: 'auditee_01', name: 'Northwind Cloud Ltd', isSelf: party === 'INTERNAL' },
    lead: { id: 'usr_lead', name: 'Ada Lead' },
    leadEmail: 'ada@example.test',
    title: 'Q4 Security & Compliance Review',
    status: AuditStatus.IN_PROGRESS,
    party,
    objectives,
    partyDetails: {},
    objectiveDetails: {},
    opinion: null,
    opinionDecidedBy: null,
    scope: { inScope: ['Northwind core platform'], outOfScope: [] },
    authorization: { name: 'CTO', role: 'Chief Technology Officer', date: '2026-12-01' },
    methodology: null,
    toolsUsed: [],
    startedAt: '2026-12-02T09:00:00.000Z',
    publishedAt: null,
    closedAt: null,
    targets: [
      {
        id: 'tgt_01',
        name: 'Northwind Organization',
        type: TargetType.ORGANIZATION,
        environment: 'production',
      },
    ],
    templates: [
      {
        templateVersionId: 'tv_01',
        templateId: 'tpl_01',
        key: complianceTemplate.key,
        name: complianceTemplate.name,
        version: 1,
        sortOrder: 0,
        content: complianceTemplate,
      },
    ],
    frameworks: [
      {
        id: 'fw_iso',
        key: 'ISO27001-2022',
        name: 'ISO/IEC 27001:2022',
        kind: 'STANDARD',
        version: 1,
      },
    ],
    assignees: [{ id: 'usr_lead', name: 'Ada Lead', email: 'ada@example.test' }],
    itemCount: 1,
    findingCount: 0,
    actionCount: 0,
    createdAt: '2026-12-01T09:00:00.000Z',
  };
}

const sampleRequests: readonly EvidenceRequestResponse[] = [
  {
    id: 'evreq_01',
    orgId: 'org_01',
    auditId: 'aud_t56_01',
    title: 'Signed Information Security Policy (v2026)',
    description: 'Provide the latest board-approved ISMS policy PDF.',
    controlRefs: ['ISO27001-2022/A.5.1'],
    auditItemIds: ['item_gov_01'],
    requestedFromUserId: 'usr_resp_01',
    requestedFromUser: {
      id: 'usr_resp_01',
      name: 'Nora Responder',
      email: 'nora@northwind.example',
    },
    requestedFromName: 'GRC Team',
    dueDate: '2026-12-30T00:00:00.000Z',
    status: EvidenceRequestStatus.PROVIDED,
    evidence: [
      {
        id: 'ev_pub_01',
        fileName: 'isms-policy-signed.pdf',
        contentType: 'application/pdf',
        size: 18432,
        sha256: 'a'.repeat(64),
        internalOnly: false,
        uploadedBy: { id: 'usr_resp_01', name: 'Nora Responder' },
        createdAt: '2026-12-10T10:00:00.000Z',
      },
    ],
    createdAt: '2026-12-05T09:00:00.000Z',
  },
];

describe('Evidence requests & auditee responders SSR markup (Task 5.6 / FR-94, FR-97)', () => {
  it('gates the Evidence requests tab and responder controls strictly via ResolvedProfile.modules', () => {
    const complianceProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.COMPLIANCE,
    ]);
    const secondPartyTechProfile = resolveProfile(profilesConfig, AuditParty.SECOND_PARTY, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    const internalTechProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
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
      initialEvidence: [],
      initialActivity: [],
      initialEvidenceRequests: sampleRequests,
      initialResponders: [
        { userId: 'usr_resp_01', name: 'Nora Responder', email: 'nora@northwind.example' },
      ],
      initialPendingResponderInvitations: [],
      assignableMembers: [],
      actionOwnerMembers: [],
      slaDays: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180, INFO: 365 },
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

    const complianceHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit(AuditParty.INTERNAL, [AuditObjective.COMPLIANCE])}
        profile={complianceProfile}
      />,
    );
    expect(complianceHtml).toContain('data-testid="workspace-tab-evidence-requests"');
    expect(complianceHtml).toMatch(/Evidence requests(?:<!-- -->)? <span[^>]*>1<\/span>/);
    expect(complianceHtml).toContain('data-testid="audit-responders-summary"');

    const secondPartyHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit(AuditParty.SECOND_PARTY, [
          AuditObjective.VULNERABILITY_CONFIGURATION,
        ])}
        profile={secondPartyTechProfile}
      />,
    );
    expect(secondPartyHtml).not.toContain('data-testid="workspace-tab-evidence-requests"');
    expect(secondPartyHtml).toContain('data-testid="audit-responders-summary"');

    const internalTechHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={makeSampleAudit(AuditParty.INTERNAL, [AuditObjective.VULNERABILITY_CONFIGURATION])}
        profile={internalTechProfile}
      />,
    );
    expect(internalTechHtml).not.toContain('data-testid="workspace-tab-evidence-requests"');
    expect(internalTechHtml).not.toContain('data-testid="audit-responders-summary"');
  });

  it('renders EvidenceRequestsWorkspacePanel with status badges, attached files, review actions, and zero inline styles', () => {
    const html = renderToStaticMarkup(
      <EvidenceRequestsWorkspacePanel
        auditId="aud_t56_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        requests={sampleRequests}
        responders={[
          { userId: 'usr_resp_01', name: 'Nora Responder', email: 'nora@northwind.example' },
        ]}
        pendingInvitations={[
          {
            id: 'inv_resp_02',
            email: 'ops@northwind.example',
            status: 'pending',
            expiresAt: '2026-12-23T00:00:00.000Z',
            inviter: { id: 'usr_lead', name: 'Ada Lead', email: 'ada@example.test' },
          },
        ]}
        items={[]}
        availableControlRefs={['ISO27001-2022/A.5.1']}
        canManageEvidenceRequests={true}
        canManageResponders={true}
        onRequestsChange={() => undefined}
        onRespondersChange={() => undefined}
        onJumpToChecklistItem={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(html).toContain('Signed Information Security Policy (v2026)');
    expect(html).toContain('ISO27001-2022/A.5.1');
    expect(html).toContain('isms-policy-signed.pdf');
    expect(html).toContain('Accept evidence');
    expect(html).toContain('Reject');
    expect(html).toContain('ops@northwind.example');
    expect(html).toContain('data-testid="ev-req-assignee-select-evreq_01"');
    expect(html).not.toContain('style=');

    const revokedAddresseeHtml = renderToStaticMarkup(
      <EvidenceRequestsWorkspacePanel
        auditId="aud_t56_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        requests={sampleRequests}
        responders={[]}
        pendingInvitations={[]}
        items={[]}
        availableControlRefs={[]}
        canManageEvidenceRequests={true}
        canManageResponders={true}
        onRequestsChange={() => undefined}
        onRespondersChange={() => undefined}
        onJumpToChecklistItem={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );
    expect(revokedAddresseeHtml).toContain('Access revoked — hidden until re-addressed');
  });

  it('renders ResponderPortalOverviewClient and ResponderAuditDetailClient with shared findings and zero inline styles', () => {
    const summary = summarizeEvidenceRequests(sampleRequests, new Date('2026-12-15T00:00:00.000Z'));
    const overview: ResponderPortalOverviewResponse = {
      organizationName: 'Acme Audit Partners',
      responder: {
        id: 'usr_resp_01',
        name: 'Nora Responder',
        email: 'nora@northwind.example',
      },
      audits: [
        {
          auditId: 'aud_t56_01',
          title: 'Q4 Security & Compliance Review',
          status: AuditStatus.IN_PROGRESS,
          party: AuditParty.SECOND_PARTY,
          objectives: [AuditObjective.COMPLIANCE],
          auditee: { id: 'auditee_01', name: 'Northwind Cloud Ltd' },
          lead: { id: 'usr_lead', name: 'Ada Lead' },
          targets: [
            {
              id: 'tgt_01',
              name: 'Northwind Organization',
              type: TargetType.ORGANIZATION,
              environment: 'production',
            },
          ],
          evidenceRequestSummary: summary,
          sharedFindingsCount: 1,
          createdAt: '2026-12-01T09:00:00.000Z',
        },
      ],
    };

    const detail: ResponderPortalAuditDetailResponse = {
      organizationName: 'Acme Audit Partners',
      responder: overview.responder,
      audit: {
        id: 'aud_t56_01',
        title: 'Q4 Security & Compliance Review',
        status: AuditStatus.IN_PROGRESS,
        party: AuditParty.SECOND_PARTY,
        objectives: [AuditObjective.COMPLIANCE],
        auditee: { id: 'auditee_01', name: 'Northwind Cloud Ltd' },
        lead: { id: 'usr_lead', name: 'Ada Lead' },
        targets: overview.audits[0]!.targets,
        canUploadResponses: true,
      },
      summary,
      evidenceRequests: sampleRequests.map((r) => ({ ...r, auditItemIds: [] })),
      sharedFindings: [
        {
          id: 'find_shared_01',
          code: 'F-001',
          title: 'Missing annual policy review sign-off',
          description: 'The ISMS policy lacked documented annual review sign-off.',
          affectedAsset: 'Corporate ISMS',
          areaKey: 'governance',
          riskLevel: RiskLevel.MEDIUM,
          riskScore: 9,
          classification: 'MINOR_NONCONFORMITY',
          remediation: 'Record annual executive sign-off on the ISMS policy.',
          status: FindingStatus.OPEN,
          evidence: [
            {
              id: 'ev_find_pub_01',
              fileName: 'policy-review-excerpt.png',
              contentType: 'image/png',
              size: 1024,
              createdAt: '2026-12-08T10:00:00.000Z',
            },
          ],
          createdAt: '2026-12-08T09:00:00.000Z',
        },
      ],
    };

    const overviewHtml = renderToStaticMarkup(
      <ResponderPortalOverviewClient initialOverview={overview} />,
    );
    expect(overviewHtml).toContain('Welcome, Nora Responder');
    expect(overviewHtml).toContain('Q4 Security &amp; Compliance Review');
    expect(overviewHtml).toContain('1 shared findings');
    expect(overviewHtml).not.toContain('style=');

    const detailHtml = renderToStaticMarkup(<ResponderAuditDetailClient initialData={detail} />);
    expect(detailHtml).toContain('Signed Information Security Policy (v2026)');
    expect(detailHtml).toContain('Missing annual policy review sign-off');
    expect(detailHtml).toContain('Minor nonconformity');
    expect(detailHtml).toContain('policy-review-excerpt.png');
    expect(detailHtml).not.toContain('style=');
  });
});
