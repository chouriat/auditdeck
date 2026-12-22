import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import { type AuditDetailResponse, type AuditFindingResponse } from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditOpinion,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  FindingClassification,
  FindingStatus,
  resolveProfile,
  RiskLevel,
  Role,
  TargetType,
  TemplateContentSchema,
} from '@auditdeck/core';

import { ExternalAuditOpinionWorkspacePanel } from '../src/components/audits/workspace/ExternalAuditOpinionWorkspacePanel';
import { FindingsWorkspacePanel } from '../src/components/audits/workspace/FindingsWorkspacePanel';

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

function makeSampleAudit(overrides?: Partial<AuditDetailResponse>): AuditDetailResponse {
  return {
    id: 'aud_ext_01',
    orgId: 'org_01',
    auditeeId: 'auditee_client_01',
    auditee: { id: 'auditee_client_01', name: 'Nimbus Cloud SAS', isSelf: false },
    lead: { id: 'usr_lead', name: 'Elena Lead' },
    leadEmail: 'elena@example.test',
    title: 'External Security Assessment for Nimbus Portal',
    status: AuditStatus.IN_REVIEW,
    party: AuditParty.EXTERNAL,
    objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
    partyDetails: {
      auditee: 'auditee_client_01',
      assessorFirm: 'Veritas Assurance LLP',
      accreditation: 'CPA_FIRM_AICPA',
      engagementType: 'SOC2_TYPE2',
      independenceDeclaration: 'Confirmed independent of Nimbus Cloud SAS.',
      periodUnderReview: { start: '2026-01-01', end: '2026-11-30' },
    },
    objectiveDetails: {},
    opinion: null,
    opinionDecidedBy: null,
    scope: { inScope: ['https://portal.nimbus.example'], outOfScope: [] },
    authorization: { name: 'Claire Moreau', role: 'CEO', date: '2026-12-01' },
    methodology: null,
    toolsUsed: [],
    startedAt: '2026-12-02T09:00:00.000Z',
    publishedAt: null,
    closedAt: null,
    targets: [
      {
        id: 'tgt_01',
        name: 'Nimbus Portal',
        type: TargetType.WEBSITE,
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
    assignees: [{ id: 'usr_lead', name: 'Elena Lead', email: 'elena@example.test' }],
    itemCount: 10,
    findingCount: 2,
    actionCount: 0,
    createdAt: '2026-12-01T09:00:00.000Z',
    ...overrides,
  };
}

function makeSampleFindings(): readonly AuditFindingResponse[] {
  return [
    {
      id: 'f_1',
      orgId: 'org_01',
      auditId: 'aud_ext_01',
      code: 'F-001',
      title: 'Missing HSTS preload directive',
      description: 'Strict-Transport-Security header lacks preload.',
      affectedAsset: 'https://portal.nimbus.example',
      areaKey: 'SC',
      linkedItemIds: [],
      linkedItems: [],
      likelihood: 2,
      impact: 3,
      riskScore: 6,
      riskLevel: RiskLevel.MEDIUM,
      cvssVector: null,
      cvssScore: null,
      cvssSeverity: null,
      cweId: null,
      affectedLocations: [],
      proofRequest: null,
      proofResponse: null,
      classification: FindingClassification.MINOR_NONCONFORMITY,
      sharedWithAuditee: false,
      stepsToReproduce: null,
      remediation: 'Enable HSTS with includeSubDomains; preload.',
      references: [],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
      verifiedBy: null,
      internalOnly: false,
      evidenceCount: 0,
      commentCount: 0,
      createdAt: '2026-12-03T10:00:00.000Z',
    },
    {
      id: 'f_2',
      orgId: 'org_01',
      auditId: 'aud_ext_01',
      code: 'F-002',
      title: 'Verbose server banner on API gateway',
      description: 'Server header discloses exact build number.',
      affectedAsset: null,
      areaKey: 'IG',
      linkedItemIds: [],
      linkedItems: [],
      likelihood: 2,
      impact: 2,
      riskScore: 4,
      riskLevel: RiskLevel.LOW,
      cvssVector: null,
      cvssScore: null,
      cvssSeverity: null,
      cweId: null,
      affectedLocations: [],
      proofRequest: null,
      proofResponse: null,
      classification: null,
      sharedWithAuditee: false,
      stepsToReproduce: null,
      remediation: 'Suppress version tokens.',
      references: [],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
      verifiedBy: null,
      internalOnly: false,
      evidenceCount: 0,
      commentCount: 0,
      createdAt: '2026-12-03T11:00:00.000Z',
    },
  ];
}

describe('External audit classification & opinion workspace components SSR markup (Task 5.4 / FR-95)', () => {
  const externalProfile = resolveProfile(profilesConfig, AuditParty.EXTERNAL, [
    AuditObjective.VULNERABILITY_CONFIGURATION,
  ]);
  const internalProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
    AuditObjective.VULNERABILITY_CONFIGURATION,
  ]);

  it('shows the conformity classification select and row badges only when findingScheme is CONFORMITY', () => {
    const audit = makeSampleAudit();
    const findings = makeSampleFindings();

    const conformityHtml = renderToStaticMarkup(
      <FindingsWorkspacePanel
        audit={audit}
        profile={externalProfile}
        items={[]}
        findings={findings}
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

    expect(conformityHtml).toContain('data-testid="finding-classification-select"');
    expect(conformityHtml).toContain('Major nonconformity (MAJOR_NONCONFORMITY)');
    expect(conformityHtml).toContain('data-testid="finding-row-classification-F-001"');
    expect(conformityHtml).toContain('data-testid="finding-row-unclassified-F-002"');

    const riskLevelHtml = renderToStaticMarkup(
      <FindingsWorkspacePanel
        audit={{ ...audit, party: AuditParty.INTERNAL }}
        profile={internalProfile}
        items={[]}
        findings={findings}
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

    expect(riskLevelHtml).not.toContain('data-testid="finding-classification-select"');
    expect(riskLevelHtml).not.toContain('data-testid="finding-row-classification-F-001"');
    expect(riskLevelHtml).not.toContain('data-testid="finding-row-unclassified-F-002"');
  });

  it('renders editable opinion & independence forms for Lead/Owner and read-only view for Auditor', () => {
    const audit = makeSampleAudit({
      opinion: {
        value: AuditOpinion.CONFORMS_WITH_EXCEPTIONS,
        statement: 'Conforms except for minor nonconformity F-001.',
        decidedById: 'usr_lead',
        decidedAt: '2026-12-10T14:00:00.000Z',
      },
      opinionDecidedBy: { id: 'usr_lead', name: 'Elena Lead' },
    });
    const findings = makeSampleFindings();

    const leadHtml = renderToStaticMarkup(
      <ExternalAuditOpinionWorkspacePanel
        audit={audit}
        profile={externalProfile}
        findings={findings}
        isEditableAudit={true}
        canRecordOpinion={true}
        canUpdateAudit={true}
        onAuditEnvelopeUpdated={() => {}}
        onOpenFinding={() => {}}
        onOpenAllFindings={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );

    expect(leadHtml).toContain('data-testid="workspace-opinion-panel"');
    expect(leadHtml).toContain('2026-01-01 → 2026-11-30');
    expect(leadHtml).toContain('data-testid="independence-declaration-form"');
    expect(leadHtml).toContain('data-testid="opinion-classify-finding-F-002"');
    expect(leadHtml).toContain('data-testid="audit-opinion-form"');
    expect(leadHtml).toContain('data-testid="opinion-recorded-summary"');
    expect(leadHtml).toContain('Conforms with exceptions (CONFORMS_WITH_EXCEPTIONS)');

    const auditorHtml = renderToStaticMarkup(
      <ExternalAuditOpinionWorkspacePanel
        audit={audit}
        profile={externalProfile}
        findings={findings}
        isEditableAudit={true}
        canRecordOpinion={false}
        canUpdateAudit={false}
        onAuditEnvelopeUpdated={() => {}}
        onOpenFinding={() => {}}
        onOpenAllFindings={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );

    expect(auditorHtml).not.toContain('data-testid="audit-opinion-form"');
    expect(auditorHtml).not.toContain('data-testid="independence-declaration-form"');
    expect(auditorHtml).toContain('data-testid="audit-opinion-readonly-note"');
    expect(auditorHtml).toContain('data-testid="independence-declaration-readonly"');
  });
});
