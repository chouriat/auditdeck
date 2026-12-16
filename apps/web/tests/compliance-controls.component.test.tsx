import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import { type AuditDetailResponse } from '@auditdeck/api-client';
import {
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  computeAuditComplianceControls,
  resolveProfile,
  Role,
  TargetType,
  TemplateContentSchema,
} from '@auditdeck/core';

import { AuditWorkspaceClient } from '../src/components/audits/workspace/AuditWorkspaceClient';
import { ControlsWorkspacePanel } from '../src/components/audits/workspace/ControlsWorkspacePanel';
import { FrameworkCatalogPanel } from '../src/components/templates/FrameworkCatalogPanel';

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

function makeComplianceAudit(overrides?: Partial<AuditDetailResponse>): AuditDetailResponse {
  return {
    id: 'aud_comp_01',
    orgId: 'org_01',
    auditeeId: 'auditee_self_01',
    auditee: { id: 'auditee_self_01', name: 'Acme Security Org', isSelf: true },
    lead: { id: 'usr_lead', name: 'Ada Lead' },
    leadEmail: 'ada@example.test',
    title: 'Compliance Audit Report: ISO27001-2022, SOC2 for Acme Security Org',
    status: AuditStatus.IN_PROGRESS,
    party: AuditParty.INTERNAL,
    objectives: [AuditObjective.COMPLIANCE],
    partyDetails: {
      purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
      independenceNote: 'Internal GRC team independent of engineering operations.',
    },
    objectiveDetails: {
      COMPLIANCE: {
        frameworks: ['ISO27001-2022', 'SOC2'],
      },
    },
    opinion: null,
    opinionDecidedBy: null,
    scope: { inScope: ['Acme corporate ISMS'], outOfScope: [] },
    authorization: { name: 'CTO', role: 'Chief Technology Officer', date: '2026-12-01' },
    methodology: null,
    toolsUsed: [],
    startedAt: '2026-12-02T09:00:00.000Z',
    publishedAt: null,
    closedAt: null,
    targets: [
      {
        id: 'tgt_org_01',
        name: 'Acme Organization',
        type: TargetType.ORGANIZATION,
        environment: 'production',
      },
    ],
    templates: [
      {
        templateVersionId: 'tv_comp_01',
        templateId: 'tpl_comp_01',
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
      {
        id: 'fw_soc2',
        key: 'SOC2',
        name: 'SOC 2 Trust Services Criteria',
        kind: 'ATTESTATION',
        version: 1,
      },
    ],
    assignees: [{ id: 'usr_lead', name: 'Ada Lead', email: 'ada@example.test' }],
    itemCount: 2,
    findingCount: 0,
    actionCount: 0,
    createdAt: '2026-12-01T09:00:00.000Z',
    ...overrides,
  };
}

describe('Compliance control mapping & framework catalog SSR markup (Task 5.5 / FR-97)', () => {
  const computedSample = computeAuditComplianceControls(
    [
      {
        id: 'fw_iso',
        key: 'ISO27001-2022',
        name: 'ISO/IEC 27001:2022',
        kind: 'STANDARD',
        version: 1,
        controls: [
          { id: 'fc_a51', controlId: 'A.5.1', title: 'Information security policies' },
          { id: 'fc_a52', controlId: 'A.5.2', title: 'Security roles and responsibilities' },
          { id: 'fc_a899', controlId: 'A.8.99', title: 'Unmapped control' },
        ],
      },
      {
        id: 'fw_soc2',
        key: 'SOC2',
        name: 'SOC 2 Trust Services Criteria',
        kind: 'ATTESTATION',
        version: 1,
        controls: [
          { id: 'fc_cc53', controlId: 'CC5.3', title: 'Policies and procedures deployed' },
        ],
      },
    ],
    [
      {
        id: 'item_gov_01',
        itemKey: 'GOV-01',
        areaKey: 'GOV',
        templateKey: 'security-program-compliance',
        title: 'Information security policy approved and communicated',
        result: 'FAIL',
        controls: ['ISO27001-2022/A.5.1', 'SOC2/CC5.3'],
      },
      {
        id: 'item_gov_02',
        itemKey: 'GOV-02',
        areaKey: 'GOV',
        templateKey: 'security-program-compliance',
        title: 'Security roles and responsibilities assigned',
        result: 'PASS',
        controls: ['ISO27001-2022/A.5.2'],
      },
    ],
    [
      {
        id: 'cs_a51',
        frameworkControlId: 'fc_a51',
        overrideStatus: 'PARTIALLY_MET',
        overrideJustification: 'Draft policy approved; staff training rollout scheduled.',
        overriddenBy: { id: 'usr_lead', name: 'Ada Lead' },
      },
    ],
  );

  it('renders derived/effective statuses, coverage %, mapped items, and Lead-only override actions in ControlsWorkspacePanel', () => {
    const leadHtml = renderToStaticMarkup(
      <ControlsWorkspacePanel
        auditId="aud_comp_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        frameworks={computedSample.frameworks}
        overallCoverage={computedSample.overallCoverage}
        canOverrideControls={true}
        onOverrideSaved={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );

    expect(leadHtml).toContain('data-testid="workspace-module-panel-control_mapping"');
    expect(leadHtml).toContain('data-testid="controls-framework-tab-ISO27001-2022"');
    expect(leadHtml).toContain('data-testid="controls-framework-tab-SOC2"');
    expect(leadHtml).toContain('data-testid="control-row-ISO27001-2022/A.5.1"');
    expect(leadHtml).toContain('data-testid="control-mapped-item-ISO27001-2022/A.5.1-GOV-01"');
    expect(leadHtml).toContain('Draft policy approved; staff training rollout scheduled.');
    expect(leadHtml).toContain('Not covered by this audit');
    expect(leadHtml).toContain('data-testid="control-override-btn-ISO27001-2022/A.5.1"');

    const auditorHtml = renderToStaticMarkup(
      <ControlsWorkspacePanel
        auditId="aud_comp_01"
        auditStatus={AuditStatus.IN_PROGRESS}
        frameworks={computedSample.frameworks}
        overallCoverage={computedSample.overallCoverage}
        canOverrideControls={false}
        onOverrideSaved={() => {}}
        onReturnToChecklist={() => {}}
      />,
    );

    expect(auditorHtml).not.toContain('data-testid="control-override-btn-ISO27001-2022/A.5.1"');
    expect(auditorHtml).toContain('data-testid="controls-override-readonly-hint"');
  });

  it('shows the Controls tab only when the resolved profile includes control_mapping (PLAN 5B)', () => {
    const complianceProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.COMPLIANCE,
    ]);
    const vulnOnlyProfile = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    const audit = makeComplianceAudit();

    const baseProps = {
      audit,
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

    const complianceHtml = renderToStaticMarkup(
      <AuditWorkspaceClient {...baseProps} profile={complianceProfile} />,
    );
    expect(complianceHtml).toContain('data-testid="workspace-tab-controls"');
    expect(complianceHtml).toContain('data-testid="workspace-module-tab-control_mapping"');

    const vulnOnlyHtml = renderToStaticMarkup(
      <AuditWorkspaceClient
        {...baseProps}
        audit={{ ...audit, objectives: [AuditObjective.VULNERABILITY_CONFIGURATION] }}
        profile={vulnOnlyProfile}
      />,
    );
    expect(vulnOnlyHtml).not.toContain('data-testid="workspace-tab-controls"');
    expect(vulnOnlyHtml).not.toContain('data-testid="workspace-module-tab-control_mapping"');
  });

  it('renders FrameworkCatalogPanel with YAML import button gated by canImportFrameworks', () => {
    const sampleFrameworks = [
      {
        id: 'fw_iso',
        orgId: null,
        isSystem: true,
        key: 'ISO27001-2022',
        name: 'ISO/IEC 27001:2022',
        kind: 'STANDARD' as const,
        version: 1,
        controlCount: 33,
      },
      {
        id: 'fw_custom',
        orgId: 'org_01',
        isSystem: false,
        key: 'CUSTOM-2026',
        name: 'Custom Baseline 2026',
        kind: 'CUSTOM' as const,
        version: 1,
        controlCount: 4,
      },
    ];

    const leadHtml = renderToStaticMarkup(
      <FrameworkCatalogPanel initialFrameworks={sampleFrameworks} canImportFrameworks={true} />,
    );
    expect(leadHtml).toContain('data-testid="framework-catalog-section"');
    expect(leadHtml).toContain('data-testid="toggle-framework-import-btn"');
    expect(leadHtml).toContain('data-testid="framework-card-CUSTOM-2026"');

    const auditorHtml = renderToStaticMarkup(
      <FrameworkCatalogPanel initialFrameworks={sampleFrameworks} canImportFrameworks={false} />,
    );
    expect(auditorHtml).not.toContain('data-testid="toggle-framework-import-btn"');
  });
});
