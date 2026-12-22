import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import {
  type ActionOwnerMemberResponse,
  type AuditActionResponse,
  type AuditFindingResponse,
} from '@auditdeck/api-client';
import { DEFAULT_SLA_DAYS, draftActionsFromFindings, OrgSettingsSchema } from '@auditdeck/core';

import { ActionsWorkspacePanel } from '../src/components/audits/workspace/ActionsWorkspacePanel';

const BASE_NOW = new Date('2026-12-15T10:00:00.000Z');
const SETTINGS = OrgSettingsSchema.parse({});

const FIXTURE_FINDINGS: readonly AuditFindingResponse[] = [
  {
    id: 'f_crit',
    orgId: 'org_1',
    auditId: 'aud_1',
    code: 'F-001',
    title: 'Unauthenticated admin endpoint exposed',
    description: 'Admin user management endpoint accepts unauthenticated requests.',
    affectedAsset: 'https://app.example.test/admin',
    areaKey: 'AC',
    linkedItemIds: [],
    linkedItems: [],
    likelihood: 5,
    impact: 5,
    riskScore: 25,
    riskLevel: 'CRITICAL',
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
    remediation: 'Require authenticated session and enforce RBAC middleware.',
    references: [],
    status: 'OPEN',
    manuallyVerified: true,
    verifiedBy: { id: 'usr_lead', name: 'Claire Lead' },
    internalOnly: false,
    evidenceCount: 0,
    commentCount: 0,
    createdAt: BASE_NOW.toISOString(),
  },
  {
    id: 'f_high',
    orgId: 'org_1',
    auditId: 'aud_1',
    code: 'F-002',
    title: 'Missing HSTS header on portal',
    description: 'Portal omits Strict-Transport-Security.',
    affectedAsset: 'https://app.example.test',
    areaKey: 'SC',
    linkedItemIds: [],
    linkedItems: [],
    likelihood: 4,
    impact: 4,
    riskScore: 16,
    riskLevel: 'HIGH',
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
    remediation: 'Enforce HSTS with max-age=63072000; includeSubDomains; preload.',
    references: [],
    status: 'OPEN',
    manuallyVerified: true,
    verifiedBy: { id: 'usr_lead', name: 'Claire Lead' },
    internalOnly: false,
    evidenceCount: 0,
    commentCount: 0,
    createdAt: BASE_NOW.toISOString(),
  },
  {
    id: 'f_low',
    orgId: 'org_1',
    auditId: 'aud_1',
    code: 'F-003',
    title: 'Missing HSTS header on docs subdomain',
    description: 'Docs subdomain omits Strict-Transport-Security.',
    affectedAsset: 'https://docs.example.test',
    areaKey: 'SC',
    linkedItemIds: [],
    linkedItems: [],
    likelihood: 2,
    impact: 2,
    riskScore: 4,
    riskLevel: 'LOW',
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
    remediation: 'Enforce HSTS with max-age=63072000; includeSubDomains; preload.',
    references: [],
    status: 'IN_REMEDIATION',
    manuallyVerified: false,
    verifiedBy: null,
    internalOnly: false,
    evidenceCount: 0,
    commentCount: 0,
    createdAt: BASE_NOW.toISOString(),
  },
  {
    id: 'f_fixed',
    orgId: 'org_1',
    auditId: 'aud_1',
    code: 'F-004',
    title: 'Already fixed cookie flag',
    description: 'Patched during testing.',
    affectedAsset: null,
    areaKey: 'SM',
    linkedItemIds: [],
    linkedItems: [],
    likelihood: 3,
    impact: 3,
    riskScore: 9,
    riskLevel: 'MEDIUM',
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
    remediation: 'Set SameSite=Lax.',
    references: [],
    status: 'FIXED',
    manuallyVerified: false,
    verifiedBy: null,
    internalOnly: false,
    evidenceCount: 0,
    commentCount: 0,
    createdAt: BASE_NOW.toISOString(),
  },
];

const OWNER_MEMBERS: readonly ActionOwnerMemberResponse[] = [
  {
    userId: 'usr_lead',
    name: 'Claire Lead',
    email: 'claire@example.test',
    role: 'LEAD_AUDITOR',
  },
  {
    userId: 'usr_viewer',
    name: 'Client SecOps',
    email: 'client@example.test',
    role: 'VIEWER',
  },
];

describe('Task 6.1: ActionsWorkspacePanel component test (FR-50, FR-51 / PLAN 6.1 Verify)', () => {
  it('renders generated actions from fixture findings with inline editable controls for Lead/Owner and status-only controls for assigned Auditor', () => {
    const drafts = draftActionsFromFindings(FIXTURE_FINDINGS, SETTINGS, BASE_NOW);
    expect(drafts).toHaveLength(2);

    const actionsDto: readonly AuditActionResponse[] = drafts.map((draft, index) => {
      const linked = FIXTURE_FINDINGS.filter((f) => draft.linkedFindingIds.includes(f.id));
      const isFirst = index === 0;
      return {
        id: `act_${index + 1}`,
        orgId: 'org_1',
        auditId: 'aud_1',
        title: draft.title,
        description: draft.description,
        ownerUserId: isFirst ? 'usr_lead' : null,
        ownerUser: isFirst ? { id: 'usr_lead', name: 'Claire Lead' } : null,
        ownerExternal: isFirst
          ? null
          : { name: 'External Platform Team', email: 'platform@vendor.example' },
        ownerName: isFirst ? 'Claire Lead' : 'External Platform Team',
        dueDate: draft.dueDate.toISOString(),
        resources: isFirst ? 'Backend Engineering (2 days)' : 'Edge SRE (1 day)',
        status: isFirst ? 'IN_PROGRESS' : 'TODO',
        linkedFindingIds: [...draft.linkedFindingIds],
        linkedFindingCodes: linked.map((f) => f.code),
        linkedFindings: linked.map((f) => ({
          id: f.id,
          code: f.code,
          title: f.title,
          riskLevel: f.riskLevel,
          riskScore: f.riskScore,
          status: f.status,
        })),
        createdAt: BASE_NOW.toISOString(),
      };
    });

    // 1. Lead Auditor view: full inline editing inputs + Generate next steps + Add action + Delete
    const leadHtml = renderToStaticMarkup(
      <ActionsWorkspacePanel
        auditId="aud_1"
        auditStatus="IN_PROGRESS"
        actions={actionsDto}
        findings={FIXTURE_FINDINGS}
        ownerMembers={OWNER_MEMBERS}
        slaDays={DEFAULT_SLA_DAYS}
        canManageActions={true}
        canUpdateActionStatus={true}
        onActionsReplaced={() => undefined}
        onActionCreated={() => undefined}
        onActionUpdated={() => undefined}
        onActionDeleted={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(leadHtml).toContain('data-testid="generate-actions-btn"');
    expect(leadHtml).toContain('data-testid="toggle-add-action-btn"');
    expect(leadHtml).toContain('data-testid="actions-table"');
    expect(leadHtml).toContain('All 3 open findings covered');
    expect(leadHtml).toContain('Remediate F-001: Unauthenticated admin endpoint exposed');
    expect(leadHtml).toContain('Enforce HSTS with max-age=63072000; includeSubDomains; preload.');
    expect(leadHtml).toContain('data-testid="action-linked-finding-chip-act_2-F-002"');
    expect(leadHtml).toContain('data-testid="action-linked-finding-chip-act_2-F-003"');
    expect(leadHtml).toContain('2026-12-22'); // BASE_NOW + 7d Critical SLA
    expect(leadHtml).toContain('2027-01-14'); // BASE_NOW + 30d High SLA
    expect(leadHtml).toContain('External Platform Team');
    expect(leadHtml).toContain('data-testid="delete-action-btn-act_1"');

    // 2. Assigned Auditor view: status-only editing (no Generate / Add / Delete / Title inputs)
    const auditorHtml = renderToStaticMarkup(
      <ActionsWorkspacePanel
        auditId="aud_1"
        auditStatus="IN_PROGRESS"
        actions={actionsDto}
        findings={FIXTURE_FINDINGS}
        ownerMembers={[]}
        slaDays={DEFAULT_SLA_DAYS}
        canManageActions={false}
        canUpdateActionStatus={true}
        onActionsReplaced={() => undefined}
        onActionCreated={() => undefined}
        onActionUpdated={() => undefined}
        onActionDeleted={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(auditorHtml).not.toContain('data-testid="generate-actions-btn"');
    expect(auditorHtml).not.toContain('data-testid="toggle-add-action-btn"');
    expect(auditorHtml).not.toContain('data-testid="action-title-input-act_1"');
    expect(auditorHtml).not.toContain('data-testid="delete-action-btn-act_1"');
    expect(auditorHtml).toContain('data-testid="action-status-act_1"');
    expect(auditorHtml).toContain('data-testid="save-action-btn-act_1"');
  });
});
