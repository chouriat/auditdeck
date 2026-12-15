import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActionStatus,
  AuditObjective,
  AuditParty,
  AuditProfilesConfigSchema,
  AuditStatus,
  buildDashboardSummary,
  CapDecision,
  EventTrigger,
  FindingStatus,
  RiskLevel,
  ScheduledAuditKind,
  TargetType,
} from '@auditdeck/core';

import { DashboardOverviewClient } from '../src/components/dashboard/DashboardOverviewClient';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);

describe('DashboardOverviewClient SSR markup (Task 6.5 / FR-70, FR-103)', () => {
  it('renders KPI counts, party/objective filter counts, overdue deadlines, open CAPs awaiting decision, overdue actions, and upcoming follow-ups', () => {
    const referenceNow = new Date('2026-12-15T12:00:00.000Z');
    const summary = buildDashboardSummary(
      {
        profilesConfig,
        audits: [
          {
            id: 'aud_event',
            title: 'Incident Review: Token Leak',
            status: AuditStatus.IN_PROGRESS,
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            partyDetails: { independenceNote: 'IR Lead' },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: EventTrigger.DATA_BREACH,
                triggerDate: '2026-11-20',
                deadline: '2026-12-01',
              },
            },
            auditee: { id: 'auditee_self', name: 'Acme Corp', isSelf: true },
            lead: { id: 'usr_1', name: 'Elena Lead' },
            targets: [
              {
                id: 'tgt_1',
                name: 'Auth Service',
                type: TargetType.WEB_API,
                environment: 'production',
              },
            ],
            itemCount: 15,
            createdAt: '2026-11-21T09:00:00.000Z',
          },
          {
            id: 'aud_sp',
            title: 'Nimbus Supplier Security Review',
            status: AuditStatus.PUBLISHED,
            party: AuditParty.SECOND_PARTY,
            objectives: [AuditObjective.COMPLIANCE],
            partyDetails: { contractReference: 'MSA-99' },
            objectiveDetails: { COMPLIANCE: { frameworks: ['ISO27001-2022'] } },
            auditee: { id: 'auditee_sp', name: 'Nimbus SAS', isSelf: false },
            lead: { id: 'usr_1', name: 'Elena Lead' },
            targets: [
              {
                id: 'tgt_2',
                name: 'Nimbus Portal',
                type: TargetType.WEBSITE,
                environment: 'production',
              },
            ],
            itemCount: 30,
            createdAt: '2026-10-01T09:00:00.000Z',
          },
        ],
        findings: [
          {
            id: 'f_1',
            auditId: 'aud_sp',
            code: 'F-001',
            title: 'Missing S3 bucket encryption',
            riskLevel: RiskLevel.HIGH,
            riskScore: 16,
            status: FindingStatus.OPEN,
          },
        ],
        actions: [
          {
            id: 'act_1',
            auditId: 'aud_event',
            title: 'Revoke leaked refresh tokens',
            ownerName: 'Elena Lead',
            dueDate: '2026-12-10T00:00:00.000Z',
            status: ActionStatus.TODO,
          },
        ],
        followUps: [
          {
            id: 'fu_1',
            kind: ScheduledAuditKind.RETEST,
            dueDate: '2027-01-15T00:00:00.000Z',
            target: {
              id: 'tgt_2',
              auditeeId: 'auditee_sp',
              name: 'Nimbus Portal',
              type: TargetType.WEBSITE,
              environment: 'production',
            },
            targets: [
              {
                id: 'tgt_2',
                name: 'Nimbus Portal',
                type: TargetType.WEBSITE,
                environment: 'production',
              },
            ],
            sourceAudit: {
              id: 'aud_sp',
              title: 'Nimbus Supplier Security Review',
              status: AuditStatus.PUBLISHED,
              party: AuditParty.SECOND_PARTY,
              objectives: [AuditObjective.COMPLIANCE],
            },
            createdAuditId: null,
            isPending: true,
          },
        ],
        correctiveActionPlans: [
          {
            id: 'cap_1',
            findingId: 'f_1',
            auditId: 'aud_sp',
            findingCode: 'F-001',
            findingTitle: 'Missing S3 bucket encryption',
            findingRiskLevel: RiskLevel.HIGH,
            plannedAction: 'Enable SSE-KMS on production bucket',
            ownerName: 'Nimbus Security Lead',
            targetDate: '2027-01-05T00:00:00.000Z',
            decision: CapDecision.PENDING,
            createdAt: '2026-12-12T08:00:00.000Z',
          },
        ],
      },
      { now: referenceNow },
    );

    const html = renderToStaticMarkup(
      <DashboardOverviewClient
        userName="Elena Lead"
        role="LEAD_AUDITOR"
        canCreateAudit={true}
        canViewAuditees={true}
        canViewTemplates={true}
        canViewOrgSettings={true}
        initialDashboard={summary}
      />,
    );

    expect(html).toContain('Incident Review: Token Leak');
    expect(html).toContain('Overdue event-driven deadlines (1)');
    expect(html).toContain('Open corrective action plans awaiting decision (1)');
    expect(html).toContain('Enable SSE-KMS on production bucket');
    expect(html).toContain('Revoke leaked refresh tokens');
    expect(html).toContain('Upcoming follow-up audits (1)');
    expect(html).toContain('dashboard-upcoming-followups-count');
  });
});
