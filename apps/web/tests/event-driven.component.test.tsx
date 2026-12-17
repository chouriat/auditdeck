import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import { AuditProfilesConfigSchema, buildDashboardSummary } from '@auditdeck/core';

import { EventTriggerWorkspacePanel } from '../src/components/audits/workspace/EventTriggerWorkspacePanel';
import { TimelineWorkspacePanel } from '../src/components/audits/workspace/TimelineWorkspacePanel';
import { DashboardOverviewClient } from '../src/components/dashboard/DashboardOverviewClient';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);

describe('Task 5.11 — Event-driven trigger, timeline, and dashboard shortcut components (FR-101)', () => {
  it('renders overdue deadline warning badge and missing root cause notice on EventTriggerWorkspacePanel', () => {
    const html = renderToStaticMarkup(
      <EventTriggerWorkspacePanel
        audit={{
          id: 'audit-1',
          orgId: 'org-1',
          auditeeId: 'auditee-1',
          title: 'Incident Review INC-441',
          status: 'IN_PROGRESS',
          party: 'INTERNAL',
          objectives: ['EVENT_DRIVEN'],
          partyDetails: {},
          objectiveDetails: {
            EVENT_DRIVEN: {
              trigger: 'SECURITY_INCIDENT',
              triggerDate: '2025-05-01',
              deadline: '2025-05-15',
              triggerReference: 'INC-441',
            },
          },
          auditee: { id: 'auditee-1', name: 'Acme Org', isSelf: true },
          targets: [],
          lead: { id: 'user-1', name: 'Lead Ada' },
          leadEmail: 'ada@example.test',
          assignees: [],
          templates: [],
          frameworks: [],
          scope: { inScope: ['Prod API'], outOfScope: [] },
          authorization: null,
          methodology: null,
          toolsUsed: [],
          opinion: null,
          followUpOrigin: null,
          itemCount: 5,
          findingCount: 0,
          actionCount: 0,
          startedAt: '2025-05-02T00:00:00.000Z',
          publishedAt: null,
          closedAt: null,
          createdAt: '2025-05-02T00:00:00.000Z',
        }}
        profile={{ publishGates: ['root_cause_recorded_for_incidents'] }}
        canUpdateAudit={true}
        onAuditEnvelopeUpdated={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(html).toContain('data-testid="trigger-deadline-status-badge"');
    expect(html).toContain('Overdue');
    expect(html).toContain('data-testid="trigger-overdue-warning"');
    expect(html).toContain('INC-441');
    expect(html).toContain('Root cause required before publishing');
  });

  it('renders chronological timeline entries with linked evidence and Dashboard Start event-driven audit shortcut', () => {
    const timelineHtml = renderToStaticMarkup(
      <TimelineWorkspacePanel
        auditId="audit-1"
        auditStatus="IN_PROGRESS"
        entries={[
          {
            id: 'tl-1',
            orgId: 'org-1',
            auditId: 'audit-1',
            at: '2026-12-01T08:15:00.000Z',
            description: 'Anomalous S3 GetObject spike observed',
            source: 'CloudTrail',
            evidenceIds: ['ev-1'],
            evidence: [
              {
                id: 'ev-1',
                fileName: 'cloudtrail-extract.txt',
                contentType: 'text/plain',
                size: 128,
                sha256: 'a'.repeat(64),
                internalOnly: false,
                createdAt: '2026-12-01T09:00:00.000Z',
              },
            ],
          },
        ]}
        evidenceList={[]}
        canManageTimeline={true}
        canUploadEvidence={true}
        onEntriesChange={() => undefined}
        onEvidenceCreated={() => undefined}
        onReturnToChecklist={() => undefined}
      />,
    );

    expect(timelineHtml).toContain('Anomalous S3 GetObject spike observed');
    expect(timelineHtml).toContain('CloudTrail');
    expect(timelineHtml).toContain('cloudtrail-extract.txt');

    const emptyDashboard = buildDashboardSummary({
      profilesConfig,
      audits: [],
      findings: [],
      actions: [],
      followUps: [],
      correctiveActionPlans: [],
    });

    const dashboardHtml = renderToStaticMarkup(
      <DashboardOverviewClient
        userName="Lead Ada"
        role="OWNER"
        canCreateAudit={true}
        canViewAuditees={true}
        canViewTemplates={true}
        canViewOrgSettings={true}
        initialDashboard={emptyDashboard}
      />,
    );

    expect(dashboardHtml).toContain('data-testid="dashboard-start-event-driven-btn"');
    expect(dashboardHtml).toContain('/audits/new?objective=EVENT_DRIVEN');
    expect(dashboardHtml).toContain('Start event-driven audit');
  });
});
