import { randomUUID } from 'node:crypto';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { createPrismaClient, type PrismaClientHandle } from '../src/client.js';

const databaseUrl = process.env.DATABASE_URL;
const isCI = Boolean(process.env.CI);

describe.skipIf(!isCI && !databaseUrl)('Prisma schema & migration integration (Task 2.1)', () => {
  let handle: PrismaClientHandle;

  beforeAll(() => {
    expect(databaseUrl, 'DATABASE_URL must be set in CI integration tests').toBeDefined();
    handle = createPrismaClient(databaseUrl);
  });

  afterAll(async () => {
    if (handle) {
      await handle.disconnect();
    }
  });

  it('applies migrations cleanly and creates all 35 SPEC §8 tables without failed migrations', async () => {
    const failedMigrations = await handle.pool.query<{ migration_name: string }>(
      `SELECT migration_name FROM "_prisma_migrations" WHERE finished_at IS NULL AND rolled_back_at IS NULL`,
    );
    expect(failedMigrations.rows).toEqual([]);

    const tablesResult = await handle.pool.query<{ tablename: string }>(
      `SELECT tablename FROM pg_tables WHERE schemaname = current_schema()`,
    );
    const tableNames = new Set(tablesResult.rows.map((r) => r.tablename));

    const expectedTables = [
      'Organization',
      'User',
      'Membership',
      'Auditee',
      'Target',
      'Template',
      'TemplateVersion',
      'Audit',
      'AuditTarget',
      'AuditTemplate',
      'AuditAssignee',
      'AuditResponder',
      'AuditItem',
      'Finding',
      'FindingItem',
      'Evidence',
      'Action',
      'ActionFinding',
      'ScheduledAudit',
      'ReportSnapshot',
      'ShareLink',
      'Framework',
      'FrameworkControl',
      'AuditFramework',
      'AuditControlStatus',
      'EvidenceRequest',
      'EvidenceRequestEvidence',
      'CorrectiveActionPlan',
      'AttackStep',
      'SocialEngineeringCampaign',
      'RetestItem',
      'Asset',
      'RiskEntry',
      'TimelineEntry',
      'Comment',
      'ActivityLog',
    ];

    for (const table of expectedTables) {
      expect(tableNames.has(table), `Expected migrated table "${table}" to exist`).toBe(true);
    }
  });

  it('cascades Audit deletion to items/findings/actions/comments, restricts used TemplateVersion deletion, and joins Action ownerUser names', async () => {
    const suffix = randomUUID();
    const { prisma } = handle;

    const org = await prisma.organization.create({
      data: {
        name: `Test Org ${suffix}`,
        slug: `test-org-${suffix}`,
        settings: {
          slaDays: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180 },
          reauditMonths: 12,
          evidenceRetentionDays: null,
        },
      },
    });

    const lead = await prisma.user.create({
      data: {
        email: `lead-${suffix}@example.test`,
        name: 'Sofia Bernard',
        mfaEnabled: true,
      },
    });

    try {
      await prisma.membership.create({
        data: {
          orgId: org.id,
          userId: lead.id,
          role: 'LEAD_AUDITOR',
        },
      });

      const auditee = await prisma.auditee.create({
        data: {
          orgId: org.id,
          name: 'Acme Corp',
          isSelf: true,
        },
      });

      const target = await prisma.target.create({
        data: {
          orgId: org.id,
          auditeeId: auditee.id,
          name: 'Acme Portal',
          type: 'WEBSITE',
          identifiers: { urls: ['https://portal.acme.example'] },
          environment: 'production',
        },
      });

      const template = await prisma.template.create({
        data: {
          orgId: org.id,
          key: `tpl-${suffix}`,
          name: 'Test Security Template',
          versions: {
            create: {
              version: 1,
              content: { key: `tpl-${suffix}`, name: 'Test Security Template', version: 1 },
              locked: true,
            },
          },
        },
        include: { versions: true },
      });
      const templateVersion = template.versions[0]!;

      const audit = await prisma.audit.create({
        data: {
          orgId: org.id,
          auditeeId: auditee.id,
          title: 'Q2 Portal Security Audit',
          status: 'IN_PROGRESS',
          leadId: lead.id,
          party: 'INTERNAL',
          objectives: ['VULNERABILITY_CONFIGURATION'],
          partyDetails: { purpose: 'ROUTINE_CONTROL_CHECK', independenceNote: 'Independent.' },
          objectiveDetails: {},
          scope: { inScope: ['https://portal.acme.example'], outOfScope: [] },
          targets: {
            create: { targetId: target.id },
          },
          templates: {
            create: { templateVersionId: templateVersion.id, sortOrder: 0 },
          },
        },
      });

      // Restrict: deleting a TemplateVersion that is linked to an Audit must fail
      await expect(
        prisma.templateVersion.delete({ where: { id: templateVersion.id } }),
      ).rejects.toThrow();

      const item = await prisma.auditItem.create({
        data: {
          auditId: audit.id,
          templateKey: template.key,
          areaKey: 'AC',
          itemKey: 'AC-04',
          title: 'Object-level access control',
          guidance: { why: 'Prevent IDOR' },
          result: 'FAIL',
          testedById: lead.id,
          sortOrder: 0,
        },
      });

      const finding = await prisma.finding.create({
        data: {
          orgId: org.id,
          auditId: audit.id,
          code: 'F-001',
          title: 'Cross-account invoice IDOR',
          description: 'Missing org/customer filter on invoice endpoint.',
          areaKey: 'AC',
          likelihood: 4,
          impact: 4,
          riskScore: 16,
          riskLevel: 'HIGH',
          status: 'OPEN',
          findingItems: {
            create: { auditItemId: item.id },
          },
        },
      });

      const action = await prisma.action.create({
        data: {
          orgId: org.id,
          auditId: audit.id,
          title: 'Enforce customerId filter on invoice queries',
          ownerUserId: lead.id,
          dueDate: new Date('2026-05-15T00:00:00.000Z'),
          status: 'TODO',
          actionFindings: {
            create: { findingId: finding.id },
          },
        },
        include: {
          ownerUser: { select: { name: true } },
        },
      });
      expect(action.ownerUser?.name).toBe('Sofia Bernard');

      const comment = await prisma.comment.create({
        data: {
          orgId: org.id,
          auditId: audit.id,
          findingId: finding.id,
          authorId: lead.id,
          body: 'Reproduced on staging.',
        },
      });

      // Cascade: deleting the Audit deletes items, findings, actions, comments, and join rows
      await prisma.audit.delete({ where: { id: audit.id } });

      expect(await prisma.auditItem.findUnique({ where: { id: item.id } })).toBeNull();
      expect(await prisma.finding.findUnique({ where: { id: finding.id } })).toBeNull();
      expect(await prisma.action.findUnique({ where: { id: action.id } })).toBeNull();
      expect(await prisma.comment.findUnique({ where: { id: comment.id } })).toBeNull();

      // Once no Audit references TemplateVersion, deletion succeeds
      await prisma.templateVersion.delete({ where: { id: templateVersion.id } });
    } finally {
      await prisma.organization.deleteMany({ where: { id: org.id } });
      await prisma.user.deleteMany({ where: { id: lead.id } });
    }
  });
});
