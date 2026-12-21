import { cpSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import {
  AuditObjective,
  AuditParty,
  buildReportModel,
  ContentValidationError,
  generateAuditItems,
  OrgSettingsSchema,
  resolveProfile,
  TargetType,
  type TemplateContent,
} from '@auditdeck/core';

import {
  ConflictError,
  DEFAULT_CONTENT_DIR,
  DEMO_ORG_SLUG,
  DEMO_OWNER_EMAIL,
  DEMO_SUPPLIER_NAME,
  DEMO_WEBSITE_TARGET_NAME,
  getAuditProfiles,
  NotFoundError,
  RepositoryValidationError,
} from '../src/index.js';
import { createRepositories, type Repositories } from '../src/repositories/index.js';
import { seedDatabase } from '../src/seed.js';
import {
  canRunDatabaseIntegrationTests,
  startIsolatedTestDatabase,
  type IsolatedTestDatabase,
} from './helpers/test-database.js';

const VALID_SHA256_A = 'a'.repeat(64);
const VALID_SHA256_B = 'b'.repeat(64);
const VALID_TOKEN_HASH_A = 'c'.repeat(64);
const VALID_TOKEN_HASH_B = 'd'.repeat(64);

describe.skipIf(!canRunDatabaseIntegrationTests())(
  'Task 2.2 — Idempotent seed, org-scoped repositories, and cross-org write prevention',
  () => {
    let testDb: IsolatedTestDatabase;
    let repos: Repositories;

    beforeAll(async () => {
      testDb = await startIsolatedTestDatabase();
      repos = createRepositories(testDb.handle.prisma);
    }, 60_000);

    afterAll(async () => {
      if (testDb) {
        await testDb.cleanup();
      }
    });

    it('validates content before touching the DB and seeds system templates & frameworks idempotently', async () => {
      // 1. Corrupt YAML fails fast with ContentValidationError before writing any rows
      const badDir = mkdtempSync(path.join(tmpdir(), 'auditdeck-bad-seed-'));
      try {
        cpSync(DEFAULT_CONTENT_DIR, badDir, { recursive: true });
        writeFileSync(path.join(badDir, 'frameworks.yaml'), 'version: 1\nframeworks: []\n', 'utf8');

        await expect(
          seedDatabase({
            contentDir: badDir,
            nodeEnv: 'production',
            prisma: testDb.handle.prisma,
          }),
        ).rejects.toThrow(ContentValidationError);

        expect(await testDb.handle.prisma.template.count()).toBe(0);
        expect(await testDb.handle.prisma.framework.count()).toBe(0);
      } finally {
        rmSync(badDir, { recursive: true, force: true });
      }

      // 2. First production seed: 11 system templates (1 version each), 7 frameworks (470 controls), 0 demo orgs
      const firstRun = await seedDatabase({
        nodeEnv: 'production',
        prisma: testDb.handle.prisma,
      });
      expect(firstRun).toEqual({
        systemTemplatesSeeded: 11,
        systemTemplateVersionsSeeded: 11,
        systemFrameworksSeeded: 7,
        systemControlsSeeded: 470,
        devDemoSeeded: false,
        demoOrgId: null,
      });

      expect(await testDb.handle.prisma.organization.count()).toBe(0);
      expect(await testDb.handle.prisma.template.count({ where: { orgId: null } })).toBe(11);
      expect(await testDb.handle.prisma.templateVersion.count()).toBe(11);
      expect(await testDb.handle.prisma.framework.count({ where: { orgId: null } })).toBe(7);
      expect(await testDb.handle.prisma.frameworkControl.count()).toBe(470);

      // Lock one system TemplateVersion and customize its description sentinel to verify FR-21 immutability
      const webTpl = await testDb.handle.prisma.template.findFirstOrThrow({
        where: { orgId: null, key: 'web-app-security-audit' },
        include: { versions: true },
      });
      const lockedVersion = webTpl.versions[0]!;
      const lockedContent = {
        ...(lockedVersion.content as Record<string, unknown>),
        description: 'LOCKED_SNAPSHOT_SENTINEL',
      };
      await testDb.handle.prisma.templateVersion.update({
        where: { id: lockedVersion.id },
        data: {
          locked: true,
          content: lockedContent,
        },
      });

      // 3. Second production seed: idempotent — still 11 templates, 11 versions, 7 frameworks, 470 controls
      const secondRun = await seedDatabase({
        nodeEnv: 'production',
        prisma: testDb.handle.prisma,
      });
      expect(secondRun.systemTemplateVersionsSeeded).toBe(11);
      expect(await testDb.handle.prisma.template.count({ where: { orgId: null } })).toBe(11);
      expect(await testDb.handle.prisma.templateVersion.count()).toBe(11);
      expect(await testDb.handle.prisma.framework.count({ where: { orgId: null } })).toBe(7);
      expect(await testDb.handle.prisma.frameworkControl.count()).toBe(470);

      // Locked version content was NOT overwritten
      const reloadedLocked = await testDb.handle.prisma.templateVersion.findUniqueOrThrow({
        where: { id: lockedVersion.id },
      });
      expect((reloadedLocked.content as { description?: string }).description).toBe(
        'LOCKED_SNAPSHOT_SENTINEL',
      );

      // Restore unlocked seed state for downstream tests
      await testDb.handle.prisma.templateVersion.update({
        where: { id: lockedVersion.id },
        data: { locked: false },
      });
      await seedDatabase({ nodeEnv: 'production', prisma: testDb.handle.prisma });

      // 3b. NODE_ENV unset (e.g. a misconfigured deployment) must NOT seed the demo tenant
      const savedNodeEnv = process.env.NODE_ENV;
      delete process.env.NODE_ENV;
      try {
        const unsetEnv = await seedDatabase({ prisma: testDb.handle.prisma });
        expect(unsetEnv.devDemoSeeded).toBe(false);
        expect(
          await testDb.handle.prisma.organization.count({ where: { slug: DEMO_ORG_SLUG } }),
        ).toBe(0);
      } finally {
        if (savedNodeEnv !== undefined) {
          process.env.NODE_ENV = savedNodeEnv;
        }
      }

      // 4. Dev seed run twice: creates exactly 1 demo org, 1 owner, 1 self auditee, 1 supplier auditee, 1 website target
      const devFirst = await seedDatabase({
        nodeEnv: 'development',
        prisma: testDb.handle.prisma,
      });
      const devSecond = await seedDatabase({
        nodeEnv: 'development',
        prisma: testDb.handle.prisma,
      });

      expect(devFirst.devDemoSeeded).toBe(true);
      expect(devFirst.demoOrgId).toBeTruthy();
      expect(devSecond.demoOrgId).toBe(devFirst.demoOrgId);

      const demoOrg = await testDb.handle.prisma.organization.findUniqueOrThrow({
        where: { slug: DEMO_ORG_SLUG },
      });
      const demoOwner = await testDb.handle.prisma.user.findUniqueOrThrow({
        where: { email: DEMO_OWNER_EMAIL },
      });
      const demoMembers = await repos.members.list(demoOrg.id);
      expect(demoMembers).toHaveLength(1);
      expect(demoMembers[0]?.user.id).toBe(demoOwner.id);
      expect(demoMembers[0]?.role).toBe('OWNER');

      const demoAuditees = await repos.targets.listAuditees(demoOrg.id);
      expect(demoAuditees).toHaveLength(2);
      expect(demoAuditees.filter((a) => a.isSelf)).toHaveLength(1);
      expect(demoAuditees.some((a) => !a.isSelf && a.name === DEMO_SUPPLIER_NAME)).toBe(true);

      const demoTargets = await repos.targets.list(demoOrg.id);
      expect(demoTargets).toHaveLength(1);
      expect(demoTargets[0]?.name).toBe(DEMO_WEBSITE_TARGET_NAME);
      expect(demoTargets[0]?.type).toBe('WEBSITE');
    });

    it('enforces strict tenant read isolation AND blocks cross-org write references across all 10 repositories', async () => {
      const { prisma } = testDb.handle;
      const defaultSettings = OrgSettingsSchema.parse({});

      // Provision two completely separate tenants: Org A and Org B
      const orgA = await prisma.organization.create({
        data: {
          name: 'Alpha Security Partners',
          slug: 'alpha-sec',
          settings: defaultSettings,
        },
      });
      const orgB = await prisma.organization.create({
        data: {
          name: 'Bravo Assurance Group',
          slug: 'bravo-sec',
          settings: defaultSettings,
        },
      });

      // ---- 1. `members` aggregate ----
      const memberA = await repos.members.addMember(orgA.id, {
        email: 'sofia@alpha.example.test',
        name: 'Sofia Bernard',
        role: 'OWNER',
      });
      const auditorA = await repos.members.addMember(orgA.id, {
        email: 'lucas@alpha.example.test',
        name: 'Lucas Meyer',
        role: 'AUDITOR',
      });
      const memberB = await repos.members.addMember(orgB.id, {
        email: 'claire@bravo.example.test',
        name: 'Claire Moreau',
        role: 'OWNER',
      });

      // Last-Owner protection in `members`
      await expect(repos.members.remove(orgA.id, memberA.id)).rejects.toThrow(ConflictError);
      await expect(repos.members.updateRole(orgA.id, memberA.id, 'AUDITOR')).rejects.toThrow(
        ConflictError,
      );

      // Read & write isolation on `members`
      expect((await repos.members.list(orgB.id)).map((m) => m.id)).toEqual([memberB.id]);
      await expect(repos.members.getById(orgB.id, memberA.id)).rejects.toThrow(NotFoundError);
      await expect(repos.members.updateRole(orgB.id, memberA.id, 'VIEWER')).rejects.toThrow(
        NotFoundError,
      );
      await expect(repos.members.remove(orgB.id, memberA.id)).rejects.toThrow(NotFoundError);

      // ---- 2. `targets` aggregate (Auditee, Target, Asset) ----
      const auditeeA = await repos.targets.createAuditee(orgA.id, {
        name: 'Alpha Self Org',
        isSelf: true,
      });
      const supplierA = await repos.targets.createAuditee(orgA.id, {
        name: 'Alpha Vendor Ltd',
        isSelf: false,
      });
      const auditeeB = await repos.targets.createAuditee(orgB.id, {
        name: 'Bravo Self Org',
        isSelf: true,
      });

      // Cannot delete `isSelf` auditee or create a second `isSelf` auditee
      await expect(repos.targets.deleteAuditee(orgA.id, auditeeA.id)).rejects.toThrow(
        ConflictError,
      );
      await expect(
        repos.targets.createAuditee(orgA.id, { name: 'Second Self', isSelf: true }),
      ).rejects.toThrow(ConflictError);

      const targetA = await repos.targets.create(orgA.id, {
        auditeeId: auditeeA.id,
        name: 'Alpha Portal',
        type: TargetType.WEBSITE,
        identifiers: { urls: ['https://alpha.example.test'] },
        environment: 'production',
      });
      const supplierTargetA = await repos.targets.create(orgA.id, {
        auditeeId: supplierA.id,
        name: 'Alpha Supplier API',
        type: TargetType.WEB_API,
        identifiers: { apiBaseUrls: ['https://api.supplier-a.example.test'] },
        environment: 'production',
      });
      const targetB = await repos.targets.create(orgB.id, {
        auditeeId: auditeeB.id,
        name: 'Bravo Portal',
        type: TargetType.WEBSITE,
        identifiers: { urls: ['https://bravo.example.test'] },
        environment: 'production',
      });

      const assetA = await repos.targets.createAsset(orgA.id, {
        auditeeId: auditeeA.id,
        name: 'Alpha Customer DB',
        type: 'Database',
        confidentiality: 5,
        integrity: 5,
        availability: 4,
      });

      // Read isolation on `targets`
      expect((await repos.targets.list(orgB.id)).map((t) => t.id)).toEqual([targetB.id]);
      expect((await repos.targets.listAuditees(orgB.id)).map((a) => a.id)).toEqual([auditeeB.id]);
      await expect(repos.targets.getById(orgB.id, targetA.id)).rejects.toThrow(NotFoundError);
      await expect(repos.targets.getAuditeeById(orgB.id, auditeeA.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(repos.targets.listAssets(orgB.id, auditeeA.id)).rejects.toThrow(NotFoundError);

      // Cross-org WRITE prevention on `targets` (Org B referencing Org A's auditee or asset)
      await expect(
        repos.targets.create(orgB.id, {
          auditeeId: auditeeA.id,
          name: 'Cross-Org Target Injection',
          type: TargetType.WEBSITE,
          identifiers: { urls: ['https://evil.example.test'] },
          environment: 'production',
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.targets.update(orgB.id, targetB.id, { auditeeId: auditeeA.id }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.targets.createAsset(orgB.id, {
          auditeeId: auditeeA.id,
          name: 'Cross-Org Asset Injection',
          type: 'DB',
          confidentiality: 3,
          integrity: 3,
          availability: 3,
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.targets.updateAsset(orgB.id, assetA.id, { name: 'Hijack' }),
      ).rejects.toThrow(NotFoundError);

      // ---- 3. `templates` aggregate (Template, TemplateVersion, Framework) ----
      const systemTemplates = await repos.templates.list(orgA.id);
      const sysWebTemplate = systemTemplates.find((t) => t.key === 'web-app-security-audit')!;
      expect(sysWebTemplate).toBeDefined();

      const clonedTemplateA = await repos.templates.cloneToOrg(orgA.id, sysWebTemplate.id, {
        key: 'alpha-web-checklist',
        name: 'Alpha Custom Web Checklist',
      });
      const clonedVersionA = clonedTemplateA.versions[0]!;

      const customFrameworkA = await repos.templates.importOrgFramework(orgA.id, {
        key: 'ALPHA-CTRL',
        name: 'Alpha Internal Control Baseline',
        kind: 'CUSTOM',
        controls: [{ id: 'AL-1', title: 'Mandatory hardware passkeys' }],
      });

      // Org B sees the 6 system templates, never Org A's cloned template or Org A's custom framework
      const orgBTemplates = await repos.templates.list(orgB.id);
      expect(orgBTemplates.some((t) => t.id === clonedTemplateA.id)).toBe(false);
      expect(
        (await repos.templates.listFrameworks(orgB.id)).some((f) => f.id === customFrameworkA.id),
      ).toBe(false);
      await expect(repos.templates.getById(orgB.id, clonedTemplateA.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(
        repos.templates.getFrameworkWithControls(orgB.id, customFrameworkA.id),
      ).rejects.toThrow(NotFoundError);

      // Cross-org WRITE prevention on `templates`
      await expect(repos.templates.cloneToOrg(orgB.id, clonedTemplateA.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(
        repos.templates.saveNewVersion(
          orgB.id,
          clonedTemplateA.id,
          clonedVersionA.content as unknown as TemplateContent,
        ),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.templates.updateUnlockedVersion(
          orgB.id,
          clonedVersionA.id,
          clonedVersionA.content as unknown as TemplateContent,
        ),
      ).rejects.toThrow(NotFoundError);

      // ---- 4. `audits` aggregate ----
      const sysWebFull = await repos.templates.getById(orgB.id, sysWebTemplate.id);
      const sysWebVersion = sysWebFull.versions[0]!;
      const generatedItemsA = generateAuditItems(
        [clonedVersionA.content as unknown as TemplateContent],
        [TargetType.WEBSITE],
      );
      const generatedItemsB = generateAuditItems(
        [sysWebVersion.content as unknown as TemplateContent],
        [TargetType.WEBSITE],
      );

      // Target belonging to a different auditee within the same org is rejected (422)
      await expect(
        repos.audits.create(orgA.id, {
          auditeeId: auditeeA.id,
          title: 'Mismatched Auditee Target Audit',
          leadId: memberA.user.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
          targetIds: [supplierTargetA.id],
          templateVersionIds: [clonedVersionA.id],
        }),
      ).rejects.toThrow(RepositoryValidationError);

      const auditA = await repos.audits.create(orgA.id, {
        auditeeId: auditeeA.id,
        title: 'Alpha Q2 Portal Audit',
        leadId: memberA.user.id,
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        partyDetails: {
          purpose: 'ROUTINE_CONTROL_CHECK',
          independenceNote: 'Independent security team.',
        },
        targetIds: [targetA.id],
        templateVersionIds: [clonedVersionA.id],
        assigneeIds: [auditorA.user.id],
        initialItems: generatedItemsA.slice(0, 5),
      });

      // Creating an audit locks the used TemplateVersion (FR-21); editing locked version -> 409 ConflictError
      await expect(
        repos.templates.updateUnlockedVersion(
          orgA.id,
          clonedVersionA.id,
          clonedVersionA.content as unknown as TemplateContent,
        ),
      ).rejects.toThrow(ConflictError);

      const auditB = await repos.audits.create(orgB.id, {
        auditeeId: auditeeB.id,
        title: 'Bravo Q2 Portal Audit',
        leadId: memberB.user.id,
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        targetIds: [targetB.id],
        templateVersionIds: [sysWebVersion.id],
        initialItems: generatedItemsB.slice(0, 3),
      });

      // Read isolation on `audits`
      expect((await repos.audits.list(orgB.id)).map((a) => a.id)).toEqual([auditB.id]);
      await expect(repos.audits.getById(orgB.id, auditA.id)).rejects.toThrow(NotFoundError);

      // Cross-org WRITE prevention on `audits` (auditeeId, leadId, targetIds, templateVersionIds, frameworkIds, assignees, responders, comments)
      await expect(
        repos.audits.create(orgB.id, {
          auditeeId: auditeeA.id,
          title: 'Cross-Org Auditee Injection',
          leadId: memberB.user.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
          targetIds: [targetB.id],
          templateVersionIds: [sysWebVersion.id],
        }),
      ).rejects.toThrow(NotFoundError);

      await expect(
        repos.audits.create(orgB.id, {
          auditeeId: auditeeB.id,
          title: 'Cross-Org Lead Injection',
          leadId: memberA.user.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
          targetIds: [targetB.id],
          templateVersionIds: [sysWebVersion.id],
        }),
      ).rejects.toThrow(NotFoundError);

      await expect(
        repos.audits.create(orgB.id, {
          auditeeId: auditeeB.id,
          title: 'Cross-Org Target Injection',
          leadId: memberB.user.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
          targetIds: [targetA.id],
          templateVersionIds: [sysWebVersion.id],
        }),
      ).rejects.toThrow(NotFoundError);

      await expect(
        repos.audits.create(orgB.id, {
          auditeeId: auditeeB.id,
          title: 'Cross-Org Template Injection',
          leadId: memberB.user.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
          targetIds: [targetB.id],
          templateVersionIds: [clonedVersionA.id],
        }),
      ).rejects.toThrow(NotFoundError);

      await expect(
        repos.audits.create(orgB.id, {
          auditeeId: auditeeB.id,
          title: 'Cross-Org Framework Injection',
          leadId: memberB.user.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.COMPLIANCE],
          targetIds: [targetB.id],
          templateVersionIds: [sysWebVersion.id],
          frameworkIds: [customFrameworkA.id],
        }),
      ).rejects.toThrow(NotFoundError);

      await expect(
        repos.audits.setAssignees(orgB.id, auditB.id, [auditorA.user.id]),
      ).rejects.toThrow(NotFoundError);
      await expect(repos.audits.addResponder(orgB.id, auditB.id, auditorA.user.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(repos.audits.update(orgB.id, auditA.id, { title: 'Hijack' })).rejects.toThrow(
        NotFoundError,
      );

      // ---- 5. `items` aggregate (`AuditItem` has NO `orgId` column per SPEC §8) ----
      const itemsA = await repos.items.listByAudit(orgA.id, auditA.id);
      const itemsB = await repos.items.listByAudit(orgB.id, auditB.id);
      expect(itemsA).toHaveLength(5);
      expect(itemsB).toHaveLength(3);

      const customItemA = await repos.items.createCustom(orgA.id, auditA.id, {
        templateKey: clonedTemplateA.key,
        areaKey: 'IG',
        title: 'Custom tenant check on Alpha Portal',
      });
      expect(customItemA.itemKey).toBe('CUST-01');

      const updatedItemA = await repos.items.updateResult(orgA.id, itemsA[0]!.id, {
        result: 'FAIL',
        notes: 'Failed check on Alpha.',
        testedById: auditorA.user.id,
      });
      expect(updatedItemA.result).toBe('FAIL');
      expect(updatedItemA.testedBy?.name).toBe('Lucas Meyer');

      // Read & cross-org WRITE prevention on `items`
      await expect(repos.items.listByAudit(orgB.id, auditA.id)).rejects.toThrow(NotFoundError);
      await expect(repos.items.getById(orgB.id, itemsA[0]!.id)).rejects.toThrow(NotFoundError);
      await expect(
        repos.items.createCustom(orgB.id, auditA.id, {
          areaKey: 'IG',
          title: 'Cross-Org Custom Item Injection',
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.items.updateResult(orgB.id, itemsA[0]!.id, { result: 'PASS' }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.items.updateResult(orgB.id, itemsB[0]!.id, {
          result: 'PASS',
          testedById: auditorA.user.id,
        }),
      ).rejects.toThrow(NotFoundError);

      // ---- 6. `findings` aggregate (riskScore/riskLevel always computed via @auditdeck/core) ----
      const rogueFindingInput = {
        title: 'Cross-account invoice IDOR',
        description: 'Missing orgId filter on /api/v1/invoices/:id.',
        areaKey: 'AC',
        likelihood: 4,
        impact: 4,
        linkedItemIds: [itemsA[0]!.id],
        remediation: 'Scope every invoice query by session orgId.',
        // Attempt to sneak a stale/fake riskLevel via untyped JS object; repo must ignore and compute HIGH (16)
        riskLevel: 'LOW',
        riskScore: 1,
      };
      const findingA = await repos.findings.create(orgA.id, auditA.id, rogueFindingInput);
      expect(findingA.code).toBe('F-001');
      expect(findingA.riskScore).toBe(16);
      expect(findingA.riskLevel).toBe('HIGH');
      expect(findingA.linkedItemKeys).toEqual([itemsA[0]!.itemKey]);

      const escalatedFindingA = await repos.findings.update(orgA.id, findingA.id, {
        likelihood: 5,
        impact: 4,
        manuallyVerified: true,
        verifiedById: memberA.user.id,
      });
      expect(escalatedFindingA.riskScore).toBe(20);
      expect(escalatedFindingA.riskLevel).toBe('CRITICAL');
      expect(escalatedFindingA.verifiedByName).toBe('Sofia Bernard');

      const findingB = await repos.findings.create(orgB.id, auditB.id, {
        title: 'Bravo Missing HSTS Header',
        description: 'Strict-Transport-Security missing.',
        areaKey: 'SC',
        likelihood: 2,
        impact: 3,
      });
      expect(findingB.riskScore).toBe(6);
      expect(findingB.riskLevel).toBe('MEDIUM');

      // Read & cross-org WRITE prevention on `findings`
      expect((await repos.findings.listByAudit(orgB.id, auditB.id)).map((f) => f.id)).toEqual([
        findingB.id,
      ]);
      await expect(repos.findings.listByAudit(orgB.id, auditA.id)).rejects.toThrow(NotFoundError);
      await expect(repos.findings.getById(orgB.id, findingA.id)).rejects.toThrow(NotFoundError);

      // Org B trying to create a Finding pointing at Org A's auditId -> 404 NotFoundError!
      await expect(
        repos.findings.create(orgB.id, auditA.id, {
          title: 'Cross-Org Finding on Org A Audit',
          description: 'Must be blocked before write.',
          areaKey: 'AC',
          likelihood: 3,
          impact: 3,
        }),
      ).rejects.toThrow(NotFoundError);

      // Org B trying to link Org A's AuditItem to Org B's Finding -> 404 NotFoundError!
      await expect(
        repos.findings.create(orgB.id, auditB.id, {
          title: 'Cross-Org Item Link Injection',
          description: 'Must be blocked before write.',
          areaKey: 'AC',
          likelihood: 3,
          impact: 3,
          linkedItemIds: [itemsA[0]!.id],
        }),
      ).rejects.toThrow(NotFoundError);

      await expect(
        repos.findings.update(orgB.id, findingB.id, { verifiedById: memberA.user.id }),
      ).rejects.toThrow(NotFoundError);

      // Verify zero cross-org findings were written on Org A's audit
      expect((await repos.findings.listByAudit(orgA.id, auditA.id)).map((f) => f.id)).toEqual([
        findingA.id,
      ]);

      // ---- 7. `actions` aggregate (always hydrates `ownerName`, never raw user IDs or emails in reports) ----
      const actionAInternalOwner = await repos.actions.create(orgA.id, auditA.id, {
        title: 'Enforce orgId on all invoice queries',
        linkedFindingIds: [findingA.id],
        ownerUserId: memberA.user.id,
        dueDate: new Date('2026-05-01T00:00:00.000Z'),
        resources: 'Backend Engineering (1 day)',
      });
      expect(actionAInternalOwner.ownerName).toBe('Sofia Bernard');
      expect(actionAInternalOwner.linkedFindingCodes).toEqual(['F-001']);

      const actionAExternalOwner = await repos.actions.create(orgA.id, auditA.id, {
        title: 'Notify partner integration team',
        ownerExternal: {
          name: 'External Partner Ops',
          email: 'ops@partner.example.test',
        },
        dueDate: new Date('2026-05-10T00:00:00.000Z'),
      });
      expect(actionAExternalOwner.ownerName).toBe('External Partner Ops');

      // Confirm round-trip into `buildReportModel` shows ONLY names ("Sofia Bernard", "External Partner Ops")
      const profiles = getAuditProfiles();
      const resolvedProfileA = resolveProfile(profiles, AuditParty.INTERNAL, [
        AuditObjective.VULNERABILITY_CONFIGURATION,
      ]);
      const reportModelA = buildReportModel(
        {
          id: auditA.id,
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
          auditee: { id: auditeeA.id, name: auditeeA.name, isSelf: true },
          targets: [
            {
              id: targetA.id,
              name: targetA.name,
              type: targetA.type,
              environment: targetA.environment,
            },
          ],
          templates: [clonedVersionA.content as unknown as TemplateContent],
        },
        resolvedProfileA,
        await repos.items.listByAudit(orgA.id, auditA.id),
        await repos.findings.listByAudit(orgA.id, auditA.id),
        await repos.actions.listByAudit(orgA.id, auditA.id),
        [],
        {},
        { id: orgA.id, name: orgA.name },
      );
      expect(reportModelA.nextSteps.actions.map((a) => a.owner)).toEqual([
        'Sofia Bernard',
        'External Partner Ops',
      ]);

      const actionB = await repos.actions.create(orgB.id, auditB.id, {
        title: 'Enable HSTS preload on Bravo',
        linkedFindingIds: [findingB.id],
        ownerUserId: memberB.user.id,
        dueDate: new Date('2026-05-15T00:00:00.000Z'),
      });

      // Read & cross-org WRITE prevention on `actions`
      expect((await repos.actions.listByAudit(orgB.id, auditB.id)).map((a) => a.id)).toEqual([
        actionB.id,
      ]);
      await expect(repos.actions.getById(orgB.id, actionAInternalOwner.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(
        repos.actions.create(orgB.id, auditA.id, {
          title: 'Cross-Org Action on Org A Audit',
          dueDate: new Date('2026-05-20T00:00:00.000Z'),
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.actions.create(orgB.id, auditB.id, {
          title: 'Cross-Org Owner Injection',
          ownerUserId: memberA.user.id,
          dueDate: new Date('2026-05-20T00:00:00.000Z'),
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.actions.create(orgB.id, auditB.id, {
          title: 'Cross-Org Finding Link Injection',
          linkedFindingIds: [findingA.id],
          dueDate: new Date('2026-05-20T00:00:00.000Z'),
        }),
      ).rejects.toThrow(NotFoundError);

      // ---- 8. `evidence` aggregate ----
      const publicEvidenceA = await repos.evidence.create(orgA.id, auditA.id, {
        auditItemId: itemsA[0]!.id,
        findingId: findingA.id,
        storageKey: `${orgA.id}/${auditA.id}/idor-proof.txt`,
        fileName: 'idor-proof.txt',
        contentType: 'text/plain',
        size: 1024,
        sha256: VALID_SHA256_A,
        internalOnly: false,
        uploadedById: auditorA.user.id,
      });
      await repos.evidence.create(orgA.id, auditA.id, {
        storageKey: `${orgA.id}/${auditA.id}/internal-notes.txt`,
        fileName: 'internal-notes.txt',
        contentType: 'text/plain',
        size: 512,
        sha256: VALID_SHA256_B,
        internalOnly: true,
        uploadedById: auditorA.user.id,
      });

      // Public filter (`includeInternal: false`) hides internalOnly evidence
      expect(
        (await repos.evidence.listByAudit(orgA.id, auditA.id, { includeInternal: false })).map(
          (e) => e.id,
        ),
      ).toEqual([publicEvidenceA.id]);

      // Read & cross-org WRITE prevention on `evidence`
      await expect(repos.evidence.listByAudit(orgB.id, auditA.id)).rejects.toThrow(NotFoundError);
      await expect(repos.evidence.getById(orgB.id, publicEvidenceA.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(
        repos.evidence.create(orgB.id, auditA.id, {
          storageKey: 'cross-org/ev.txt',
          fileName: 'ev.txt',
          contentType: 'text/plain',
          size: 128,
          sha256: VALID_SHA256_A,
          uploadedById: memberB.user.id,
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.evidence.create(orgB.id, auditB.id, {
          storageKey: 'cross-org/uploader.txt',
          fileName: 'uploader.txt',
          contentType: 'text/plain',
          size: 128,
          sha256: VALID_SHA256_A,
          uploadedById: auditorA.user.id,
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.evidence.create(orgB.id, auditB.id, {
          auditItemId: itemsA[0]!.id,
          storageKey: 'cross-org/item.txt',
          fileName: 'item.txt',
          contentType: 'text/plain',
          size: 128,
          sha256: VALID_SHA256_A,
          uploadedById: memberB.user.id,
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.evidence.create(orgB.id, auditB.id, {
          findingId: findingA.id,
          storageKey: 'cross-org/finding.txt',
          fileName: 'finding.txt',
          contentType: 'text/plain',
          size: 128,
          sha256: VALID_SHA256_A,
          uploadedById: memberB.user.id,
        }),
      ).rejects.toThrow(NotFoundError);

      // ---- 9. `reports` aggregate (`ReportSnapshot`, `ShareLink`, `ScheduledAudit`) ----
      const now = new Date('2026-04-15T12:00:00.000Z');
      const reportA1 = await repos.reports.createSnapshot(orgA.id, auditA.id, {
        data: reportModelA,
        markdown: `# ${reportModelA.heading}\n`,
        publishedById: memberA.user.id,
        publishedAt: now,
      });
      const reportA2 = await repos.reports.createSnapshot(orgA.id, auditA.id, {
        data: reportModelA,
        markdown: `# ${reportModelA.heading} (v2)\n`,
        publishedById: memberA.user.id,
        publishedAt: now,
      });
      expect(reportA1.version).toBe(1);
      expect(reportA2.version).toBe(2);

      const shareLinkA = await repos.reports.createShareLink(
        orgA.id,
        reportA2.id,
        {
          tokenHash: VALID_TOKEN_HASH_A,
          expiresAt: new Date('2026-05-01T12:00:00.000Z'),
        },
        now,
      );

      // Read & cross-org WRITE prevention on `reports`
      await expect(repos.reports.listByAudit(orgB.id, auditA.id)).rejects.toThrow(NotFoundError);
      await expect(repos.reports.getById(orgB.id, reportA2.id)).rejects.toThrow(NotFoundError);
      await expect(
        repos.reports.createSnapshot(orgB.id, auditA.id, {
          data: { schemaVersion: 1 },
          markdown: '# Cross-org snapshot',
          publishedById: memberB.user.id,
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.reports.createSnapshot(orgB.id, auditB.id, {
          data: { schemaVersion: 1 },
          markdown: '# Cross-org publisher',
          publishedById: memberA.user.id,
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.reports.createShareLink(
          orgB.id,
          reportA2.id,
          {
            tokenHash: VALID_TOKEN_HASH_B,
            expiresAt: new Date('2026-05-01T12:00:00.000Z'),
          },
          now,
        ),
      ).rejects.toThrow(NotFoundError);
      await expect(repos.reports.revokeShareLink(orgB.id, shareLinkA.id)).rejects.toThrow(
        NotFoundError,
      );
      await expect(
        repos.reports.createScheduledAudit(orgB.id, {
          targetId: targetA.id,
          kind: 'RETEST',
          dueDate: new Date('2026-05-22T00:00:00.000Z'),
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.reports.createScheduledAudit(orgB.id, {
          targetId: targetB.id,
          sourceAuditId: auditA.id,
          kind: 'RETEST',
          dueDate: new Date('2026-05-22T00:00:00.000Z'),
        }),
      ).rejects.toThrow(NotFoundError);

      // ---- 10. `activity` aggregate (append-only) & `comments` ----
      await repos.audits.createComment(orgA.id, auditA.id, {
        authorId: auditorA.user.id,
        findingId: findingA.id,
        body: 'Verified IDOR fix requirements with Portal team.',
      });
      await expect(
        repos.audits.createComment(orgB.id, auditA.id, {
          authorId: memberB.user.id,
          body: 'Cross-org audit comment injection',
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.audits.createComment(orgB.id, auditB.id, {
          authorId: auditorA.user.id,
          body: 'Cross-org author comment injection',
        }),
      ).rejects.toThrow(NotFoundError);
      await expect(
        repos.audits.createComment(orgB.id, auditB.id, {
          authorId: memberB.user.id,
          findingId: findingA.id,
          body: 'Cross-org finding comment injection',
        }),
      ).rejects.toThrow(NotFoundError);

      const logA = await repos.activity.record(orgA.id, {
        actorId: memberA.user.id,
        action: 'report.published',
        entityType: 'ReportSnapshot',
        entityId: reportA2.id,
        meta: { version: 2 },
      });
      await repos.activity.record(orgB.id, {
        actorId: memberB.user.id,
        action: 'audit.created',
        entityType: 'Audit',
        entityId: auditB.id,
      });

      // Append-only surface check + read & cross-org WRITE isolation on `activity`
      expect(Object.keys(repos.activity).sort()).toEqual(['list', 'record']);
      const orgBLogs = await repos.activity.list(orgB.id);
      expect(orgBLogs.some((entry) => entry.id === logA.id)).toBe(false);

      await expect(
        repos.activity.record(orgB.id, {
          actorId: memberA.user.id,
          action: 'cross.org.actor',
          entityType: 'Audit',
          entityId: auditB.id,
        }),
      ).rejects.toThrow(NotFoundError);
    });
  },
);
