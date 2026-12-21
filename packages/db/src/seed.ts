import { OrgSettingsSchema } from '@auditdeck/core';

import { createPrismaClient } from './client.js';
import { DEFAULT_CONTENT_DIR, getAuditProfiles } from './content/audit-profiles-cache.js';
import { loadContentFromDir } from './content/load-content-files.js';
import { type PrismaClient } from './generated/prisma/client.js';
import { toInputJson } from './repositories/_guards.js';

export const DEMO_ORG_SLUG = 'demo-org';
export const DEMO_ORG_NAME = 'Acme Security Demo';
export const DEMO_OWNER_EMAIL = 'owner@example.test';
export const DEMO_OWNER_NAME = 'Demo Owner';
export const DEMO_SUPPLIER_NAME = 'Nimbus Cloud SAS';
export const DEMO_WEBSITE_TARGET_NAME = 'Demo Customer Portal';

// Transaction-scoped advisory lock key so concurrent seed runs serialize cleanly
const SEED_ADVISORY_LOCK_KEY = 7_819_201;

export interface SeedOptions {
  readonly contentDir?: string;
  readonly nodeEnv?: string;
  readonly includeDevDemo?: boolean;
  readonly prisma?: PrismaClient;
  readonly connectionString?: string;
}

export interface SeedSummary {
  readonly systemTemplatesSeeded: number;
  readonly systemTemplateVersionsSeeded: number;
  readonly systemFrameworksSeeded: number;
  readonly systemControlsSeeded: number;
  readonly devDemoSeeded: boolean;
  readonly demoOrgId: string | null;
}

/**
 * Idempotently seeds all system checklist templates (`content/templates/*.yaml`), the system
 * framework catalog (`content/frameworks.yaml`), and — in development mode only — a demo
 * organization (with its `isSelf` auditee), owner `owner@example.test`, a demo supplier auditee,
 * and a demo website target (SPEC FR-20, FR-92, FR-97 & PLAN 2.2).
 *
 * `content/audit-profiles.yaml` is validated via `loadContent` and cached in memory, never stored
 * in PostgreSQL (PLAN 2.2).
 */
export async function seedDatabase(options: SeedOptions = {}): Promise<SeedSummary> {
  const contentDir = options.contentDir ?? DEFAULT_CONTENT_DIR;

  // 1. Validate all YAML content files upfront (fails fast before any DB writes per FR-20)
  const loaded = loadContentFromDir(contentDir);
  getAuditProfiles(contentDir);

  // Fail closed: the demo org and owner are seeded only when NODE_ENV is explicitly
  // `development` (as in `.env.example`), never when it is unset on a real deployment.
  const shouldSeedDevDemo =
    options.includeDevDemo ?? (options.nodeEnv ?? process.env.NODE_ENV) === 'development';

  const ownedHandle =
    options.prisma === undefined ? createPrismaClient(options.connectionString) : null;
  const prisma = options.prisma ?? ownedHandle!.prisma;

  try {
    return await prisma.$transaction(async (tx) => {
      await tx.$executeRaw`SELECT pg_advisory_xact_lock(${SEED_ADVISORY_LOCK_KEY})`;

      let systemTemplatesSeeded = 0;
      let systemTemplateVersionsSeeded = 0;

      // 2. Upsert system templates (`orgId: null`) by `(key, version)`
      for (const tpl of loaded.templates) {
        const existingTemplate = await tx.template.findFirst({
          where: { orgId: null, key: tpl.key },
        });

        const template = existingTemplate
          ? await tx.template.update({
              where: { id: existingTemplate.id },
              data: {
                name: tpl.name,
                description: tpl.description ?? null,
              },
            })
          : await tx.template.create({
              data: {
                orgId: null,
                key: tpl.key,
                name: tpl.name,
                description: tpl.description ?? null,
              },
            });

        systemTemplatesSeeded += 1;

        const existingVersion = await tx.templateVersion.findUnique({
          where: {
            templateId_version: {
              templateId: template.id,
              version: tpl.version,
            },
          },
        });

        if (!existingVersion) {
          await tx.templateVersion.create({
            data: {
              templateId: template.id,
              version: tpl.version,
              content: toInputJson(tpl),
              locked: false,
            },
          });
        } else if (!existingVersion.locked) {
          await tx.templateVersion.update({
            where: { id: existingVersion.id },
            data: {
              content: toInputJson(tpl),
            },
          });
        }

        systemTemplateVersionsSeeded += 1;
      }

      // 3. Upsert system frameworks (`orgId: null`) & controls from `content/frameworks.yaml`
      let systemFrameworksSeeded = 0;
      let systemControlsSeeded = 0;
      const catalogVersion = loaded.frameworks.version;

      for (const fw of loaded.frameworks.frameworks) {
        const existingFramework = await tx.framework.findFirst({
          where: {
            orgId: null,
            key: fw.key,
            version: catalogVersion,
          },
        });

        const framework = existingFramework
          ? await tx.framework.update({
              where: { id: existingFramework.id },
              data: {
                name: fw.name,
                kind: fw.kind,
              },
            })
          : await tx.framework.create({
              data: {
                orgId: null,
                key: fw.key,
                name: fw.name,
                kind: fw.kind,
                version: catalogVersion,
              },
            });

        systemFrameworksSeeded += 1;

        // Large catalogs (hundreds of controls): insert missing rows in one statement and
        // update only titles that changed, so every server start stays fast.
        const existingControls = await tx.frameworkControl.findMany({
          where: { frameworkId: framework.id },
          select: { id: true, controlId: true, title: true },
        });
        const existingByControlId = new Map(existingControls.map((c) => [c.controlId, c]));

        await tx.frameworkControl.createMany({
          data: fw.controls
            .filter((ctrl) => !existingByControlId.has(ctrl.id))
            .map((ctrl) => ({
              frameworkId: framework.id,
              controlId: ctrl.id,
              title: ctrl.title,
            })),
        });
        for (const ctrl of fw.controls) {
          const existing = existingByControlId.get(ctrl.id);
          if (existing && existing.title !== ctrl.title) {
            await tx.frameworkControl.update({
              where: { id: existing.id },
              data: { title: ctrl.title },
            });
          }
        }
        systemControlsSeeded += fw.controls.length;
      }

      // 4. Dev-only demo tenant, owner, `isSelf` auditee, supplier auditee, and website target
      let demoOrgId: string | null = null;
      if (shouldSeedDevDemo) {
        const defaultSettings = OrgSettingsSchema.parse({});

        const demoOwner = await tx.user.upsert({
          where: { email: DEMO_OWNER_EMAIL },
          create: {
            email: DEMO_OWNER_EMAIL,
            name: DEMO_OWNER_NAME,
            mfaEnabled: false,
          },
          update: {
            name: DEMO_OWNER_NAME,
          },
        });

        const demoOrg = await tx.organization.upsert({
          where: { slug: DEMO_ORG_SLUG },
          create: {
            name: DEMO_ORG_NAME,
            slug: DEMO_ORG_SLUG,
            settings: toInputJson(defaultSettings),
          },
          update: {
            name: DEMO_ORG_NAME,
          },
        });
        demoOrgId = demoOrg.id;

        await tx.membership.upsert({
          where: {
            orgId_userId: {
              orgId: demoOrg.id,
              userId: demoOwner.id,
            },
          },
          create: {
            orgId: demoOrg.id,
            userId: demoOwner.id,
            role: 'OWNER',
          },
          update: {
            role: 'OWNER',
          },
        });

        const existingSelfAuditee = await tx.auditee.findFirst({
          where: {
            orgId: demoOrg.id,
            isSelf: true,
          },
        });
        const selfAuditee =
          existingSelfAuditee ??
          (await tx.auditee.create({
            data: {
              orgId: demoOrg.id,
              name: DEMO_ORG_NAME,
              isSelf: true,
            },
          }));

        const existingSupplierAuditee = await tx.auditee.findFirst({
          where: {
            orgId: demoOrg.id,
            isSelf: false,
            name: DEMO_SUPPLIER_NAME,
          },
        });
        if (!existingSupplierAuditee) {
          await tx.auditee.create({
            data: {
              orgId: demoOrg.id,
              name: DEMO_SUPPLIER_NAME,
              isSelf: false,
              contacts: toInputJson([
                {
                  name: 'Supplier Security Team',
                  email: 'security@nimbus.example.test',
                },
              ]),
            },
          });
        }

        const existingWebsiteTarget = await tx.target.findFirst({
          where: {
            orgId: demoOrg.id,
            auditeeId: selfAuditee.id,
            name: DEMO_WEBSITE_TARGET_NAME,
          },
        });
        if (!existingWebsiteTarget) {
          await tx.target.create({
            data: {
              orgId: demoOrg.id,
              auditeeId: selfAuditee.id,
              name: DEMO_WEBSITE_TARGET_NAME,
              type: 'WEBSITE',
              environment: 'production',
              identifiers: toInputJson({
                urls: ['https://portal.example.test'],
                domains: ['portal.example.test'],
              }),
            },
          });
        }
      }

      return {
        systemTemplatesSeeded,
        systemTemplateVersionsSeeded,
        systemFrameworksSeeded,
        systemControlsSeeded,
        devDemoSeeded: shouldSeedDevDemo,
        demoOrgId,
      };
    });
  } finally {
    if (ownedHandle) {
      await ownedHandle.disconnect();
    }
  }
}
