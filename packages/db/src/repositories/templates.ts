import {
  FrameworkDefSchema,
  TemplateContentSchema,
  type FrameworkDef,
  type TemplateContent,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { type PrismaClient } from '../generated/prisma/client.js';
import {
  assertOrgExists,
  isPrismaErrorWithCode,
  requireId,
  requireOrgId,
  toInputJson,
} from './_guards.js';

function parseTemplateContentOrThrow(raw: unknown): TemplateContent {
  const parsed = TemplateContentSchema.safeParse(raw);
  if (!parsed.success) {
    throw new RepositoryValidationError(
      parsed.error.issues[0]?.message ?? 'Invalid template content',
    );
  }
  return parsed.data;
}

export function createTemplatesRepository(db: PrismaClient) {
  return {
    async list(orgId: string, filter?: { readonly includeSystem?: boolean }) {
      const cleanOrgId = requireOrgId(orgId);
      const includeSystem = filter?.includeSystem !== false;

      return db.template.findMany({
        where: includeSystem
          ? { OR: [{ orgId: null }, { orgId: cleanOrgId }] }
          : { orgId: cleanOrgId },
        include: {
          versions: {
            select: {
              id: true,
              version: true,
              locked: true,
              createdAt: true,
            },
            orderBy: { version: 'desc' },
          },
        },
        orderBy: [{ key: 'asc' }, { createdAt: 'asc' }],
      });
    },

    async getById(orgId: string, templateId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTemplateId = requireId(templateId, 'templateId');
      const template = await db.template.findFirst({
        where: {
          id: cleanTemplateId,
          OR: [{ orgId: null }, { orgId: cleanOrgId }],
        },
        include: {
          versions: {
            orderBy: { version: 'desc' },
          },
        },
      });
      if (!template) {
        throw new NotFoundError('Template not found');
      }
      return template;
    },

    async getVersion(orgId: string, templateId: string, versionNumber: number) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTemplateId = requireId(templateId, 'templateId');
      const versionRow = await db.templateVersion.findFirst({
        where: {
          templateId: cleanTemplateId,
          version: versionNumber,
          template: {
            OR: [{ orgId: null }, { orgId: cleanOrgId }],
          },
        },
        include: {
          template: true,
        },
      });
      if (!versionRow) {
        throw new NotFoundError('Template version not found');
      }
      return versionRow;
    },

    async createOrgTemplate(orgId: string, rawContent: TemplateContent) {
      const cleanOrgId = requireOrgId(orgId);
      const content = parseTemplateContentOrThrow(rawContent);

      try {
        return await db.$transaction(async (tx) => {
          await assertOrgExists(tx, cleanOrgId);

          return tx.template.create({
            data: {
              orgId: cleanOrgId,
              key: content.key,
              name: content.name,
              description: content.description ?? null,
              versions: {
                create: {
                  version: content.version,
                  content: toInputJson(content),
                  locked: false,
                },
              },
            },
            include: {
              versions: {
                orderBy: { version: 'desc' },
              },
            },
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError(`Template key "${content.key}" already exists in organization`);
        }
        throw err;
      }
    },

    async cloneToOrg(
      orgId: string,
      sourceTemplateId: string,
      overrides?: { readonly key?: string; readonly name?: string },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanSourceId = requireId(sourceTemplateId, 'sourceTemplateId');

      try {
        return await db.$transaction(async (tx) => {
          await assertOrgExists(tx, cleanOrgId);

          // Cross-tenant guard: source template MUST be system (`orgId: null`) or owned by `cleanOrgId`
          const source = await tx.template.findFirst({
            where: {
              id: cleanSourceId,
              OR: [{ orgId: null }, { orgId: cleanOrgId }],
            },
            include: {
              versions: {
                orderBy: { version: 'desc' },
                take: 1,
              },
            },
          });
          if (!source || source.versions.length === 0) {
            throw new NotFoundError('Source template not found');
          }

          const latestContent = parseTemplateContentOrThrow(source.versions[0]!.content);
          const clonedKey = (overrides?.key ?? `${source.key}-custom`).trim();
          const clonedName = (overrides?.name ?? `${source.name} (Copy)`).trim();
          const clonedContent = parseTemplateContentOrThrow({
            ...latestContent,
            key: clonedKey,
            name: clonedName,
            version: 1,
          });

          return tx.template.create({
            data: {
              orgId: cleanOrgId,
              key: clonedContent.key,
              name: clonedContent.name,
              description: clonedContent.description ?? null,
              versions: {
                create: {
                  version: 1,
                  content: toInputJson(clonedContent),
                  locked: false,
                },
              },
            },
            include: {
              versions: {
                orderBy: { version: 'desc' },
              },
            },
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError('Cloned template key already exists in organization');
        }
        throw err;
      }
    },

    async saveNewVersion(orgId: string, templateId: string, rawContent: TemplateContent) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanTemplateId = requireId(templateId, 'templateId');
      const validated = parseTemplateContentOrThrow(rawContent);

      return db.$transaction(async (tx) => {
        // Strictly org-owned templates only (system templates are immutable; another org's -> 404)
        const existing = await tx.template.findFirst({
          where: {
            id: cleanTemplateId,
            OR: [{ orgId: null }, { orgId: cleanOrgId }],
          },
          include: {
            versions: {
              orderBy: { version: 'desc' },
              take: 1,
            },
          },
        });
        if (!existing) {
          throw new NotFoundError('Template not found');
        }
        if (existing.orgId === null) {
          throw new ConflictError(
            'System templates cannot be modified directly; clone to org first',
          );
        }

        const nextVersion = (existing.versions[0]?.version ?? 0) + 1;
        const versionedContent = parseTemplateContentOrThrow({
          ...validated,
          key: existing.key,
          version: nextVersion,
        });

        await tx.template.update({
          where: { id: existing.id },
          data: {
            name: versionedContent.name,
            description: versionedContent.description ?? null,
          },
        });

        return tx.templateVersion.create({
          data: {
            templateId: existing.id,
            version: nextVersion,
            content: toInputJson(versionedContent),
            locked: false,
          },
        });
      });
    },

    async updateUnlockedVersion(
      orgId: string,
      templateVersionId: string,
      rawContent: TemplateContent,
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanVersionId = requireId(templateVersionId, 'templateVersionId');
      const validated = parseTemplateContentOrThrow(rawContent);

      return db.$transaction(async (tx) => {
        const versionRow = await tx.templateVersion.findFirst({
          where: {
            id: cleanVersionId,
            template: {
              OR: [{ orgId: null }, { orgId: cleanOrgId }],
            },
          },
          include: {
            template: true,
          },
        });
        if (!versionRow) {
          throw new NotFoundError('Template version not found');
        }
        if (versionRow.template.orgId === null) {
          throw new ConflictError('System template versions cannot be edited');
        }
        if (versionRow.locked) {
          throw new ConflictError('Template version is locked because it is used by an audit');
        }

        const aligned = parseTemplateContentOrThrow({
          ...validated,
          key: versionRow.template.key,
          version: versionRow.version,
        });

        return tx.templateVersion.update({
          where: { id: versionRow.id },
          data: {
            content: toInputJson(aligned),
          },
        });
      });
    },

    async listFrameworks(orgId: string) {
      const cleanOrgId = requireOrgId(orgId);
      return db.framework.findMany({
        where: {
          OR: [{ orgId: null }, { orgId: cleanOrgId }],
        },
        include: {
          _count: {
            select: { controls: true },
          },
        },
        orderBy: [{ key: 'asc' }, { version: 'desc' }],
      });
    },

    async getFrameworkWithControls(orgId: string, frameworkId: string) {
      const cleanOrgId = requireOrgId(orgId);
      const cleanFrameworkId = requireId(frameworkId, 'frameworkId');
      const framework = await db.framework.findFirst({
        where: {
          id: cleanFrameworkId,
          OR: [{ orgId: null }, { orgId: cleanOrgId }],
        },
        include: {
          controls: {
            orderBy: { controlId: 'asc' },
          },
        },
      });
      if (!framework) {
        throw new NotFoundError('Framework not found');
      }
      return framework;
    },

    async importOrgFramework(orgId: string, rawFramework: FrameworkDef, version = 1) {
      const cleanOrgId = requireOrgId(orgId);
      const parsed = FrameworkDefSchema.safeParse(rawFramework);
      if (!parsed.success) {
        throw new RepositoryValidationError(
          parsed.error.issues[0]?.message ?? 'Invalid framework catalog',
        );
      }
      if (!Number.isInteger(version) || version < 1) {
        throw new RepositoryValidationError('Framework version must be a positive integer');
      }

      try {
        return await db.$transaction(async (tx) => {
          await assertOrgExists(tx, cleanOrgId);

          return tx.framework.create({
            data: {
              orgId: cleanOrgId,
              key: parsed.data.key,
              name: parsed.data.name,
              kind: parsed.data.kind,
              version,
              controls: {
                create: parsed.data.controls.map((c) => ({
                  controlId: c.id,
                  title: c.title,
                })),
              },
            },
            include: {
              controls: {
                orderBy: { controlId: 'asc' },
              },
            },
          });
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError(
            `Framework "${parsed.data.key}" version ${version} already exists in organization`,
          );
        }
        throw err;
      }
    },
  };
}

export type TemplatesRepository = ReturnType<typeof createTemplatesRepository>;
