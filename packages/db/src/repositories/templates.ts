import {
  compareControlIds,
  FrameworkDefSchema,
  TemplateContentSchema,
  validateTemplateCrossReferences,
  type FrameworkDef,
  type TemplateContent,
  type ValidatedFrameworkImportEntry,
} from '@auditdeck/core';

import { ConflictError, NotFoundError, RepositoryValidationError } from '../errors.js';
import { type Prisma, type PrismaClient } from '../generated/prisma/client.js';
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
    const fields: Record<string, string> = {};
    for (const issue of parsed.error.issues) {
      const pathKey = issue.path.length > 0 ? issue.path.map(String).join('.') : '_root';
      if (!Object.hasOwn(fields, pathKey)) {
        fields[pathKey] = issue.message;
      }
    }
    throw new RepositoryValidationError(
      parsed.error.issues[0]?.message ?? 'Invalid template content',
      fields,
    );
  }
  return parsed.data;
}

function extractReferencedFrameworkKeys(content: TemplateContent): readonly string[] {
  const keys = new Set<string>();
  for (const area of content.areas) {
    for (const item of area.items) {
      for (const controlRef of item.controls ?? []) {
        const slashIdx = controlRef.indexOf('/');
        if (slashIdx > 0) {
          keys.add(controlRef.slice(0, slashIdx));
        }
      }
    }
  }
  return [...keys];
}

async function queryVisibleControlRefs(
  client: Prisma.TransactionClient | PrismaClient,
  cleanOrgId: string,
  frameworkKeys?: readonly string[],
): Promise<ReadonlySet<string>> {
  if (frameworkKeys !== undefined && frameworkKeys.length === 0) {
    return new Set<string>();
  }

  const rows = await client.frameworkControl.findMany({
    where: {
      framework: {
        OR: [{ orgId: null }, { orgId: cleanOrgId }],
        ...(frameworkKeys !== undefined ? { key: { in: [...frameworkKeys] } } : {}),
      },
    },
    select: {
      controlId: true,
      framework: {
        select: {
          key: true,
        },
      },
    },
  });

  const refs = new Set<string>();
  for (const row of rows) {
    refs.add(`${row.framework.key}/${row.controlId}`);
  }
  return refs;
}

async function queryVisibleItemKeyOwners(
  client: Prisma.TransactionClient | PrismaClient,
  cleanOrgId: string,
): Promise<ReadonlyMap<string, string>> {
  const templates = await client.template.findMany({
    where: {
      OR: [{ orgId: null }, { orgId: cleanOrgId }],
    },
    select: {
      key: true,
      versions: {
        orderBy: { version: 'desc' },
        take: 1,
        select: {
          content: true,
        },
      },
    },
    orderBy: [{ orgId: 'asc' }, { key: 'asc' }],
  });

  const owners = new Map<string, string>();
  for (const tpl of templates) {
    const latestRaw = tpl.versions[0]?.content;
    if (latestRaw === undefined) {
      continue;
    }
    const parsed = TemplateContentSchema.safeParse(latestRaw);
    if (!parsed.success) {
      continue;
    }
    for (const area of parsed.data.areas) {
      for (const item of area.items) {
        if (!owners.has(item.key)) {
          owners.set(item.key, tpl.key);
        }
      }
    }
  }
  return owners;
}

async function assertTemplateCrossChecksInTx(
  tx: Prisma.TransactionClient,
  cleanOrgId: string,
  content: TemplateContent,
  options?: { readonly enforceGlobalItemKeyUniqueness?: boolean },
): Promise<void> {
  const referencedFwKeys = extractReferencedFrameworkKeys(content);
  const validControlRefs =
    referencedFwKeys.length > 0
      ? await queryVisibleControlRefs(tx, cleanOrgId, referencedFwKeys)
      : undefined;

  const existingItemKeyOwners =
    options?.enforceGlobalItemKeyUniqueness === true
      ? await queryVisibleItemKeyOwners(tx, cleanOrgId)
      : undefined;

  if (validControlRefs === undefined && existingItemKeyOwners === undefined) {
    return;
  }

  const issues = validateTemplateCrossReferences(content, {
    ...(validControlRefs !== undefined ? { validControlRefs } : {}),
    ...(existingItemKeyOwners !== undefined ? { existingItemKeyOwners } : {}),
  });

  if (issues.length > 0) {
    const fields = Object.fromEntries(issues.map((issue) => [issue.path, issue.reason]));
    throw new RepositoryValidationError(issues[0]!.reason, fields);
  }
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

    async listWithLatestContent(orgId: string, filter?: { readonly includeSystem?: boolean }) {
      const cleanOrgId = requireOrgId(orgId);
      const includeSystem = filter?.includeSystem !== false;

      const templates = await db.template.findMany({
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

      const latestVersionIds = templates
        .map((tpl) => tpl.versions[0]?.id)
        .filter((id): id is string => typeof id === 'string');

      const latestVersionRows =
        latestVersionIds.length > 0
          ? await db.templateVersion.findMany({
              where: { id: { in: latestVersionIds } },
              select: { id: true, content: true },
            })
          : [];

      const contentByVersionId = new Map<string, TemplateContent>();
      for (const row of latestVersionRows) {
        const parsed = TemplateContentSchema.safeParse(row.content);
        if (parsed.success) {
          contentByVersionId.set(row.id, parsed.data);
        }
      }

      return templates.map((tpl) => {
        const latestVersionId = tpl.versions[0]?.id;
        return {
          ...tpl,
          latestContent:
            latestVersionId !== undefined
              ? (contentByVersionId.get(latestVersionId) ?? null)
              : null,
        };
      });
    },

    async listVisibleControlRefs(orgId: string): Promise<ReadonlySet<string>> {
      const cleanOrgId = requireOrgId(orgId);
      return queryVisibleControlRefs(db, cleanOrgId);
    },

    async listVisibleItemKeyOwners(orgId: string): Promise<ReadonlyMap<string, string>> {
      const cleanOrgId = requireOrgId(orgId);
      return queryVisibleItemKeyOwners(db, cleanOrgId);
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

    async createOrgTemplate(
      orgId: string,
      rawContent: TemplateContent,
      options?: { readonly enforceGlobalItemKeyUniqueness?: boolean },
    ) {
      const cleanOrgId = requireOrgId(orgId);
      const content = parseTemplateContentOrThrow(rawContent);

      try {
        return await db.$transaction(async (tx) => {
          await assertOrgExists(tx, cleanOrgId);

          const existingKeyOwner = await tx.template.findFirst({
            where: {
              key: content.key,
              OR: [{ orgId: null }, { orgId: cleanOrgId }],
            },
            select: {
              id: true,
              orgId: true,
            },
          });
          if (existingKeyOwner) {
            throw new ConflictError(
              existingKeyOwner.orgId === null
                ? `Template key "${content.key}" is reserved by a system template`
                : `Template key "${content.key}" already exists in organization`,
            );
          }

          await assertTemplateCrossChecksInTx(tx, cleanOrgId, content, options);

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

          const existingKeyOwner = await tx.template.findFirst({
            where: {
              key: clonedContent.key,
              OR: [{ orgId: null }, { orgId: cleanOrgId }],
            },
            select: {
              id: true,
              orgId: true,
            },
          });
          if (existingKeyOwner) {
            throw new ConflictError(
              existingKeyOwner.orgId === null
                ? `Template key "${clonedContent.key}" is reserved by a system template`
                : 'Cloned template key already exists in organization',
            );
          }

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

        await assertTemplateCrossChecksInTx(tx, cleanOrgId, versionedContent);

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
        // Acquire a row-level lock (`FOR UPDATE OF tv`) so a concurrent `audits.create` locking
        // this version cannot race with an in-place draft edit.
        const lockedRows = await tx.$queryRaw<
          Array<{
            id: string;
            templateId: string;
            version: number;
            locked: boolean;
            orgId: string | null;
            key: string;
          }>
        >`
          SELECT tv."id", tv."templateId", tv."version", tv."locked",
                 t."orgId", t."key"
          FROM "TemplateVersion" tv
          INNER JOIN "Template" t ON t."id" = tv."templateId"
          WHERE tv."id" = ${cleanVersionId}
            AND (t."orgId" IS NULL OR t."orgId" = ${cleanOrgId})
          FOR UPDATE OF tv
        `;
        const versionRow = lockedRows[0];
        if (!versionRow) {
          throw new NotFoundError('Template version not found');
        }
        if (versionRow.orgId === null) {
          throw new ConflictError('System template versions cannot be edited');
        }
        if (versionRow.locked) {
          throw new ConflictError('Template version is locked because it is used by an audit');
        }

        const aligned = parseTemplateContentOrThrow({
          ...validated,
          key: versionRow.key,
          version: versionRow.version,
        });

        await assertTemplateCrossChecksInTx(tx, cleanOrgId, aligned);

        const latestRow = await tx.templateVersion.findFirst({
          where: { templateId: versionRow.templateId },
          orderBy: { version: 'desc' },
          select: { version: true },
        });
        if (latestRow?.version === versionRow.version) {
          await tx.template.update({
            where: { id: versionRow.templateId },
            data: {
              name: aligned.name,
              description: aligned.description ?? null,
            },
          });
        }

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
      return {
        ...framework,
        controls: [...framework.controls].sort((a, b) =>
          compareControlIds(a.controlId, b.controlId),
        ),
      };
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

    async importOrgFrameworks(orgId: string, rawEntries: readonly ValidatedFrameworkImportEntry[]) {
      const cleanOrgId = requireOrgId(orgId);
      if (rawEntries.length === 0) {
        throw new RepositoryValidationError('At least one framework is required for import');
      }

      const validatedEntries = rawEntries.map((entry) => {
        const parsed = FrameworkDefSchema.safeParse({
          key: entry.key,
          name: entry.name,
          kind: entry.kind,
          version: entry.version,
          controls: [...entry.controls],
        });
        if (!parsed.success) {
          throw new RepositoryValidationError(
            parsed.error.issues[0]?.message ?? 'Invalid framework catalog',
          );
        }
        if (!Number.isInteger(entry.version) || entry.version < 1) {
          throw new RepositoryValidationError('Framework version must be a positive integer');
        }
        return {
          key: parsed.data.key,
          name: parsed.data.name,
          kind: parsed.data.kind,
          version: entry.version,
          controls: parsed.data.controls,
        };
      });

      const seenInBatch = new Set<string>();
      for (const entry of validatedEntries) {
        const compositeKey = `${entry.key}@${entry.version}`;
        if (seenInBatch.has(compositeKey)) {
          throw new RepositoryValidationError(
            `Duplicate framework "${entry.key}" version ${entry.version} in import payload`,
          );
        }
        seenInBatch.add(compositeKey);
      }

      try {
        return await db.$transaction(async (tx) => {
          await assertOrgExists(tx, cleanOrgId);

          for (const entry of validatedEntries) {
            const existing = await tx.framework.findFirst({
              where: {
                orgId: cleanOrgId,
                key: entry.key,
                version: entry.version,
              },
              select: { id: true },
            });
            if (existing) {
              throw new ConflictError(
                `Framework "${entry.key}" version ${entry.version} already exists in organization`,
              );
            }
          }

          const created = [];
          for (const entry of validatedEntries) {
            const fw = await tx.framework.create({
              data: {
                orgId: cleanOrgId,
                key: entry.key,
                name: entry.name,
                kind: entry.kind,
                version: entry.version,
                controls: {
                  create: entry.controls.map((c) => ({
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
            created.push(fw);
          }

          return created;
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          throw new ConflictError(
            'One or more imported frameworks already exist in this organization at the same version',
          );
        }
        throw err;
      }
    },
  };
}

export type TemplatesRepository = ReturnType<typeof createTemplatesRepository>;
