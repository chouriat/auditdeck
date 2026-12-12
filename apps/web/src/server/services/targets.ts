import 'server-only';

import { z } from 'zod';

import {
  ActivityAction,
  ActivityEntityType,
  ContactPersonSchema,
  normalizeTargetIdentifiersForType,
  TargetIdentifiersSchema,
  TargetTechStackSchema,
  type AuditeeInput,
  type AuditeeUpdateInput,
  type AuditParty,
  type AuditStatus,
  type ContactPerson,
  type Role,
  type TargetIdentifiers,
  type TargetInput,
  type TargetListQuery,
  type TargetTechStack,
  type TargetType,
  type TargetUpdateInput,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';

const ContactListParser = z.array(ContactPersonSchema);

export interface AuditeeDto {
  readonly id: string;
  readonly orgId: string;
  readonly name: string;
  readonly isSelf: boolean;
  readonly contacts: readonly ContactPerson[];
  readonly targetCount: number;
  readonly auditCount: number;
  readonly createdAt: string;
}

export interface TargetDto {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly name: string;
  readonly type: TargetType;
  readonly identifiers: TargetIdentifiers;
  readonly environment: string;
  readonly techStack: TargetTechStack | null;
  readonly ownerContact: ContactPerson | null;
  readonly createdAt: string;
}

export interface AuditeeAuditHistoryDto {
  readonly id: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly createdAt: string;
}

export interface AuditeeDetailDto {
  readonly auditee: AuditeeDto;
  readonly targets: readonly TargetDto[];
  readonly audits: readonly AuditeeAuditHistoryDto[];
}

function parseContactsOrEmpty(raw: unknown): readonly ContactPerson[] {
  const parsed = ContactListParser.safeParse(raw);
  return parsed.success ? parsed.data : [];
}

function parseTechStackOrNull(raw: unknown): TargetTechStack | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  const parsed = TargetTechStackSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function parseOwnerContactOrNull(raw: unknown): ContactPerson | null {
  if (raw === null || raw === undefined) {
    return null;
  }
  const parsed = ContactPersonSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

function toAuditeeDto(row: {
  readonly id: string;
  readonly orgId: string;
  readonly name: string;
  readonly isSelf: boolean;
  readonly contacts: unknown;
  readonly createdAt: Date;
  readonly _count?: {
    readonly targets: number;
    readonly audits: number;
  };
}): AuditeeDto {
  return {
    id: row.id,
    orgId: row.orgId,
    name: row.name,
    isSelf: row.isSelf,
    contacts: parseContactsOrEmpty(row.contacts),
    targetCount: row._count?.targets ?? 0,
    auditCount: row._count?.audits ?? 0,
    createdAt: row.createdAt.toISOString(),
  };
}

function toTargetDto(row: {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly name: string;
  readonly type: TargetType;
  readonly identifiers: unknown;
  readonly environment: string;
  readonly techStack: unknown;
  readonly ownerContact: unknown;
  readonly createdAt: Date;
}): TargetDto {
  const parsedIdentifiers = TargetIdentifiersSchema.safeParse(row.identifiers);
  const identifiers = normalizeTargetIdentifiersForType(
    row.type,
    parsedIdentifiers.success ? parsedIdentifiers.data : {},
  );

  return {
    id: row.id,
    orgId: row.orgId,
    auditeeId: row.auditeeId,
    auditee: {
      id: row.auditee.id,
      name: row.auditee.name,
      isSelf: row.auditee.isSelf,
    },
    name: row.name,
    type: row.type,
    identifiers,
    environment: row.environment,
    techStack: parseTechStackOrNull(row.techStack),
    ownerContact: parseOwnerContactOrNull(row.ownerContact),
    createdAt: row.createdAt.toISOString(),
  };
}

export async function listAuditeesForOrg(
  orgId: string,
): Promise<{ readonly auditees: readonly AuditeeDto[] }> {
  const rows = await getRepositories().targets.listAuditees(orgId);
  return {
    auditees: rows.map(toAuditeeDto),
  };
}

export async function getAuditeeDetailForOrg(
  orgId: string,
  auditeeId: string,
  actorRole: Role,
  actorUserId: string,
): Promise<AuditeeDetailDto> {
  const repos = getRepositories();
  const auditeeRow = await repos.targets.getAuditeeById(orgId, auditeeId);

  const [targetRows, auditRows] = await Promise.all([
    repos.targets.list(orgId, { auditeeId: auditeeRow.id }),
    repos.audits.list(orgId, {
      auditeeId: auditeeRow.id,
      ...(actorRole === 'AUDITOR' ? { assigneeUserId: actorUserId } : {}),
    }),
  ]);

  return {
    auditee: toAuditeeDto(auditeeRow),
    targets: targetRows.map(toTargetDto),
    audits: auditRows.map((audit) => ({
      id: audit.id,
      title: audit.title,
      status: audit.status,
      party: audit.party,
      createdAt: audit.createdAt.toISOString(),
    })),
  };
}

export async function getAuditeeDetailOrNullForOrg(
  orgId: string,
  auditeeId: string,
  actorRole: Role,
  actorUserId: string,
): Promise<AuditeeDetailDto | null> {
  try {
    return await getAuditeeDetailForOrg(orgId, auditeeId, actorRole, actorUserId);
  } catch (err) {
    if (err instanceof NotFoundError) {
      return null;
    }
    throw err;
  }
}

export async function createAuditeeForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly input: AuditeeInput;
}): Promise<{ readonly auditee: AuditeeDto }> {
  const repos = getRepositories();
  const created = await repos.targets.createAuditee(options.orgId, {
    name: options.input.name,
    isSelf: options.input.isSelf,
    ...(options.input.contacts !== undefined ? { contacts: options.input.contacts } : {}),
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.AUDITEE_CREATED,
    entityType: ActivityEntityType.AUDITEE,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      isSelf: created.isSelf,
    },
  });

  return {
    auditee: toAuditeeDto(created),
  };
}

export async function updateAuditeeForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly auditeeId: string;
  readonly input: AuditeeUpdateInput;
}): Promise<{ readonly auditee: AuditeeDto }> {
  const repos = getRepositories();
  const updated = await repos.targets.updateAuditee(options.orgId, options.auditeeId, {
    ...(options.input.name !== undefined ? { name: options.input.name } : {}),
    ...(options.input.contacts !== undefined ? { contacts: options.input.contacts } : {}),
  });
  const reloaded = await repos.targets.getAuditeeById(options.orgId, updated.id);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.AUDITEE_UPDATED,
    entityType: ActivityEntityType.AUDITEE,
    entityId: reloaded.id,
    clientIp: options.clientIp,
    meta: {
      updatedFields: Object.keys(options.input),
    },
  });

  return {
    auditee: toAuditeeDto(reloaded),
  };
}

export async function deleteAuditeeForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly auditeeId: string;
}): Promise<{ readonly deleted: true }> {
  await getRepositories().targets.deleteAuditee(options.orgId, options.auditeeId);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.AUDITEE_DELETED,
    entityType: ActivityEntityType.AUDITEE,
    entityId: options.auditeeId,
    clientIp: options.clientIp,
  });

  return { deleted: true };
}

export async function listTargetsForOrg(
  orgId: string,
  query?: TargetListQuery,
): Promise<{ readonly targets: readonly TargetDto[] }> {
  const rows = await getRepositories().targets.list(orgId, {
    ...(query?.auditeeId !== undefined ? { auditeeId: query.auditeeId } : {}),
    ...(query?.type !== undefined ? { type: query.type } : {}),
  });

  return {
    targets: rows.map(toTargetDto),
  };
}

export async function getTargetForOrg(
  orgId: string,
  targetId: string,
): Promise<{ readonly target: TargetDto }> {
  const row = await getRepositories().targets.getById(orgId, targetId);
  return {
    target: toTargetDto(row),
  };
}

export async function createTargetForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly input: TargetInput;
}): Promise<{ readonly target: TargetDto }> {
  const created = await getRepositories().targets.create(options.orgId, {
    auditeeId: options.input.auditeeId,
    name: options.input.name,
    type: options.input.type,
    identifiers: options.input.identifiers,
    environment: options.input.environment,
    ...(options.input.techStack !== undefined ? { techStack: options.input.techStack } : {}),
    ...(options.input.ownerContact !== undefined
      ? { ownerContact: options.input.ownerContact }
      : {}),
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TARGET_CREATED,
    entityType: ActivityEntityType.TARGET,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditeeId: created.auditeeId,
      type: created.type,
    },
  });

  return {
    target: toTargetDto(created),
  };
}

export async function updateTargetForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly targetId: string;
  readonly input: TargetUpdateInput;
}): Promise<{ readonly target: TargetDto }> {
  const updated = await getRepositories().targets.update(options.orgId, options.targetId, {
    ...(options.input.auditeeId !== undefined ? { auditeeId: options.input.auditeeId } : {}),
    ...(options.input.name !== undefined ? { name: options.input.name } : {}),
    ...(options.input.type !== undefined ? { type: options.input.type } : {}),
    ...(options.input.identifiers !== undefined ? { identifiers: options.input.identifiers } : {}),
    ...(options.input.environment !== undefined ? { environment: options.input.environment } : {}),
    ...(options.input.techStack !== undefined ? { techStack: options.input.techStack } : {}),
    ...(options.input.ownerContact !== undefined
      ? { ownerContact: options.input.ownerContact }
      : {}),
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TARGET_UPDATED,
    entityType: ActivityEntityType.TARGET,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditeeId: updated.auditeeId,
      type: updated.type,
      updatedFields: Object.keys(options.input),
    },
  });

  return {
    target: toTargetDto(updated),
  };
}

export async function deleteTargetForOrg(options: {
  readonly orgId: string;
  readonly actorId: string;
  readonly clientIp: string | null;
  readonly targetId: string;
}): Promise<{ readonly deleted: true }> {
  await getRepositories().targets.delete(options.orgId, options.targetId);

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.TARGET_DELETED,
    entityType: ActivityEntityType.TARGET,
    entityId: options.targetId,
    clientIp: options.clientIp,
  });

  return { deleted: true };
}
