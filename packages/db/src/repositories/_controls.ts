import {
  computeAuditComplianceControls,
  type ComplianceAuditItemSource,
  type ComplianceFrameworkSource,
  type ControlStatus,
} from '@auditdeck/core';

import { type PrismaClient } from '../generated/prisma/client.js';
import { isPrismaErrorWithCode } from './_guards.js';

type PrismaTxClient = Parameters<Parameters<PrismaClient['$transaction']>[0]>[0];
type PrismaClientOrTx = PrismaClient | PrismaTxClient;

export interface PersistedAuditControlStatusRecord {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly frameworkControlId: string;
  readonly derivedStatus: ControlStatus;
  readonly overrideStatus: ControlStatus | null;
  readonly overrideJustification: string | null;
  readonly overriddenById: string | null;
  readonly overriddenBy: {
    readonly id: string;
    readonly name: string;
  } | null;
}

export interface SyncedAuditControlsState {
  readonly frameworks: readonly ComplianceFrameworkSource[];
  readonly items: readonly ComplianceAuditItemSource[];
  readonly controlStatuses: readonly PersistedAuditControlStatusRecord[];
}

export function extractItemGuidanceControlRefs(guidance: unknown): readonly string[] {
  if (typeof guidance !== 'object' || guidance === null || Array.isArray(guidance)) {
    return [];
  }
  const controls = (guidance as Record<string, unknown>)['controls'];
  if (!Array.isArray(controls)) {
    return [];
  }
  return controls.filter((entry): entry is string => typeof entry === 'string' && entry.length > 0);
}

const CONTROL_STATUS_INCLUDE = {
  overriddenBy: {
    select: {
      id: true,
      name: true,
    },
  },
} as const;

/**
 * Recomputes `AuditControlStatus.derivedStatus` for every control across all attached
 * `AuditFramework` rows of `(cleanOrgId, auditId)` from the audit's live `AuditItem` results,
 * materializing missing `AuditControlStatus` rows (in deterministic `frameworkControlId ASC` order)
 * while preserving `overrideStatus`, `overrideJustification`, and `overriddenById` (SPEC §8 & FR-97).
 */
export async function syncAuditControlStatusesTx(
  tx: PrismaClientOrTx,
  cleanOrgId: string,
  auditId: string,
): Promise<SyncedAuditControlsState> {
  // Item writes hold the Audit row only `FOR SHARE`, so two of them can sync at once and the
  // last committer would write a status computed from its own, older snapshot. A per-audit
  // transaction-scoped advisory lock serializes syncs; under READ COMMITTED the reads below
  // then see every item write committed before the lock was granted (PR 47 review, PLAN 7.1).
  await tx.$executeRaw`SELECT pg_advisory_xact_lock(hashtextextended(${`audit-controls:${auditId}`}, 0))`;
  const [auditFrameworks, itemRows, existingStatuses] = await Promise.all([
    tx.auditFramework.findMany({
      where: {
        auditId,
        audit: {
          orgId: cleanOrgId,
          deletedAt: null,
        },
      },
      include: {
        framework: {
          include: {
            controls: {
              orderBy: { controlId: 'asc' },
            },
          },
        },
      },
      orderBy: [{ framework: { key: 'asc' } }, { frameworkId: 'asc' }],
    }),
    tx.auditItem.findMany({
      where: {
        auditId,
        audit: {
          orgId: cleanOrgId,
          deletedAt: null,
        },
      },
      select: {
        id: true,
        itemKey: true,
        areaKey: true,
        templateKey: true,
        title: true,
        result: true,
        guidance: true,
      },
      orderBy: [{ sortOrder: 'asc' }, { itemKey: 'asc' }],
    }),
    tx.auditControlStatus.findMany({
      where: {
        orgId: cleanOrgId,
        auditId,
      },
      include: CONTROL_STATUS_INCLUDE,
      orderBy: [{ frameworkControlId: 'asc' }],
    }),
  ]);

  const frameworks: ComplianceFrameworkSource[] = auditFrameworks.map((af) => ({
    id: af.framework.id,
    key: af.framework.key,
    name: af.framework.name,
    kind: af.framework.kind,
    version: af.framework.version,
    controls: af.framework.controls.map((c) => ({
      id: c.id,
      controlId: c.controlId,
      title: c.title,
    })),
  }));

  const items: ComplianceAuditItemSource[] = itemRows.map((item) => ({
    id: item.id,
    itemKey: item.itemKey,
    areaKey: item.areaKey,
    templateKey: item.templateKey,
    title: item.title,
    result: item.result,
    controls: extractItemGuidanceControlRefs(item.guidance),
  }));

  if (frameworks.length === 0) {
    if (existingStatuses.length > 0) {
      await tx.auditControlStatus.deleteMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
      });
    }
    return {
      frameworks: [],
      items,
      controlStatuses: [],
    };
  }

  const computed = computeAuditComplianceControls(frameworks, items);
  const inScopeControlIds = new Set<string>();
  const desiredDerivedByControlId = new Map<string, ControlStatus>();

  for (const fw of computed.frameworks) {
    for (const ctrl of fw.controls) {
      inScopeControlIds.add(ctrl.frameworkControlId);
      desiredDerivedByControlId.set(ctrl.frameworkControlId, ctrl.derivedStatus);
    }
  }

  const existingByControlId = new Map(
    existingStatuses.map((row) => [row.frameworkControlId, row] as const),
  );

  // Remove orphaned statuses if frameworks were detached while audit was editable
  const orphanedIds = existingStatuses
    .filter((row) => !inScopeControlIds.has(row.frameworkControlId))
    .map((row) => row.id);
  if (orphanedIds.length > 0) {
    await tx.auditControlStatus.deleteMany({
      where: {
        id: { in: orphanedIds },
        orgId: cleanOrgId,
        auditId,
      },
    });
  }

  // Upsert missing or changed derived statuses in canonical ascending frameworkControlId order
  let didMutate = orphanedIds.length > 0;
  const sortedControlIds = [...desiredDerivedByControlId.keys()].sort();
  for (const frameworkControlId of sortedControlIds) {
    const desiredDerived = desiredDerivedByControlId.get(frameworkControlId)!;
    const existing = existingByControlId.get(frameworkControlId);

    if (!existing) {
      didMutate = true;
      try {
        await tx.auditControlStatus.upsert({
          where: {
            auditId_frameworkControlId: {
              auditId,
              frameworkControlId,
            },
          },
          create: {
            orgId: cleanOrgId,
            auditId,
            frameworkControlId,
            derivedStatus: desiredDerived,
          },
          update: {
            derivedStatus: desiredDerived,
          },
        });
      } catch (err) {
        if (isPrismaErrorWithCode(err, 'P2002')) {
          await tx.auditControlStatus.update({
            where: {
              auditId_frameworkControlId: {
                auditId,
                frameworkControlId,
              },
            },
            data: {
              derivedStatus: desiredDerived,
            },
          });
        } else {
          throw err;
        }
      }
    } else if (existing.derivedStatus !== desiredDerived) {
      didMutate = true;
      await tx.auditControlStatus.update({
        where: {
          id: existing.id,
        },
        data: {
          derivedStatus: desiredDerived,
        },
      });
    }
  }

  const finalStatuses = didMutate
    ? await tx.auditControlStatus.findMany({
        where: {
          orgId: cleanOrgId,
          auditId,
        },
        include: CONTROL_STATUS_INCLUDE,
        orderBy: [{ frameworkControlId: 'asc' }],
      })
    : existingStatuses;

  return {
    frameworks,
    items,
    controlStatuses: finalStatuses,
  };
}
