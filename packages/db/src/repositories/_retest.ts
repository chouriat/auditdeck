import {
  ActivityAction,
  ActivityEntityType,
  isRetestSeedableFindingStatus,
  RetestSourceSnapshotSchema,
  retestResultStatus,
  type FindingStatus,
  type RetestOutcome,
  type RetestSourceSnapshot,
  type RiskLevel,
} from '@auditdeck/core';

import { Prisma } from '../generated/prisma/client.js';
import { requireId, requireOrgId, toInputJson, type DbClientOrTx } from './_guards.js';

export function parseRetestSourceSnapshot(raw: unknown): RetestSourceSnapshot {
  const parsed = RetestSourceSnapshotSchema.safeParse(raw);
  if (parsed.success) {
    return parsed.data;
  }

  const record =
    typeof raw === 'object' && raw !== null && !Array.isArray(raw)
      ? (raw as Record<string, unknown>)
      : {};
  const fallbackRiskLevel: RiskLevel =
    record['riskLevel'] === 'CRITICAL' ||
    record['riskLevel'] === 'HIGH' ||
    record['riskLevel'] === 'MEDIUM' ||
    record['riskLevel'] === 'LOW'
      ? record['riskLevel']
      : 'MEDIUM';

  return {
    code: typeof record['code'] === 'string' ? record['code'] : 'F-000',
    title: typeof record['title'] === 'string' ? record['title'] : 'Untitled finding',
    likelihood:
      typeof record['likelihood'] === 'number' &&
      Number.isInteger(record['likelihood']) &&
      record['likelihood'] >= 1 &&
      record['likelihood'] <= 5
        ? record['likelihood']
        : 3,
    impact:
      typeof record['impact'] === 'number' &&
      Number.isInteger(record['impact']) &&
      record['impact'] >= 1 &&
      record['impact'] <= 5
        ? record['impact']
        : 3,
    riskLevel: fallbackRiskLevel,
    cvssVector: typeof record['cvssVector'] === 'string' ? record['cvssVector'] : null,
    cvssScore:
      typeof record['cvssScore'] === 'number' && Number.isFinite(record['cvssScore'])
        ? record['cvssScore']
        : null,
    affectedAsset: typeof record['affectedAsset'] === 'string' ? record['affectedAsset'] : null,
    remediation: typeof record['remediation'] === 'string' ? record['remediation'] : null,
    sourceAuditTitle:
      typeof record['sourceAuditTitle'] === 'string' ? record['sourceAuditTitle'] : '',
  };
}

function buildSnapshotFromFinding(
  finding: {
    readonly code: string;
    readonly title: string;
    readonly likelihood: number;
    readonly impact: number;
    readonly riskLevel: RiskLevel;
    readonly cvssVector: string | null;
    readonly cvssScore: number | null;
    readonly affectedAsset: string | null;
    readonly remediation: string | null;
  },
  sourceAuditTitle: string,
): RetestSourceSnapshot {
  return {
    code: finding.code,
    title: finding.title,
    likelihood: finding.likelihood,
    impact: finding.impact,
    riskLevel: finding.riskLevel,
    cvssVector: finding.cvssVector,
    cvssScore: finding.cvssScore,
    affectedAsset: finding.affectedAsset,
    remediation: finding.remediation,
    sourceAuditTitle,
  };
}

/**
 * Seeds `RetestItem` rows on `createdAuditId` inside the same transaction that creates an audit
 * from a `ScheduledAudit` of kind `RETEST` (`FR-113` Rules 1 & 2):
 * 1. Direct findings of `sourceAuditId` that are `OPEN`, `IN_REMEDIATION`, or `FIXED` and not `internalOnly`.
 * 2. Second-round re-test items: `sourceAuditId`'s own `RetestItem` rows whose `outcome !== 'FIXED'`,
 *    preserving their original `sourceFindingId`, skipping deleted findings, deleted original audits,
 *    `internalOnly` findings, and findings currently `VERIFIED`, `ACCEPTED_RISK`, or `FALSE_POSITIVE`.
 */
export async function seedRetestItemsFromScheduleTx(
  tx: DbClientOrTx,
  args: {
    readonly orgId: string;
    readonly createdAuditId: string;
    readonly sourceAuditId: string | null;
  },
): Promise<void> {
  if (!args.sourceAuditId) {
    return;
  }
  const cleanOrgId = requireOrgId(args.orgId);
  const cleanCreatedAuditId = requireId(args.createdAuditId, 'createdAuditId');
  const cleanSourceAuditId = requireId(args.sourceAuditId, 'sourceAuditId');

  const sourceAudit = await tx.audit.findFirst({
    where: {
      id: cleanSourceAuditId,
      orgId: cleanOrgId,
      deletedAt: null,
    },
    select: {
      id: true,
      title: true,
    },
  });
  if (!sourceAudit) {
    return;
  }

  const [directFindings, priorRetestItems] = await Promise.all([
    tx.finding.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: sourceAudit.id,
        internalOnly: false,
        status: {
          in: ['OPEN', 'IN_REMEDIATION', 'FIXED'],
        },
      },
      orderBy: [{ code: 'asc' }, { id: 'asc' }],
    }),
    tx.retestItem.findMany({
      where: {
        orgId: cleanOrgId,
        auditId: sourceAudit.id,
        outcome: {
          not: 'FIXED',
        },
        sourceFindingId: {
          not: null,
        },
      },
      include: {
        sourceFinding: {
          include: {
            audit: {
              select: {
                id: true,
                title: true,
                deletedAt: true,
              },
            },
          },
        },
      },
      orderBy: [{ createdAt: 'asc' }, { id: 'asc' }],
    }),
  ]);

  const seenSourceFindingIds = new Set<string>();
  const candidates: Array<{
    readonly sourceFindingId: string;
    readonly snapshot: RetestSourceSnapshot;
  }> = [];

  for (const prior of priorRetestItems) {
    const originalFinding = prior.sourceFinding;
    if (!prior.sourceFindingId || !originalFinding) {
      continue;
    }
    if (originalFinding.orgId !== cleanOrgId || originalFinding.audit.deletedAt !== null) {
      continue;
    }
    if (originalFinding.internalOnly || !isRetestSeedableFindingStatus(originalFinding.status)) {
      continue;
    }
    if (seenSourceFindingIds.has(originalFinding.id)) {
      continue;
    }
    seenSourceFindingIds.add(originalFinding.id);
    candidates.push({
      sourceFindingId: originalFinding.id,
      snapshot: buildSnapshotFromFinding(originalFinding, originalFinding.audit.title),
    });
  }

  for (const finding of directFindings) {
    if (!isRetestSeedableFindingStatus(finding.status)) {
      continue;
    }
    if (seenSourceFindingIds.has(finding.id)) {
      continue;
    }
    seenSourceFindingIds.add(finding.id);
    candidates.push({
      sourceFindingId: finding.id,
      snapshot: buildSnapshotFromFinding(finding, sourceAudit.title),
    });
  }

  if (candidates.length === 0) {
    return;
  }

  candidates.sort((a, b) => {
    const codeCmp = a.snapshot.code.localeCompare(b.snapshot.code);
    if (codeCmp !== 0) {
      return codeCmp;
    }
    return a.sourceFindingId.localeCompare(b.sourceFindingId);
  });

  await tx.retestItem.createMany({
    data: candidates.map((entry) => ({
      orgId: cleanOrgId,
      auditId: cleanCreatedAuditId,
      sourceFindingId: entry.sourceFindingId,
      sourceSnapshot: toInputJson(entry.snapshot),
      outcome: 'PENDING',
    })),
  });
}

/**
 * Shared publish-time propagator called from BOTH `publishAuditSnapshot` (`reports.ts`) and
 * `transitionStatus` (`audits.ts`) inside the exact transaction that sets the re-test audit to
 * `PUBLISHED` (`FR-113` Rule 5):
 * - Only processes `RetestItem` rows where `appliedAt IS NULL`, locking them `FOR UPDATE`.
 * - Locks distinct source `Finding` rows strictly in ascending `id` order (`FOR UPDATE OF f`).
 * - Skips deleted findings, soft-deleted source audits, and findings now `ACCEPTED_RISK` or `FALSE_POSITIVE`.
 * - Updates changed `Finding.status` via `retestResultStatus(current, outcome)` and writes one
 *   `finding.retested` `ActivityLog` entry per changed finding (`oldStatus`, `newStatus`, `outcome`).
 * - Sets `appliedAt = now` on every processed `RetestItem` so republishing changes nothing.
 */
export async function applyRetestOutcomesOnPublishTx(
  tx: DbClientOrTx,
  args: {
    readonly orgId: string;
    readonly retestAuditId: string;
    readonly actorUserId: string | null | undefined;
    readonly now: Date;
  },
): Promise<void> {
  const cleanOrgId = requireOrgId(args.orgId);
  const cleanRetestAuditId = requireId(args.retestAuditId, 'retestAuditId');
  const cleanActorUserId =
    typeof args.actorUserId === 'string' && args.actorUserId.trim().length > 0
      ? args.actorUserId.trim()
      : null;

  const unappliedItems = await tx.$queryRaw<
    Array<{
      id: string;
      sourceFindingId: string | null;
      outcome: RetestOutcome;
    }>
  >(Prisma.sql`
    SELECT "id", "sourceFindingId", "outcome"
    FROM "RetestItem"
    WHERE "orgId" = ${cleanOrgId}
      AND "auditId" = ${cleanRetestAuditId}
      AND "appliedAt" IS NULL
    ORDER BY "id" ASC
    FOR UPDATE
  `);

  if (unappliedItems.length === 0) {
    return;
  }

  const sortedFindingIds = [
    ...new Set(
      unappliedItems
        .map((item) => item.sourceFindingId)
        .filter((val): val is string => typeof val === 'string' && val.length > 0),
    ),
  ].sort();

  const findingById = new Map<
    string,
    {
      readonly id: string;
      readonly auditId: string;
      readonly code: string;
      readonly status: FindingStatus;
      readonly sourceAuditDeletedAt: Date | null;
    }
  >();

  if (sortedFindingIds.length > 0) {
    const lockedFindings = await tx.$queryRaw<
      Array<{
        id: string;
        auditId: string;
        code: string;
        status: FindingStatus;
        sourceAuditDeletedAt: Date | null;
      }>
    >(Prisma.sql`
      SELECT
        f."id",
        f."auditId",
        f."code",
        f."status",
        a."deletedAt" AS "sourceAuditDeletedAt"
      FROM "Finding" f
      INNER JOIN "Audit" a ON a."id" = f."auditId"
      WHERE f."id" IN (${Prisma.join(sortedFindingIds)})
        AND f."orgId" = ${cleanOrgId}
        AND a."orgId" = ${cleanOrgId}
      ORDER BY f."id" ASC
      FOR UPDATE OF f
    `);

    for (const row of lockedFindings) {
      findingById.set(row.id, row);
    }
  }

  for (const item of unappliedItems) {
    if (!item.sourceFindingId) {
      continue;
    }
    const sourceFinding = findingById.get(item.sourceFindingId);
    if (!sourceFinding || sourceFinding.sourceAuditDeletedAt !== null) {
      continue;
    }

    const oldStatus = sourceFinding.status;
    const newStatus = retestResultStatus(oldStatus, item.outcome);
    if (newStatus === oldStatus) {
      continue;
    }

    await tx.finding.update({
      where: { id: sourceFinding.id },
      data: { status: newStatus },
    });

    await tx.activityLog.create({
      data: {
        orgId: cleanOrgId,
        actorId: cleanActorUserId,
        action: ActivityAction.FINDING_RETESTED,
        entityType: ActivityEntityType.FINDING,
        entityId: sourceFinding.id,
        meta: toInputJson({
          auditId: sourceFinding.auditId,
          retestAuditId: cleanRetestAuditId,
          retestItemId: item.id,
          code: sourceFinding.code,
          oldStatus,
          newStatus,
          outcome: item.outcome,
        }),
      },
    });
  }

  await tx.retestItem.updateMany({
    where: {
      orgId: cleanOrgId,
      id: { in: unappliedItems.map((item) => item.id) },
    },
    data: {
      appliedAt: args.now,
    },
  });
}
