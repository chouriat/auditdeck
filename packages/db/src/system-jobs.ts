import { SCAN_LIMITS } from '@auditdeck/core';

import { getSharedPrismaHandle } from './client.js';
import { Prisma } from './generated/prisma/client.js';
import { SCAN_ADVISORY_LOCK_KEY } from './repositories/scans.js';

export interface PendingReportPdfJob {
  readonly orgId: string;
  readonly reportId: string;
}

const MAX_PENDING_PDF_BATCH = 50;

/**
 * System-scope lookup for the report PDF worker (`REPORT_PDF_MODE=worker`, PLAN 7.2): published
 * snapshots that still have no PDF, oldest first, across every org. It only returns ids; the worker
 * then renders through the org-scoped `repos.reports` methods, so every read of report content
 * stays `orgId`-first (same pattern as `findShareLinkOrgScopeByTokenHash`).
 */
export async function listReportSnapshotsMissingPdf(options?: {
  readonly limit?: number;
  /** Restricts the sweep to one org (tests share one database across parallel files). */
  readonly onlyOrgId?: string;
}): Promise<readonly PendingReportPdfJob[]> {
  const take = Math.min(Math.max(1, Math.trunc(options?.limit ?? 10)), MAX_PENDING_PDF_BATCH);
  const { prisma } = getSharedPrismaHandle();
  const rows = await prisma.reportSnapshot.findMany({
    where: {
      pdfKey: null,
      ...(options?.onlyOrgId !== undefined ? { orgId: options.onlyOrgId } : {}),
    },
    select: { id: true, orgId: true },
    orderBy: [{ publishedAt: 'asc' }, { id: 'asc' }],
    take,
  });
  return rows.map((row) => ({ orgId: row.orgId, reportId: row.id }));
}

export interface ScanRunScope {
  readonly orgId: string;
  readonly scanRunId: string;
}

/**
 * System-scope lookup: runs whose scan server went silent, or that waited too long. Ids only; the
 * caller ends each one through the org-scoped `repos.scans.settleStale`.
 */
export async function listStaleScanRuns(now: Date): Promise<readonly ScanRunScope[]> {
  const { prisma } = getSharedPrismaHandle();
  const rows = await prisma.scanRun.findMany({
    where: {
      OR: [
        {
          status: 'RUNNING',
          heartbeatAt: { lt: new Date(now.getTime() - SCAN_LIMITS.serverGivesUpAfterMs) },
        },
        {
          status: 'QUEUED',
          queuedAt: { lt: new Date(now.getTime() - SCAN_LIMITS.queueTimeoutMs) },
        },
      ],
    },
    select: { id: true, orgId: true },
    take: 100,
  });
  return rows.map((row) => ({ orgId: row.orgId, scanRunId: row.id }));
}

/**
 * Gives the oldest queued run to the scan server and marks it `RUNNING`, unless one is running
 * already (one scan at a time on the whole server). Ids only, across every organization.
 */
export async function claimNextScanRun(options: {
  readonly leaseHash: string;
  readonly now: Date;
}): Promise<ScanRunScope | null> {
  const { prisma } = getSharedPrismaHandle();
  return prisma.$transaction(async (tx) => {
    await tx.$executeRaw(Prisma.sql`SELECT pg_advisory_xact_lock(${SCAN_ADVISORY_LOCK_KEY})`);
    if ((await tx.scanRun.count({ where: { status: 'RUNNING' } })) > 0) {
      return null;
    }
    const next = await tx.$queryRaw<Array<{ id: string; orgId: string }>>(Prisma.sql`
      SELECT "id", "orgId" FROM "ScanRun"
      WHERE "status" = 'QUEUED'
      ORDER BY "queuedAt" ASC, "id" ASC
      LIMIT 1
      FOR UPDATE SKIP LOCKED
    `);
    const run = next[0];
    if (!run) {
      return null;
    }
    await tx.scanRun.update({
      where: { id: run.id },
      data: {
        status: 'RUNNING',
        leaseHash: options.leaseHash,
        startedAt: options.now,
        heartbeatAt: options.now,
      },
    });
    return { orgId: run.orgId, scanRunId: run.id };
  });
}

/** The organization of a running scan, by id and lease. Null for a wrong, old or reused lease. */
export async function findScanRunScopeByLease(
  scanRunId: string,
  leaseHash: string,
): Promise<ScanRunScope | null> {
  const { prisma } = getSharedPrismaHandle();
  const run = await prisma.scanRun.findFirst({
    where: { id: scanRunId, leaseHash, status: 'RUNNING' },
    select: { id: true, orgId: true },
  });
  return run ? { orgId: run.orgId, scanRunId: run.id } : null;
}
