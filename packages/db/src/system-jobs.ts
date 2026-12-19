import { getSharedPrismaHandle } from './client.js';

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
