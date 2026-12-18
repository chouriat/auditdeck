import 'server-only';

import { listReportSnapshotsMissingPdf } from '@auditdeck/db';

import { getSecurityLogger } from '../activity-log';
import { ensureReportPdfGenerated } from './reports';

/** A snapshot that fails this many times is left alone until the worker restarts. */
export const REPORT_PDF_WORKER_MAX_ATTEMPTS = 5;
export const REPORT_PDF_WORKER_INTERVAL_MS = 5_000;
const SWEEP_BATCH_SIZE = 10;

export interface ReportPdfSweepResult {
  readonly rendered: number;
  readonly failed: number;
  readonly skipped: number;
}

const failedAttempts = new Map<string, number>();

export function resetReportPdfWorkerStateForTesting(): void {
  failedAttempts.clear();
}

/**
 * Renders, one at a time, every published report snapshot that has no PDF yet (PLAN 7.2). Used by
 * the PDF worker process (`REPORT_PDF_MODE=worker`) so a web tier that cannot run Chromium
 * (`REPORT_PDF_MODE=deferred`, e.g. Vercel) still gets its PDFs. Rendering reuses
 * `ensureReportPdfGenerated`, which keeps the JS-disabled, single-URL egress guard.
 */
export async function sweepPendingReportPdfs(options?: {
  /** Test scoping only: the production loop sweeps every org. */
  readonly onlyOrgId?: string;
}): Promise<ReportPdfSweepResult> {
  const pending = await listReportSnapshotsMissingPdf({
    limit: SWEEP_BATCH_SIZE,
    ...(options?.onlyOrgId !== undefined ? { onlyOrgId: options.onlyOrgId } : {}),
  });
  let rendered = 0;
  let failed = 0;
  let skipped = 0;

  for (const job of pending) {
    const attempts = failedAttempts.get(job.reportId) ?? 0;
    if (attempts >= REPORT_PDF_WORKER_MAX_ATTEMPTS) {
      skipped += 1;
      continue;
    }
    try {
      await ensureReportPdfGenerated(job);
      failedAttempts.delete(job.reportId);
      rendered += 1;
    } catch (err) {
      failed += 1;
      failedAttempts.set(job.reportId, attempts + 1);
      getSecurityLogger().warn('report.pdf_worker_render_failed', {
        reportId: job.reportId,
        attempt: attempts + 1,
        errorName: err instanceof Error ? err.name : 'UnknownError',
        errorMessage: err instanceof Error ? err.message : 'PDF rendering failed',
      });
    }
  }

  return { rendered, failed, skipped };
}

/**
 * Starts the sweep loop. Sweeps never overlap: the next one is scheduled when the previous one
 * finishes. The timer is unref'd so it never keeps a process alive on its own.
 */
export function startReportPdfWorker(intervalMs = REPORT_PDF_WORKER_INTERVAL_MS): {
  stop(): void;
} {
  let stopped = false;
  let timer: ReturnType<typeof setTimeout> | null = null;

  const schedule = (delay: number): void => {
    if (stopped) {
      return;
    }
    timer = setTimeout(() => {
      void sweepPendingReportPdfs()
        .catch((err: unknown) => {
          getSecurityLogger().error('report.pdf_worker_sweep_failed', {
            errorName: err instanceof Error ? err.name : 'UnknownError',
            errorMessage: err instanceof Error ? err.message : 'Sweep failed',
          });
        })
        .finally(() => {
          schedule(intervalMs);
        });
    }, delay);
    timer.unref();
  };

  schedule(0);

  return {
    stop() {
      stopped = true;
      if (timer !== null) {
        clearTimeout(timer);
      }
    },
  };
}
