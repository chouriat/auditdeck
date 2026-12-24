import { handler } from '../../../../../server/handler';
import { requireScanWorker } from '../../../../../server/scan-worker';
import { claimScanJob } from '../../../../../server/services/scans';

/** FR-121: the scan server asks for the next job. */
export const POST = handler({ auth: 'none' }, async ({ request }) => {
  requireScanWorker(request);
  return claimScanJob();
});
