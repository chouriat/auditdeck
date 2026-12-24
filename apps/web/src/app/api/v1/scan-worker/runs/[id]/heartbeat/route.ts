import { SCAN_LEASE_HEADER, ScanHeartbeatInputSchema } from '@auditdeck/core';

import { formatApiErrorResponse } from '../../../../../../../server/errors';
import { handler } from '../../../../../../../server/handler';
import { readLimitedJson, requireScanWorker } from '../../../../../../../server/scan-worker';
import { recordScanHeartbeat, resolveScanLease } from '../../../../../../../server/services/scans';

type ScanRunRouteParams = { readonly id: string };

const MAX_HEARTBEAT_BYTES = 10_000;

/** FR-121: every 10 seconds the scan server asks whether it may go on. */
export const POST = handler<undefined, 'none', ScanRunRouteParams>(
  { auth: 'none' },
  async ({ request, params }) => {
    requireScanWorker(request);
    const leased = await resolveScanLease(params.id, request.headers.get(SCAN_LEASE_HEADER));
    const body = await readLimitedJson(request, MAX_HEARTBEAT_BYTES);
    const input = ScanHeartbeatInputSchema.safeParse(body.tooLarge ? null : body.value);
    if (!input.success) {
      return formatApiErrorResponse(input.error);
    }
    return recordScanHeartbeat(leased, input.data);
  },
);
