import { SCAN_LEASE_HEADER, SCAN_LIMITS, ScanResultInputSchema } from '@auditdeck/core';

import { formatApiErrorResponse } from '../../../../../../../server/errors';
import { handler } from '../../../../../../../server/handler';
import { readLimitedJson, requireScanWorker } from '../../../../../../../server/scan-worker';
import { recordScanResult, resolveScanLease } from '../../../../../../../server/services/scans';

type ScanRunRouteParams = { readonly id: string };

/**
 * FR-121: the scan server reports once how the run ended. The token and the lease are checked
 * before the body is read, and the size before it is parsed.
 */
export const POST = handler<undefined, 'none', ScanRunRouteParams>(
  { auth: 'none' },
  async ({ request, params }) => {
    requireScanWorker(request);
    const leased = await resolveScanLease(params.id, request.headers.get(SCAN_LEASE_HEADER));
    const body = await readLimitedJson(request, SCAN_LIMITS.maxResultBytes);
    if (body.tooLarge) {
      return recordScanResult(leased, null);
    }
    const input = ScanResultInputSchema.safeParse(body.value);
    if (!input.success) {
      return formatApiErrorResponse(input.error);
    }
    return recordScanResult(leased, input.data);
  },
);
