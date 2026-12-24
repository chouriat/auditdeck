import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  resolveScanRunPermissionContextForOrg,
  stopScanForOrg,
} from '../../../../../../server/services/scans';

type ScanRouteParams = { readonly id: string };

/** FR-121: any assigned auditor can stop a scan. Stopping an ended scan changes nothing. */
export const POST = handler<undefined, 'required', ScanRouteParams>(
  {
    permission: {
      action: 'scan.stop',
      getContext: ({ actor, params }) =>
        resolveScanRunPermissionContextForOrg({
          orgId: actor.organization.id,
          scanRunId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, userId, params, request }) =>
    stopScanForOrg({
      orgId,
      scanRunId: params.id,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    }),
);
