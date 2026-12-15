import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import { publishAuditReportForOrg } from '../../../../../../../server/services/reports';

type AuditRouteParams = { readonly id: string };

export const POST = handler<undefined, 'required', AuditRouteParams>(
  {},
  async ({ orgId, role, userId, params, request }) => {
    return publishAuditReportForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
