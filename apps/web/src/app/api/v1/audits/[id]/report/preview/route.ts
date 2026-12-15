import { handler } from '../../../../../../../server/handler';
import { previewAuditReportForOrg } from '../../../../../../../server/services/reports';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {},
  async ({ orgId, role, userId, params }) => {
    return previewAuditReportForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
