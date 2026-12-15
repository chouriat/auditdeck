import { handler } from '../../../../../../server/handler';
import { getViewerPortalAuditDetailForOrg } from '../../../../../../server/services/portal';

type PortalAuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', PortalAuditRouteParams>(
  {},
  async ({ orgId, role, userId, params }) => {
    return getViewerPortalAuditDetailForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
