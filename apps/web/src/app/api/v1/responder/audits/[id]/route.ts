import { handler } from '../../../../../../server/handler';
import { getResponderPortalAuditDetailForOrg } from '../../../../../../server/services/evidence-requests';

type ResponderAuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', ResponderAuditRouteParams>(
  {},
  async ({ orgId, actor, params }) => {
    return getResponderPortalAuditDetailForOrg({
      orgId,
      auditId: params.id,
      actor,
    });
  },
);
