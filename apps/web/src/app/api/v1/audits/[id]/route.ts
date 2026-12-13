import { handler } from '../../../../../server/handler';
import { getAuditDetailForOrg } from '../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    auth: 'required',
  },
  async ({ orgId, role, userId, params }) => {
    return getAuditDetailForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
