import { handler } from '../../../../../../server/handler';
import {
  listAuditItemsForOrg,
  resolveAuditPermissionContextForOrg,
} from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.view',
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditItemsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
