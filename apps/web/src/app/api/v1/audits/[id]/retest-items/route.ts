import { handler } from '../../../../../../server/handler';
import {
  listAuditRetestItemsForOrg,
  resolveAuditRetestItemsPermissionContextForOrg,
} from '../../../../../../server/services/retest-items';

type AuditRetestItemsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRetestItemsRouteParams>(
  {
    permission: {
      action: 'retest.manage',
      getContext: ({ actor, params }) =>
        resolveAuditRetestItemsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditRetestItemsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
