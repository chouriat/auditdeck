import { handler } from '../../../../../../server/handler';
import {
  listAuditFollowUpsForOrg,
  resolveAuditFollowUpsPermissionContextForOrg,
} from '../../../../../../server/services/follow-ups';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'action.view',
      getContext: ({ actor, params }) =>
        resolveAuditFollowUpsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditFollowUpsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
