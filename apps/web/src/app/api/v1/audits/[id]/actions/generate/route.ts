import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import {
  generateAuditActionsForOrg,
  resolveAuditActionsPermissionContextForOrg,
} from '../../../../../../../server/services/actions';

type AuditRouteParams = { readonly id: string };

export const POST = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'action.manage',
      getContext: ({ actor, params }) =>
        resolveAuditActionsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return generateAuditActionsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
