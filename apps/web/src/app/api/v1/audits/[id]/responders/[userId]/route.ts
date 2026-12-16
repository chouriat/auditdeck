import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import {
  removeAuditResponderForOrg,
  resolveAuditRespondersPermissionContextForOrg,
} from '../../../../../../../server/services/evidence-requests';

type AuditResponderItemRouteParams = {
  readonly id: string;
  readonly userId: string;
};

export const DELETE = handler<undefined, 'required', AuditResponderItemRouteParams>(
  {
    permission: {
      action: 'audit.assign',
      getContext: ({ actor, params }) =>
        resolveAuditRespondersPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return removeAuditResponderForOrg({
      orgId,
      auditId: params.id,
      userOrInvitationId: params.userId,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
