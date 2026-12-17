import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import {
  createActionsFromMitigatedRisksForOrg,
  resolveAuditRisksPermissionContextForOrg,
} from '../../../../../../../server/services/risks';

type AuditRisksActionsRouteParams = { readonly id: string };

export const POST = handler<undefined, 'required', AuditRisksActionsRouteParams>(
  {
    permission: {
      action: 'action.manage',
      getContext: ({ actor, params }) =>
        resolveAuditRisksPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return createActionsFromMitigatedRisksForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
