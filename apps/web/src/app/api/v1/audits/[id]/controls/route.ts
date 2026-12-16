import { handler } from '../../../../../../server/handler';
import {
  listAuditControlsForOrg,
  resolveAuditControlsPermissionContextForOrg,
} from '../../../../../../server/services/controls';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'control.view',
      getContext: ({ actor, params }) =>
        resolveAuditControlsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditControlsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
