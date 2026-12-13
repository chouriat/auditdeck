import { handler } from '../../../../../server/handler';
import {
  getAuditDetailForOrg,
  resolveAuditPermissionContextForOrg,
} from '../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'audit.view',
        }),
    },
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
