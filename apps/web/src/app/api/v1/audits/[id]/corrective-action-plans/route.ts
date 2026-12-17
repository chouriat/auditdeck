import { handler } from '../../../../../../server/handler';
import {
  listAuditCorrectiveActionPlansForOrg,
  resolveAuditCapsPermissionContextForOrg,
} from '../../../../../../server/services/corrective-action-plans';

type AuditCapsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditCapsRouteParams>(
  {
    permission: {
      action: 'cap.view',
      getContext: ({ actor, params }) =>
        resolveAuditCapsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditCorrectiveActionPlansForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
