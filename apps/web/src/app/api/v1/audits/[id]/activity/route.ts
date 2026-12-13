import { AuditActivityListQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import {
  listAuditActivityForOrg,
  resolveAuditPermissionContextForOrg,
} from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<typeof AuditActivityListQuerySchema, 'required', AuditRouteParams>(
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
    input: AuditActivityListQuerySchema,
  },
  async ({ orgId, role, userId, params, input }) => {
    return listAuditActivityForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);
