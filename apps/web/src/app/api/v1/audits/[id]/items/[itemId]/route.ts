import { UpdateAuditItemInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import {
  resolveAuditPermissionContextForOrg,
  updateAuditItemForOrg,
} from '../../../../../../../server/services/audits';

type AuditItemRouteParams = {
  readonly id: string;
  readonly itemId: string;
};

export const PATCH = handler<typeof UpdateAuditItemInputSchema, 'required', AuditItemRouteParams>(
  {
    permission: {
      action: 'item.update',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.update',
        }),
    },
    input: UpdateAuditItemInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateAuditItemForOrg({
      orgId,
      auditId: params.id,
      itemId: params.itemId,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
