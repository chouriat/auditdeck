import { TransitionAuditInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  resolveAuditPermissionContextForOrg,
  transitionAuditStatusForOrg,
} from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const POST = handler<typeof TransitionAuditInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'audit.transition',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'audit.transition',
        }),
    },
    input: TransitionAuditInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return transitionAuditStatusForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
