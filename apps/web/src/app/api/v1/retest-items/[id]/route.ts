import { UpdateRetestItemInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  resolveRetestItemPermissionContextForOrg,
  updateRetestItemForOrg,
} from '../../../../../server/services/retest-items';

type RetestItemRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateRetestItemInputSchema, 'required', RetestItemRouteParams>(
  {
    permission: {
      action: 'retest.manage',
      getContext: ({ actor, params }) =>
        resolveRetestItemPermissionContextForOrg({
          orgId: actor.organization.id,
          retestItemId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateRetestItemInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateRetestItemForOrg({
      orgId,
      retestItemId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
