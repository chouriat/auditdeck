import { UpdateActionInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteActionForOrg,
  resolveActionPermissionContextForOrg,
  updateActionForOrg,
} from '../../../../../server/services/actions';

type ActionRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateActionInputSchema, 'required', ActionRouteParams>(
  {
    permission: {
      action: 'action.updateStatus',
      getContext: ({ actor, params }) =>
        resolveActionPermissionContextForOrg({
          orgId: actor.organization.id,
          actionId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateActionInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateActionForOrg({
      orgId,
      actionId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', ActionRouteParams>(
  {
    permission: {
      action: 'action.manage',
      getContext: ({ actor, params }) =>
        resolveActionPermissionContextForOrg({
          orgId: actor.organization.id,
          actionId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteActionForOrg({
      orgId,
      actionId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
