import { UpdateFollowUpInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  getFollowUpDetailForOrg,
  resolveFollowUpManagePermissionContextForOrg,
  resolveFollowUpViewPermissionContextForOrg,
  updateFollowUpDueDateForOrg,
} from '../../../../../server/services/follow-ups';

type FollowUpRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', FollowUpRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveFollowUpViewPermissionContextForOrg({
          orgId: actor.organization.id,
          followUpId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return getFollowUpDetailForOrg({
      orgId,
      followUpId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const PATCH = handler<typeof UpdateFollowUpInputSchema, 'required', FollowUpRouteParams>(
  {
    permission: {
      action: 'followUp.manage',
      getContext: ({ actor, params }) =>
        resolveFollowUpManagePermissionContextForOrg({
          orgId: actor.organization.id,
          followUpId: params.id,
          actorRole: actor.membership.role,
        }),
    },
    input: UpdateFollowUpInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateFollowUpDueDateForOrg({
      orgId,
      followUpId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
