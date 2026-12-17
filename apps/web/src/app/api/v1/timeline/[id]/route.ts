import { UpdateTimelineEntryInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteTimelineEntryForOrg,
  resolveTimelineEntryPermissionContextForOrg,
  updateTimelineEntryForOrg,
} from '../../../../../server/services/timeline';

type TimelineEntryRouteParams = { readonly id: string };

export const PATCH = handler<
  typeof UpdateTimelineEntryInputSchema,
  'required',
  TimelineEntryRouteParams
>(
  {
    permission: {
      action: 'timeline.manage',
      getContext: ({ actor, params }) =>
        resolveTimelineEntryPermissionContextForOrg({
          orgId: actor.organization.id,
          timelineId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateTimelineEntryInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateTimelineEntryForOrg({
      orgId,
      timelineId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', TimelineEntryRouteParams>(
  {
    permission: {
      action: 'timeline.manage',
      getContext: ({ actor, params }) =>
        resolveTimelineEntryPermissionContextForOrg({
          orgId: actor.organization.id,
          timelineId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteTimelineEntryForOrg({
      orgId,
      timelineId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
