import { TargetUpdateInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteTargetForOrg,
  getTargetForOrg,
  updateTargetForOrg,
} from '../../../../../server/services/targets';

type TargetRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', TargetRouteParams>(
  {
    permission: 'target.view',
  },
  async ({ orgId, params }) => {
    return getTargetForOrg(orgId, params.id);
  },
);

export const PATCH = handler<typeof TargetUpdateInputSchema, 'required', TargetRouteParams>(
  {
    permission: 'target.manage',
    input: TargetUpdateInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return updateTargetForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      targetId: params.id,
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', TargetRouteParams>(
  {
    permission: 'target.manage',
  },
  async ({ orgId, userId, params, request }) => {
    return deleteTargetForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      targetId: params.id,
    });
  },
);
