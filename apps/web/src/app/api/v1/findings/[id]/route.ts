import { UpdateFindingInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteFindingForOrg,
  getFindingForOrg,
  resolveFindingPermissionContextForOrg,
  updateFindingForOrg,
} from '../../../../../server/services/findings';

type FindingRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', FindingRouteParams>(
  {
    permission: {
      action: 'finding.view',
      getContext: ({ actor, params }) =>
        resolveFindingPermissionContextForOrg({
          orgId: actor.organization.id,
          findingId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'finding.view',
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return getFindingForOrg({
      orgId,
      findingId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const PATCH = handler<typeof UpdateFindingInputSchema, 'required', FindingRouteParams>(
  {
    permission: {
      action: 'finding.update',
      getContext: ({ actor, params }) =>
        resolveFindingPermissionContextForOrg({
          orgId: actor.organization.id,
          findingId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'finding.update',
        }),
    },
    input: UpdateFindingInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateFindingForOrg({
      orgId,
      findingId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', FindingRouteParams>(
  {
    permission: {
      action: 'finding.delete',
      getContext: ({ actor, params }) =>
        resolveFindingPermissionContextForOrg({
          orgId: actor.organization.id,
          findingId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'finding.delete',
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteFindingForOrg({
      orgId,
      findingId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
