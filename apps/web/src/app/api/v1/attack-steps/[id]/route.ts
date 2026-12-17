import { UpdateAttackStepInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteAttackStepForOrg,
  resolveAttackStepPermissionContextForOrg,
  updateAttackStepForOrg,
} from '../../../../../server/services/attack-steps';

type AttackStepRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateAttackStepInputSchema, 'required', AttackStepRouteParams>(
  {
    permission: {
      action: 'attackStep.manage',
      getContext: ({ actor, params }) =>
        resolveAttackStepPermissionContextForOrg({
          orgId: actor.organization.id,
          attackStepId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateAttackStepInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateAttackStepForOrg({
      orgId,
      attackStepId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', AttackStepRouteParams>(
  {
    permission: {
      action: 'attackStep.manage',
      getContext: ({ actor, params }) =>
        resolveAttackStepPermissionContextForOrg({
          orgId: actor.organization.id,
          attackStepId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteAttackStepForOrg({
      orgId,
      attackStepId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
