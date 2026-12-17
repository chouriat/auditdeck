import { UpdateRiskEntryInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteRiskEntryForOrg,
  resolveRiskEntryPermissionContextForOrg,
  updateRiskEntryForOrg,
} from '../../../../../server/services/risks';

type RiskEntryRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateRiskEntryInputSchema, 'required', RiskEntryRouteParams>(
  {
    permission: {
      action: 'risk.manage',
      getContext: ({ actor, params }) =>
        resolveRiskEntryPermissionContextForOrg({
          orgId: actor.organization.id,
          riskId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateRiskEntryInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateRiskEntryForOrg({
      orgId,
      riskId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', RiskEntryRouteParams>(
  {
    permission: {
      action: 'risk.manage',
      getContext: ({ actor, params }) =>
        resolveRiskEntryPermissionContextForOrg({
          orgId: actor.organization.id,
          riskId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteRiskEntryForOrg({
      orgId,
      riskId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
