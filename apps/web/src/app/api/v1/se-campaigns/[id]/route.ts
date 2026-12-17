import { UpdateSeCampaignInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteSeCampaignForOrg,
  resolveSeCampaignPermissionContextForOrg,
  updateSeCampaignForOrg,
} from '../../../../../server/services/se-campaigns';

type SeCampaignRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateSeCampaignInputSchema, 'required', SeCampaignRouteParams>(
  {
    permission: {
      action: 'seCampaign.manage',
      getContext: ({ actor, params }) =>
        resolveSeCampaignPermissionContextForOrg({
          orgId: actor.organization.id,
          campaignId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateSeCampaignInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateSeCampaignForOrg({
      orgId,
      campaignId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', SeCampaignRouteParams>(
  {
    permission: {
      action: 'seCampaign.manage',
      getContext: ({ actor, params }) =>
        resolveSeCampaignPermissionContextForOrg({
          orgId: actor.organization.id,
          campaignId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteSeCampaignForOrg({
      orgId,
      campaignId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
