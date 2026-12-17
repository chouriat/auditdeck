import { UpdateAssetInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteAssetForOrg,
  resolveAssetPermissionContextForOrg,
  updateAssetForOrg,
} from '../../../../../server/services/risks';

type AssetRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateAssetInputSchema, 'required', AssetRouteParams>(
  {
    permission: {
      action: 'asset.manage',
      getContext: ({ actor, params }) =>
        resolveAssetPermissionContextForOrg({
          orgId: actor.organization.id,
          assetId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateAssetInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateAssetForOrg({
      orgId,
      assetId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', AssetRouteParams>(
  {
    permission: {
      action: 'asset.manage',
      getContext: ({ actor, params }) =>
        resolveAssetPermissionContextForOrg({
          orgId: actor.organization.id,
          assetId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return deleteAssetForOrg({
      orgId,
      assetId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
