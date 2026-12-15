import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  resolveShareLinkByIdPermissionContextForOrg,
  revokeShareLinkForOrg,
} from '../../../../../server/services/share-links';

type ShareLinkRouteParams = { readonly id: string };

export const DELETE = handler<undefined, 'required', ShareLinkRouteParams>(
  {
    permission: {
      action: 'shareLink.manage',
      getContext: ({ actor, params }) =>
        resolveShareLinkByIdPermissionContextForOrg({
          orgId: actor.organization.id,
          shareLinkId: params.id,
        }),
    },
  },
  async ({ orgId, role, userId, params, request }) => {
    return revokeShareLinkForOrg({
      orgId,
      shareLinkId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
