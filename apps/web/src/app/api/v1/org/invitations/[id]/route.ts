import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { cancelOrganizationInvitation } from '../../../../../../server/services/org';

type InvitationRouteParams = { readonly id: string };

export const DELETE = handler<undefined, 'required', InvitationRouteParams>(
  {
    permission: 'member.manage',
  },
  async ({ orgId, userId, params, request }) => {
    return cancelOrganizationInvitation({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      invitationId: params.id,
    });
  },
);
