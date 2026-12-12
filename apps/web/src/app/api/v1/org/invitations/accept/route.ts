import { AcceptInvitationInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { acceptOrganizationInvitation } from '../../../../../../server/services/org';

export const POST = handler(
  {
    auth: 'required',
    allowWithoutMfa: true,
    input: AcceptInvitationInputSchema,
  },
  async ({ actor, input, request }) => {
    return acceptOrganizationInvitation({
      rawToken: input.token,
      actor,
      clientIp: extractClientIp(request.headers),
    });
  },
);
