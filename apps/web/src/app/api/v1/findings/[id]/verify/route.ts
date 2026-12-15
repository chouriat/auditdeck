import { VerifyFindingInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  resolveFindingPermissionContextForOrg,
  verifyFindingForOrg,
} from '../../../../../../server/services/findings';

type FindingRouteParams = { readonly id: string };

export const POST = handler<typeof VerifyFindingInputSchema, 'required', FindingRouteParams>(
  {
    permission: {
      action: 'finding.verify',
      getContext: ({ actor, params }) =>
        resolveFindingPermissionContextForOrg({
          orgId: actor.organization.id,
          findingId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'finding.verify',
        }),
    },
    input: VerifyFindingInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return verifyFindingForOrg({
      orgId,
      findingId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
