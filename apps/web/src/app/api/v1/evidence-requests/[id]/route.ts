import { UpdateEvidenceRequestInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  resolveEvidenceRequestUpdatePermissionContextForOrg,
  updateEvidenceRequestForOrg,
} from '../../../../../server/services/evidence-requests';

type EvidenceRequestRouteParams = { readonly id: string };

export const PATCH = handler<
  typeof UpdateEvidenceRequestInputSchema,
  'required',
  EvidenceRequestRouteParams
>(
  {
    permission: {
      action: 'evidenceRequest.view',
      getContext: ({ actor, params }) =>
        resolveEvidenceRequestUpdatePermissionContextForOrg({
          orgId: actor.organization.id,
          evidenceRequestId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: UpdateEvidenceRequestInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateEvidenceRequestForOrg({
      orgId,
      evidenceRequestId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
