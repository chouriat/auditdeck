import { UpdateEvidenceInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import { updateEvidenceForOrg } from '../../../../../server/services/evidence';

type EvidenceRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateEvidenceInputSchema, 'required', EvidenceRouteParams>(
  {
    input: UpdateEvidenceInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return updateEvidenceForOrg({
      orgId,
      evidenceId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
