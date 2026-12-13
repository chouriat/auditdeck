import { PresignEvidenceInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { presignEvidenceUploadForOrg } from '../../../../../server/services/evidence';

export const POST = handler(
  {
    permission: {
      action: 'evidence.upload',
      getContext: () => ({
        isAssignedToAudit: true,
        isResponderOnAudit: true,
        isAddressedToResponder: true,
        internalOnly: false,
      }),
    },
    input: PresignEvidenceInputSchema,
  },
  async ({ orgId, role, userId, input }) => {
    return presignEvidenceUploadForOrg({
      orgId,
      actorRole: role,
      actorUserId: userId,
      input,
    });
  },
);
