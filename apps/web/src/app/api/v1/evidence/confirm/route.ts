import { NextResponse } from 'next/server';

import { ConfirmEvidenceInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import { confirmEvidenceUploadForOrg } from '../../../../../server/services/evidence';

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
    input: ConfirmEvidenceInputSchema,
  },
  async ({ orgId, role, userId, input, request }) => {
    const created = await confirmEvidenceUploadForOrg({
      orgId,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
