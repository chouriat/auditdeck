import { NextResponse } from 'next/server';

import { AuditeeInputSchema } from '@auditdeck/core';

import { handler } from '../../../../server/handler';
import { extractClientIp } from '../../../../server/rate-limit';
import { createAuditeeForOrg, listAuditeesForOrg } from '../../../../server/services/targets';

export const GET = handler({ permission: 'auditee.view' }, async ({ orgId }) => {
  return listAuditeesForOrg(orgId);
});

export const POST = handler(
  {
    permission: 'auditee.manage',
    input: AuditeeInputSchema,
  },
  async ({ orgId, userId, input, request }) => {
    const created = await createAuditeeForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
