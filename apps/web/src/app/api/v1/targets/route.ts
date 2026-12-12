import { NextResponse } from 'next/server';

import { TargetInputSchema, TargetListQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../server/handler';
import { extractClientIp } from '../../../../server/rate-limit';
import { createTargetForOrg, listTargetsForOrg } from '../../../../server/services/targets';

export const GET = handler(
  {
    permission: 'target.view',
    input: TargetListQuerySchema,
  },
  async ({ orgId, input }) => {
    return listTargetsForOrg(orgId, input);
  },
);

export const POST = handler(
  {
    permission: 'target.manage',
    input: TargetInputSchema,
  },
  async ({ orgId, userId, input, request }) => {
    const created = await createTargetForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
