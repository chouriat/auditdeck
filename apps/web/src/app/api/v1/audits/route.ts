import { NextResponse } from 'next/server';

import { AuditListQuerySchema, CreateAuditInputSchema } from '@auditdeck/core';

import { handler } from '../../../../server/handler';
import { extractClientIp } from '../../../../server/rate-limit';
import { createAuditForOrg, listAuditsForOrg } from '../../../../server/services/audits';

export const GET = handler(
  {
    permission: 'dashboard.view',
    input: AuditListQuerySchema,
  },
  async ({ orgId, role, userId, input }) => {
    return listAuditsForOrg({
      orgId,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);

export const POST = handler(
  {
    permission: 'audit.create',
    input: CreateAuditInputSchema,
  },
  async ({ orgId, userId, input, request }) => {
    const created = await createAuditForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
