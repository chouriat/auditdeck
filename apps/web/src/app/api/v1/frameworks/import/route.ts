import { NextResponse } from 'next/server';

import { ImportFrameworkInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import { importFrameworkYamlForOrg } from '../../../../../server/services/controls';

export const POST = handler(
  {
    permission: 'framework.import',
    input: ImportFrameworkInputSchema,
  },
  async ({ orgId, userId, input, request }) => {
    const imported = await importFrameworkYamlForOrg({
      orgId,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(imported, { status: 201 });
  },
);
