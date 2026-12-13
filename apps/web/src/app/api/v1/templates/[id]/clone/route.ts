import { NextResponse } from 'next/server';

import { CloneTemplateInputSchema } from '@auditdeck/core';

import { BadRequestError } from '../../../../../../server/errors';
import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { cloneTemplateForOrg } from '../../../../../../server/services/templates';

type TemplateRouteParams = { readonly id: string };

export const POST = handler<undefined, 'required', TemplateRouteParams>(
  {
    permission: 'template.edit',
  },
  async ({ orgId, userId, params, request }) => {
    const rawBody = await request.text();
    let rawJson: unknown = {};
    if (rawBody.trim().length > 0) {
      try {
        rawJson = JSON.parse(rawBody) as unknown;
      } catch {
        throw new BadRequestError('Request body must be valid JSON');
      }
    }

    const input = CloneTemplateInputSchema.parse(rawJson);
    const cloned = await cloneTemplateForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      sourceTemplateId: params.id,
      input,
    });

    return NextResponse.json(cloned, { status: 201 });
  },
);
