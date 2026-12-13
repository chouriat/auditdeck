import { NextResponse } from 'next/server';

import { TemplateVersionInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { saveNewTemplateVersionForOrg } from '../../../../../../server/services/templates';

type TemplateRouteParams = { readonly id: string };

export const POST = handler<typeof TemplateVersionInputSchema, 'required', TemplateRouteParams>(
  {
    permission: 'template.edit',
    input: TemplateVersionInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    const created = await saveNewTemplateVersionForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      templateId: params.id,
      input,
    });

    return NextResponse.json(created, { status: 201 });
  },
);
