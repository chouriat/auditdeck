import { NextResponse } from 'next/server';

import { ImportTemplateInputSchema } from '@auditdeck/core';

import { BadRequestError } from '../../../../../server/errors';
import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import { importTemplateYamlForOrg } from '../../../../../server/services/templates';

function isYamlContentType(contentType: string | null): boolean {
  if (!contentType) {
    return false;
  }
  const normalized = contentType.toLowerCase();
  return (
    normalized.includes('application/yaml') ||
    normalized.includes('application/x-yaml') ||
    normalized.includes('text/yaml') ||
    normalized.includes('text/x-yaml')
  );
}

export const POST = handler(
  {
    permission: 'template.edit',
  },
  async ({ orgId, userId, request }) => {
    const rawBody = await request.text();
    let payload: unknown;

    if (isYamlContentType(request.headers.get('content-type'))) {
      payload = { yaml: rawBody };
    } else {
      if (rawBody.trim().length === 0) {
        throw new BadRequestError('Request body must be valid JSON');
      }
      try {
        payload = JSON.parse(rawBody) as unknown;
      } catch {
        throw new BadRequestError('Request body must be valid JSON');
      }
    }

    const input = ImportTemplateInputSchema.parse(payload);
    const imported = await importTemplateYamlForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      yaml: input.yaml,
    });

    return NextResponse.json(imported, { status: 201 });
  },
);
