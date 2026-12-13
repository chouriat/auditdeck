import { TemplateVersionInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import {
  getTemplateVersionForOrg,
  updateTemplateVersionForOrg,
} from '../../../../../../../server/services/templates';

type TemplateVersionRouteParams = {
  readonly id: string;
  readonly v: string;
};

export const GET = handler<undefined, 'required', TemplateVersionRouteParams>(
  {
    permission: 'template.view',
  },
  async ({ orgId, params }) => {
    return getTemplateVersionForOrg(orgId, params.id, params.v);
  },
);

export const PATCH = handler<
  typeof TemplateVersionInputSchema,
  'required',
  TemplateVersionRouteParams
>(
  {
    permission: 'template.edit',
    input: TemplateVersionInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return updateTemplateVersionForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      templateId: params.id,
      rawVersion: params.v,
      input,
    });
  },
);
