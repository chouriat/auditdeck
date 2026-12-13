import { TemplateListQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../server/handler';
import { listTemplatesForOrg } from '../../../../server/services/templates';

export const GET = handler(
  {
    permission: 'template.view',
    input: TemplateListQuerySchema,
  },
  async ({ orgId, input }) => {
    return listTemplatesForOrg(orgId, input);
  },
);
