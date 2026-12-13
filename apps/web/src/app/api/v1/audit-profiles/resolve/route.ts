import { ResolveAuditProfileInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { resolveAuditProfileForWizard } from '../../../../../server/services/audits';

export const POST = handler(
  {
    permission: 'dashboard.view',
    input: ResolveAuditProfileInputSchema,
  },
  async ({ input }) => {
    return resolveAuditProfileForWizard(input);
  },
);
