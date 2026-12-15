import { DashboardQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../server/handler';
import { getDashboardForOrg } from '../../../../server/services/dashboard';

export const GET = handler(
  {
    permission: 'dashboard.view',
    input: DashboardQuerySchema,
  },
  async ({ orgId, role, userId, input }) => {
    return getDashboardForOrg({
      orgId,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);
