import { FollowUpListQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../server/handler';
import { listFollowUpsForOrg } from '../../../../server/services/follow-ups';

export const GET = handler(
  {
    permission: 'dashboard.view',
    input: FollowUpListQuerySchema,
  },
  async ({ orgId, role, userId, input }) => {
    return listFollowUpsForOrg({
      orgId,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);
