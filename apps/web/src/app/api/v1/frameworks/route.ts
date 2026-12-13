import { handler } from '../../../../server/handler';
import { listVisibleFrameworksForOrg } from '../../../../server/services/audits';

export const GET = handler(
  {
    permission: 'framework.view',
  },
  async ({ orgId }) => {
    return listVisibleFrameworksForOrg(orgId);
  },
);
