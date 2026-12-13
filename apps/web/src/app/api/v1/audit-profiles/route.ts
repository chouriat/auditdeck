import { handler } from '../../../../server/handler';
import { getAuditProfilesConfig } from '../../../../server/services/audits';

export const GET = handler(
  {
    permission: 'dashboard.view',
  },
  async () => {
    return getAuditProfilesConfig();
  },
);
