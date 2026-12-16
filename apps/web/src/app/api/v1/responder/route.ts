import { handler } from '../../../../server/handler';
import { getResponderPortalOverviewForOrg } from '../../../../server/services/evidence-requests';

export const GET = handler({}, async ({ orgId, actor }) => {
  return getResponderPortalOverviewForOrg({
    orgId,
    actor,
  });
});
