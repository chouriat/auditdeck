import { handler } from '../../../../server/handler';
import { getViewerPortalOverviewForOrg } from '../../../../server/services/portal';

export const GET = handler({}, async ({ orgId, role, userId }) => {
  return getViewerPortalOverviewForOrg({
    orgId,
    actorRole: role,
    actorUserId: userId,
  });
});
