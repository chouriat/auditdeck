import { handler } from '../../../../../../server/handler';
import { getFrameworkWithControlsForOrg } from '../../../../../../server/services/controls';

type FrameworkRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', FrameworkRouteParams>(
  {
    permission: 'framework.view',
  },
  async ({ orgId, params }) => {
    return getFrameworkWithControlsForOrg(orgId, params.id);
  },
);
