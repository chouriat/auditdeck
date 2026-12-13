import { handler } from '../../../../../server/handler';
import { getTemplateDetailForOrg } from '../../../../../server/services/templates';

type TemplateRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', TemplateRouteParams>(
  {
    permission: 'template.view',
  },
  async ({ orgId, params }) => {
    return getTemplateDetailForOrg(orgId, params.id);
  },
);
