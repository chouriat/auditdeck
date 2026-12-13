import { ExportTemplateQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { exportTemplateYamlForOrg } from '../../../../../../server/services/templates';

type TemplateRouteParams = { readonly id: string };

export const GET = handler<typeof ExportTemplateQuerySchema, 'required', TemplateRouteParams>(
  {
    permission: 'template.view',
    input: ExportTemplateQuerySchema,
  },
  async ({ orgId, params, input }) => {
    const exported = await exportTemplateYamlForOrg({
      orgId,
      templateId: params.id,
      ...(input.version !== undefined ? { requestedVersion: input.version } : {}),
    });

    return new Response(exported.yaml, {
      status: 200,
      headers: {
        'Content-Type': 'application/yaml; charset=utf-8',
        'Content-Disposition': `attachment; filename="${exported.fileName}"`,
      },
    });
  },
);
