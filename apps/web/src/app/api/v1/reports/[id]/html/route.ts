import { z } from 'zod';

import { MfaRequiredError } from '../../../../../../server/errors';
import { handler } from '../../../../../../server/handler';
import { CSP_NONCE_HEADER } from '../../../../../../server/security-headers';
import { renderReportSnapshotHtmlForOrgOrToken } from '../../../../../../server/services/reports';
import { isMfaSetupRequired } from '../../../../../../server/session';

type ReportHtmlRouteParams = { readonly id: string };

const ReportHtmlQuerySchema = z.strictObject({
  renderToken: z.string().min(1).max(2048).optional(),
});

export const GET = handler<typeof ReportHtmlQuerySchema, 'optional', ReportHtmlRouteParams>(
  {
    auth: 'optional',
    allowWithoutMfa: true,
    input: ReportHtmlQuerySchema,
  },
  async ({ actor, params, input, request }) => {
    const hasRenderToken = typeof input.renderToken === 'string' && input.renderToken.length > 0;

    if (!hasRenderToken && actor && isMfaSetupRequired(actor)) {
      throw new MfaRequiredError();
    }

    const html = await renderReportSnapshotHtmlForOrgOrToken({
      reportId: params.id,
      renderToken: input.renderToken ?? null,
      cspNonce: request.headers.get(CSP_NONCE_HEADER) ?? undefined,
      sessionActor: actor
        ? {
            orgId: actor.organization.id,
            userId: actor.user.id,
            role: actor.membership.role,
          }
        : null,
    });

    return new Response(html, {
      status: 200,
      headers: {
        'Content-Type': 'text/html; charset=utf-8',
        'X-Content-Type-Options': 'nosniff',
      },
    });
  },
);
