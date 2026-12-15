import { z } from 'zod';

import { MfaRequiredError } from '../../../../../../server/errors';
import { handler } from '../../../../../../server/handler';
import { REPORT_RENDER_TOKEN_HEADER } from '../../../../../../server/report-render-token';
import { CSP_NONCE_HEADER } from '../../../../../../server/security-headers';
import { renderReportSnapshotHtmlForOrgOrToken } from '../../../../../../server/services/reports';
import { isMfaSetupRequired } from '../../../../../../server/session';

type ReportHtmlRouteParams = { readonly id: string };

const ReportHtmlQuerySchema = z.strictObject({});

export const GET = handler<typeof ReportHtmlQuerySchema, 'optional', ReportHtmlRouteParams>(
  {
    auth: 'optional',
    allowWithoutMfa: true,
    input: ReportHtmlQuerySchema,
  },
  async ({ actor, params, request }) => {
    const rawRenderToken = request.headers.get(REPORT_RENDER_TOKEN_HEADER);
    const hasRenderToken = typeof rawRenderToken === 'string' && rawRenderToken.trim().length > 0;

    if (!hasRenderToken && actor && isMfaSetupRequired(actor)) {
      throw new MfaRequiredError();
    }

    const html = await renderReportSnapshotHtmlForOrgOrToken({
      reportId: params.id,
      renderToken: hasRenderToken ? rawRenderToken!.trim() : null,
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
