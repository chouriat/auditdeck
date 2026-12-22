import { z } from 'zod';

import { handler } from '../../../../../../../server/handler';
import { CSP_NONCE_HEADER } from '../../../../../../../server/security-headers';
import {
  renderRulesOfEngagementHtmlForOrg,
  resolveAuditPermissionContextForOrg,
} from '../../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

const EmptyQuerySchema = z.strictObject({});

export const GET = handler<typeof EmptyQuerySchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.view',
        }),
    },
    input: EmptyQuerySchema,
  },
  async ({ actor, orgId, role, userId, params, request }) => {
    const html = await renderRulesOfEngagementHtmlForOrg({
      orgId,
      organizationName: actor.organization.name,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      cspNonce: request.headers.get(CSP_NONCE_HEADER) ?? undefined,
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
