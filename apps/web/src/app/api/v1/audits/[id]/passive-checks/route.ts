import { RunPassiveChecksInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { resolveAuditPermissionContextForOrg } from '../../../../../../server/services/audits';
import { runPassiveChecksForOrg } from '../../../../../../server/services/passive-checks';

type AuditRouteParams = { readonly id: string };

/** FR-80 / PLAN 8.1: run passive checks against the audit's in-scope web targets. */
export const POST = handler<typeof RunPassiveChecksInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.update',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.update',
        }),
    },
    input: RunPassiveChecksInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) =>
    runPassiveChecksForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    }),
);
