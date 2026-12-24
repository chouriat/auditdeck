import { StartScanInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { resolveAuditPermissionContextForOrg } from '../../../../../../server/services/audits';
import { getAuditScansForOrg, startScanForOrg } from '../../../../../../server/services/scans';

type AuditRouteParams = { readonly id: string };

/** FR-121: the audit's scans, newest first, plus what can be started now and why not. */
export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'scan.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'scan.view',
        }),
    },
  },
  async ({ orgId, role, userId, params }) =>
    getAuditScansForOrg({ orgId, auditId: params.id, actorRole: role, actorUserId: userId }),
);

/** FR-121: queue a scan of one target. 409 with the reason when the signed terms do not allow it. */
export const POST = handler<typeof StartScanInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'scan.start',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'scan.start',
        }),
    },
    input: StartScanInputSchema,
  },
  async ({ orgId, userId, params, input, request }) =>
    startScanForOrg({
      orgId,
      auditId: params.id,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    }),
);
