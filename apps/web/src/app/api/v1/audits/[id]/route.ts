import { UpdateAuditInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  getAuditDetailForOrg,
  resolveAuditPermissionContextForOrg,
  updateAuditForOrg,
} from '../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'audit.view',
          throwNotFoundForUnsharedViewer: true,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return getAuditDetailForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const PATCH = handler<typeof UpdateAuditInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'audit.update',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'audit.update',
        }),
    },
    input: UpdateAuditInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return updateAuditForOrg({
      orgId,
      auditId: params.id,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
