import { UpdateAuditViewersInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  listAuditViewersForOrg,
  resolveAuditViewersManagePermissionContextForOrg,
  setAuditViewersForOrg,
} from '../../../../../../server/services/share-links';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'shareLink.manage',
      getContext: ({ actor, params }) =>
        resolveAuditViewersManagePermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
        }),
    },
  },
  async ({ orgId, role, params }) => {
    return listAuditViewersForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
    });
  },
);

export const PUT = handler<typeof UpdateAuditViewersInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'shareLink.manage',
      getContext: ({ actor, params }) =>
        resolveAuditViewersManagePermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
        }),
    },
    input: UpdateAuditViewersInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return setAuditViewersForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
