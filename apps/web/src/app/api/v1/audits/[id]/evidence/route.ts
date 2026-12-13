import { AuditEvidenceListQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { resolveAuditPermissionContextForOrg } from '../../../../../../server/services/audits';
import { listAuditEvidenceForOrg } from '../../../../../../server/services/evidence';

type AuditRouteParams = { readonly id: string };

export const GET = handler<typeof AuditEvidenceListQuerySchema, 'required', AuditRouteParams>(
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
        }),
    },
    input: AuditEvidenceListQuerySchema,
  },
  async ({ orgId, role, userId, params, input }) => {
    return listAuditEvidenceForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);
