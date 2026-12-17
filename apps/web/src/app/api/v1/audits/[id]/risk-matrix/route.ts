import { AuditRiskMatrixQuerySchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import {
  getAuditRiskMatrixForOrg,
  resolveAuditFindingsListPermissionContextForOrg,
} from '../../../../../../server/services/findings';
import { getAuditRiskRegisterMatrixForOrg } from '../../../../../../server/services/risks';

type AuditRouteParams = { readonly id: string };

export const GET = handler<typeof AuditRiskMatrixQuerySchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'finding.view',
      getContext: ({ actor, params }) =>
        resolveAuditFindingsListPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: AuditRiskMatrixQuerySchema,
  },
  async ({ orgId, role, userId, params, input }) => {
    if (input.kind === 'inherent' || input.kind === 'residual') {
      return getAuditRiskRegisterMatrixForOrg({
        orgId,
        auditId: params.id,
        kind: input.kind,
        actorRole: role,
        actorUserId: userId,
      });
    }

    return getAuditRiskMatrixForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
