import { handler } from '../../../../../../server/handler';
import {
  getAuditRiskMatrixForOrg,
  resolveAuditFindingsListPermissionContextForOrg,
} from '../../../../../../server/services/findings';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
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
  },
  async ({ orgId, role, userId, params }) => {
    return getAuditRiskMatrixForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);
