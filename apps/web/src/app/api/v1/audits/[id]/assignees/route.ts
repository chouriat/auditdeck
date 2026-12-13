import { AssignAuditInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { assignAuditorsForOrg } from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const PUT = handler<typeof AssignAuditInputSchema, 'required', AuditRouteParams>(
  {
    permission: 'audit.assign',
    input: AssignAuditInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return assignAuditorsForOrg({
      orgId,
      auditId: params.id,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
