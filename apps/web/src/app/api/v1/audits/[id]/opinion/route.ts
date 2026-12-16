import { RecordAuditOpinionInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { recordAuditOpinionForOrg } from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const PUT = handler<typeof RecordAuditOpinionInputSchema, 'required', AuditRouteParams>(
  {
    permission: 'audit.opinion',
    input: RecordAuditOpinionInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return recordAuditOpinionForOrg({
      orgId,
      auditId: params.id,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
