import { AuditeeUpdateInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  deleteAuditeeForOrg,
  getAuditeeDetailForOrg,
  updateAuditeeForOrg,
} from '../../../../../server/services/targets';

type AuditeeRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditeeRouteParams>(
  {
    permission: 'auditee.view',
  },
  async ({ orgId, role, userId, params }) => {
    return getAuditeeDetailForOrg(orgId, params.id, role, userId);
  },
);

export const PATCH = handler<typeof AuditeeUpdateInputSchema, 'required', AuditeeRouteParams>(
  {
    permission: 'auditee.manage',
    input: AuditeeUpdateInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return updateAuditeeForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      auditeeId: params.id,
      input,
    });
  },
);

export const DELETE = handler<undefined, 'required', AuditeeRouteParams>(
  {
    permission: 'auditee.manage',
  },
  async ({ orgId, userId, params, request }) => {
    return deleteAuditeeForOrg({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      auditeeId: params.id,
    });
  },
);
