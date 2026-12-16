import { OverrideControlStatusInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../../server/handler';
import { extractClientIp } from '../../../../../../../server/rate-limit';
import {
  overrideAuditControlStatusForOrg,
  resolveAuditControlsPermissionContextForOrg,
} from '../../../../../../../server/services/controls';

type AuditControlRouteParams = {
  readonly id: string;
  readonly controlStatusId: string;
};

export const PATCH = handler<
  typeof OverrideControlStatusInputSchema,
  'required',
  AuditControlRouteParams
>(
  {
    permission: {
      action: 'control.override',
      getContext: ({ actor, params }) =>
        resolveAuditControlsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: OverrideControlStatusInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return overrideAuditControlStatusForOrg({
      orgId,
      auditId: params.id,
      controlStatusId: params.controlStatusId,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
