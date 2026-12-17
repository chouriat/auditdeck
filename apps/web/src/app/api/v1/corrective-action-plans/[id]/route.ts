import { DecideCorrectiveActionPlanInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  decideCorrectiveActionPlanForOrg,
  resolveCapDecisionPermissionContextForOrg,
} from '../../../../../server/services/corrective-action-plans';

type CorrectiveActionPlanRouteParams = { readonly id: string };

export const PATCH = handler<
  typeof DecideCorrectiveActionPlanInputSchema,
  'required',
  CorrectiveActionPlanRouteParams
>(
  {
    permission: {
      action: 'cap.decide',
      getContext: ({ actor, params }) =>
        resolveCapDecisionPermissionContextForOrg({
          orgId: actor.organization.id,
          capId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: DecideCorrectiveActionPlanInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    return decideCorrectiveActionPlanForOrg({
      orgId,
      capId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
