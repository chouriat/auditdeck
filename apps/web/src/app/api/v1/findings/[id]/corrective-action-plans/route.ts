import { NextResponse } from 'next/server';

import { CreateCorrectiveActionPlanInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createFindingCorrectiveActionPlanForOrg,
  listFindingCorrectiveActionPlansForOrg,
  resolveFindingCapsPermissionContextForOrg,
} from '../../../../../../server/services/corrective-action-plans';

type FindingCapsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', FindingCapsRouteParams>(
  {
    permission: {
      action: 'cap.view',
      getContext: ({ actor, params }) =>
        resolveFindingCapsPermissionContextForOrg({
          orgId: actor.organization.id,
          findingId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listFindingCorrectiveActionPlansForOrg({
      orgId,
      findingId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<
  typeof CreateCorrectiveActionPlanInputSchema,
  'required',
  FindingCapsRouteParams
>(
  {
    permission: {
      action: 'cap.create',
      getContext: ({ actor, params }) =>
        resolveFindingCapsPermissionContextForOrg({
          orgId: actor.organization.id,
          findingId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateCorrectiveActionPlanInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createFindingCorrectiveActionPlanForOrg({
      orgId,
      findingId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
