import { NextResponse } from 'next/server';

import { CreateAttackStepInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditAttackStepForOrg,
  listAuditAttackStepsForOrg,
  resolveAuditAttackStepsPermissionContextForOrg,
} from '../../../../../../server/services/attack-steps';

type AuditAttackStepsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditAttackStepsRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveAuditAttackStepsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditAttackStepsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<
  typeof CreateAttackStepInputSchema,
  'required',
  AuditAttackStepsRouteParams
>(
  {
    permission: {
      action: 'attackStep.manage',
      getContext: ({ actor, params }) =>
        resolveAuditAttackStepsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateAttackStepInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditAttackStepForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
