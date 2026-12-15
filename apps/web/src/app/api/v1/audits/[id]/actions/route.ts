import { NextResponse } from 'next/server';

import { CreateActionInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditActionForOrg,
  listAuditActionsForOrg,
  resolveAuditActionsPermissionContextForOrg,
} from '../../../../../../server/services/actions';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'action.view',
      getContext: ({ actor, params }) =>
        resolveAuditActionsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditActionsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<typeof CreateActionInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'action.manage',
      getContext: ({ actor, params }) =>
        resolveAuditActionsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateActionInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditActionForOrg({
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
