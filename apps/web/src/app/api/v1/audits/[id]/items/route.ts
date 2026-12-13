import { NextResponse } from 'next/server';

import { CustomAuditItemInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createCustomAuditItemForOrg,
  listAuditItemsForOrg,
  resolveAuditPermissionContextForOrg,
} from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.view',
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditItemsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<typeof CustomAuditItemInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.createCustom',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.createCustom',
        }),
    },
    input: CustomAuditItemInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createCustomAuditItemForOrg({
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
