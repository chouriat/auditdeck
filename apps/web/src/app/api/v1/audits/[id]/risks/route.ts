import { NextResponse } from 'next/server';

import { CreateRiskEntryInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditRiskForOrg,
  listAuditRisksForOrg,
  resolveAuditRisksPermissionContextForOrg,
} from '../../../../../../server/services/risks';

type AuditRisksRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRisksRouteParams>(
  {
    permission: {
      action: 'risk.view',
      getContext: ({ actor, params }) =>
        resolveAuditRisksPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditRisksForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<typeof CreateRiskEntryInputSchema, 'required', AuditRisksRouteParams>(
  {
    permission: {
      action: 'risk.manage',
      getContext: ({ actor, params }) =>
        resolveAuditRisksPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateRiskEntryInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditRiskForOrg({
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
