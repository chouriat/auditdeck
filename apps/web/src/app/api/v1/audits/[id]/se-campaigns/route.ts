import { NextResponse } from 'next/server';

import { CreateSeCampaignInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditSeCampaignForOrg,
  listAuditSeCampaignsForOrg,
  resolveAuditSeCampaignsPermissionContextForOrg,
} from '../../../../../../server/services/se-campaigns';

type AuditSeCampaignsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditSeCampaignsRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveAuditSeCampaignsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditSeCampaignsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<
  typeof CreateSeCampaignInputSchema,
  'required',
  AuditSeCampaignsRouteParams
>(
  {
    permission: {
      action: 'seCampaign.manage',
      getContext: ({ actor, params }) =>
        resolveAuditSeCampaignsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateSeCampaignInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditSeCampaignForOrg({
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
