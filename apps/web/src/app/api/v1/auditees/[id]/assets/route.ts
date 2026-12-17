import { NextResponse } from 'next/server';

import { CreateAssetInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditeeAssetForOrg,
  listAuditeeAssetsForOrg,
  resolveAuditeeAssetsPermissionContextForOrg,
} from '../../../../../../server/services/risks';

type AuditeeAssetsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditeeAssetsRouteParams>(
  {
    permission: {
      action: 'asset.view',
      getContext: ({ actor, params }) =>
        resolveAuditeeAssetsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditeeId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditeeAssetsForOrg({
      orgId,
      auditeeId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<typeof CreateAssetInputSchema, 'required', AuditeeAssetsRouteParams>(
  {
    permission: {
      action: 'asset.manage',
      getContext: ({ actor, params }) =>
        resolveAuditeeAssetsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditeeId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateAssetInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditeeAssetForOrg({
      orgId,
      auditeeId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
