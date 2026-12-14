import { NextResponse } from 'next/server';

import { AuditFindingListQuerySchema, FindingInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditFindingForOrg,
  listAuditFindingsForOrg,
  resolveAuditFindingsCreatePermissionContextForOrg,
  resolveAuditFindingsListPermissionContextForOrg,
} from '../../../../../../server/services/findings';

type AuditRouteParams = { readonly id: string };

export const GET = handler<typeof AuditFindingListQuerySchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'finding.view',
      getContext: ({ actor, params }) =>
        resolveAuditFindingsListPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: AuditFindingListQuerySchema,
  },
  async ({ orgId, role, userId, params, input }) => {
    return listAuditFindingsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);

export const POST = handler<typeof FindingInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'finding.create',
      getContext: ({ actor, params }) =>
        resolveAuditFindingsCreatePermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: FindingInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditFindingForOrg({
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
