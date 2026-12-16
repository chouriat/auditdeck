import { NextResponse } from 'next/server';

import { InviteAuditResponderInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  inviteAuditResponderForOrg,
  listAuditRespondersForOrg,
  resolveAuditRespondersPermissionContextForOrg,
} from '../../../../../../server/services/evidence-requests';

type AuditRespondersRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditRespondersRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveAuditRespondersPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditRespondersForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<
  typeof InviteAuditResponderInputSchema,
  'required',
  AuditRespondersRouteParams
>(
  {
    permission: {
      action: 'audit.assign',
      getContext: ({ actor, params }) =>
        resolveAuditRespondersPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: InviteAuditResponderInputSchema,
  },
  async ({ orgId, actor, params, input, request }) => {
    const created = await inviteAuditResponderForOrg({
      orgId,
      auditId: params.id,
      actor,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, {
      status: created.kind === 'invited' ? 201 : 200,
    });
  },
);
