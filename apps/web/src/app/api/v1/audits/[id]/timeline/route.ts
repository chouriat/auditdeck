import { NextResponse } from 'next/server';

import { CreateTimelineEntryInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditTimelineEntryForOrg,
  listAuditTimelineForOrg,
  resolveAuditTimelinePermissionContextForOrg,
} from '../../../../../../server/services/timeline';

type AuditTimelineRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditTimelineRouteParams>(
  {
    permission: {
      action: 'audit.view',
      getContext: ({ actor, params }) =>
        resolveAuditTimelinePermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditTimelineForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<
  typeof CreateTimelineEntryInputSchema,
  'required',
  AuditTimelineRouteParams
>(
  {
    permission: {
      action: 'timeline.manage',
      getContext: ({ actor, params }) =>
        resolveAuditTimelinePermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateTimelineEntryInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditTimelineEntryForOrg({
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
