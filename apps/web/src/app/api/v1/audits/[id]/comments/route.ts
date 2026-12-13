import { NextResponse } from 'next/server';

import { AuditCommentListQuerySchema, CreateAuditCommentInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditCommentForOrg,
  listAuditCommentsForOrg,
  resolveAuditPermissionContextForOrg,
} from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

export const GET = handler<typeof AuditCommentListQuerySchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'comment.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'comment.view',
        }),
    },
    input: AuditCommentListQuerySchema,
  },
  async ({ orgId, role, userId, params, input }) => {
    return listAuditCommentsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      query: input,
    });
  },
);

export const POST = handler<typeof CreateAuditCommentInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'comment.create',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'comment.create',
        }),
    },
    input: CreateAuditCommentInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditCommentForOrg({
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
