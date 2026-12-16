import { NextResponse } from 'next/server';

import { CreateEvidenceRequestInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createAuditEvidenceRequestForOrg,
  listAuditEvidenceRequestsForOrg,
  resolveAuditEvidenceRequestsPermissionContextForOrg,
} from '../../../../../../server/services/evidence-requests';

type AuditEvidenceRequestsRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', AuditEvidenceRequestsRouteParams>(
  {
    permission: {
      action: 'evidenceRequest.view',
      getContext: ({ actor, params }) =>
        resolveAuditEvidenceRequestsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
  },
  async ({ orgId, role, userId, params }) => {
    return listAuditEvidenceRequestsForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
    });
  },
);

export const POST = handler<
  typeof CreateEvidenceRequestInputSchema,
  'required',
  AuditEvidenceRequestsRouteParams
>(
  {
    permission: {
      action: 'evidenceRequest.manage',
      getContext: ({ actor, params }) =>
        resolveAuditEvidenceRequestsPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        }),
    },
    input: CreateEvidenceRequestInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createAuditEvidenceRequestForOrg({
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
