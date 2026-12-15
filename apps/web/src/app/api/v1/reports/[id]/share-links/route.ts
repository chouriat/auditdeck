import { NextResponse } from 'next/server';

import { CreateShareLinkInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  createReportShareLinkForOrg,
  listReportShareLinksForOrg,
  resolveReportShareLinksPermissionContextForOrg,
} from '../../../../../../server/services/share-links';

type ReportRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', ReportRouteParams>(
  {
    permission: {
      action: 'shareLink.manage',
      getContext: ({ actor, params }) =>
        resolveReportShareLinksPermissionContextForOrg({
          orgId: actor.organization.id,
          reportId: params.id,
        }),
    },
  },
  async ({ orgId, role, params }) => {
    return listReportShareLinksForOrg({
      orgId,
      reportId: params.id,
      actorRole: role,
    });
  },
);

export const POST = handler<typeof CreateShareLinkInputSchema, 'required', ReportRouteParams>(
  {
    permission: {
      action: 'shareLink.manage',
      getContext: ({ actor, params }) =>
        resolveReportShareLinksPermissionContextForOrg({
          orgId: actor.organization.id,
          reportId: params.id,
        }),
    },
    input: CreateShareLinkInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) => {
    const created = await createReportShareLinkForOrg({
      orgId,
      reportId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
