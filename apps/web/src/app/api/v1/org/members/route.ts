import { NextResponse } from 'next/server';

import { InviteMemberInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  inviteOrganizationMember,
  listOrganizationMembersAndInvitations,
} from '../../../../../server/services/org';

export const GET = handler({ permission: 'member.view' }, async ({ orgId }) => {
  return listOrganizationMembersAndInvitations(orgId);
});

export const POST = handler(
  {
    permission: 'member.manage',
    input: InviteMemberInputSchema,
  },
  async ({ orgId, actor, input, request }) => {
    const created = await inviteOrganizationMember({
      orgId,
      actor,
      clientIp: extractClientIp(request.headers),
      input,
    });
    return NextResponse.json(created, { status: 201 });
  },
);
