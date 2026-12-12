import { UpdateMemberRoleInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  changeOrganizationMemberRole,
  removeOrganizationMember,
} from '../../../../../../server/services/org';

type MemberRouteParams = { readonly id: string };

export const PATCH = handler<typeof UpdateMemberRoleInputSchema, 'required', MemberRouteParams>(
  {
    permission: 'member.manage',
    input: UpdateMemberRoleInputSchema,
  },
  async ({ orgId, userId, params, input, request }) => {
    return changeOrganizationMemberRole({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      membershipId: params.id,
      role: input.role,
    });
  },
);

export const DELETE = handler<undefined, 'required', MemberRouteParams>(
  {
    permission: 'member.manage',
  },
  async ({ orgId, userId, params, request }) => {
    return removeOrganizationMember({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      membershipId: params.id,
    });
  },
);
