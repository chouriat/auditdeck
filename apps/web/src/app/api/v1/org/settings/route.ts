import { OrgSettingsUpdateInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../server/handler';
import { extractClientIp } from '../../../../../server/rate-limit';
import {
  getOrganizationSettings,
  updateOrganizationSettings,
} from '../../../../../server/services/org';

export const GET = handler({ permission: 'org.settings.view' }, async ({ orgId }) => {
  return getOrganizationSettings(orgId);
});

export const PATCH = handler(
  {
    permission: 'org.settings.update',
    input: OrgSettingsUpdateInputSchema,
  },
  async ({ orgId, userId, input, request }) => {
    return updateOrganizationSettings({
      orgId,
      actorId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    });
  },
);
