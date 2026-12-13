import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { createEvidenceDownloadUrlForOrg } from '../../../../../../server/services/evidence';

type EvidenceRouteParams = { readonly id: string };

export const GET = handler<undefined, 'required', EvidenceRouteParams>(
  {},
  async ({ orgId, role, userId, params, request }) => {
    return createEvidenceDownloadUrlForOrg({
      orgId,
      evidenceId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
    });
  },
);
