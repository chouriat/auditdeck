import { ScannerImportInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import { resolveAuditFindingsCreatePermissionContextForOrg } from '../../../../../../server/services/findings';
import { importScannerOutputForOrg } from '../../../../../../server/services/scanner-imports';

type AuditRouteParams = { readonly id: string };

/** FR-81 / PLAN 8.2: preview (`dryRun`) or import ZAP, nuclei and Trivy output as draft findings. */
export const POST = handler<typeof ScannerImportInputSchema, 'required', AuditRouteParams>(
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
    input: ScannerImportInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) =>
    importScannerOutputForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    }),
);
