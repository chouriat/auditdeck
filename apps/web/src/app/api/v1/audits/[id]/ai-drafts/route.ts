import { AiDraftGenerateInputSchema, AiDraftReviewInputSchema } from '@auditdeck/core';

import { handler } from '../../../../../../server/handler';
import { extractClientIp } from '../../../../../../server/rate-limit';
import {
  generateAiDraftForOrg,
  getAiDraftStateForOrg,
  reviewAiDraftForOrg,
} from '../../../../../../server/services/ai-drafts';
import { resolveAuditPermissionContextForOrg } from '../../../../../../server/services/audits';

type AuditRouteParams = { readonly id: string };

/*
 * FR-82 / PLAN 8.3: AI-drafted report text. The route checks the assigned-auditor permission;
 * the service then requires `audit.update` (Lead) for the summary overview and `finding.update`
 * for remediation text.
 */

export const GET = handler<undefined, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.view',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.view',
        }),
    },
  },
  async ({ orgId, role, userId, params }) =>
    getAiDraftStateForOrg({ orgId, auditId: params.id, actorRole: role, actorUserId: userId }),
);

/** Drafts the summary overview or one finding's remediation. */
export const POST = handler<typeof AiDraftGenerateInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.update',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.update',
        }),
    },
    input: AiDraftGenerateInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) =>
    generateAiDraftForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    }),
);

/** Approves, discards or edits AI-drafted text. */
export const PATCH = handler<typeof AiDraftReviewInputSchema, 'required', AuditRouteParams>(
  {
    permission: {
      action: 'item.update',
      getContext: ({ actor, params }) =>
        resolveAuditPermissionContextForOrg({
          orgId: actor.organization.id,
          auditId: params.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
          action: 'item.update',
        }),
    },
    input: AiDraftReviewInputSchema,
  },
  async ({ orgId, role, userId, params, input, request }) =>
    reviewAiDraftForOrg({
      orgId,
      auditId: params.id,
      actorRole: role,
      actorUserId: userId,
      clientIp: extractClientIp(request.headers),
      input,
    }),
);
