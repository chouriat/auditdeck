import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  buildRemediationPrompt,
  buildSummaryOverviewPrompt,
  can,
  cleanAiDraftText,
  isAuditChecklistEditable,
  TemplateContentSchema,
  type AiAuditContext,
  type AiDraftGenerateInput,
  type AiDraftReviewInput,
  type AiFindingContext,
  type RiskLevel,
  type Role,
} from '@auditdeck/core';
import { getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { AiProviderError, getAiProvider } from '../ai/provider';
import { ApiError, ForbiddenError, RateLimitedError } from '../errors';
import { MemoryTokenBucketRateLimiter, type RateLimiter } from '../rate-limit';
import { getOrganizationSettings } from './org';

export interface AiDraftFindingDto {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly status: string;
  readonly remediation: string | null;
  readonly remediationIsAiDraft: boolean;
}

export interface AiDraftStateDto {
  /** The org switched AI assist on (Settings) and the server has a provider configured. */
  readonly available: boolean;
  /** Why it isn't available, for the UI. */
  readonly unavailableReason: 'org_setting_off' | 'not_configured' | null;
  readonly editable: boolean;
  readonly canEditSummary: boolean;
  readonly canEditRemediation: boolean;
  readonly summaryOverview: string | null;
  readonly summaryOverviewIsAiDraft: boolean;
  readonly findings: readonly AiDraftFindingDto[];
}

function defaultRateLimiter(): RateLimiter {
  return new MemoryTokenBucketRateLimiter({ capacity: 20, refillWindowMs: 60 * 60 * 1000 });
}

/** Twenty drafts per person per hour: each one is a paid model call. */
let draftLimiter: RateLimiter = defaultRateLimiter();

export function setAiDraftRateLimiterForTesting(limiter: RateLimiter | null): void {
  draftLimiter = limiter ?? defaultRateLimiter();
}

type AuditRow = Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>;
type FindingRow = Awaited<
  ReturnType<ReturnType<typeof getRepositories>['findings']['listByAudit']>
>[number];

function areaTitles(audit: AuditRow): ReadonlyMap<string, string> {
  const titles = new Map<string, string>();
  for (const entry of audit.templates) {
    const parsed = TemplateContentSchema.safeParse(entry.templateVersion.content);
    if (parsed.success) {
      for (const area of parsed.data.areas) {
        titles.set(area.key, area.title);
      }
    }
  }
  return titles;
}

function auditContext(audit: AuditRow): AiAuditContext {
  return {
    title: audit.title,
    party: audit.party,
    objectives: [...audit.objectives],
    targetTypes: [...new Set(audit.targets.map((entry) => entry.target.type))],
  };
}

/** Only the text fields FR-82 allows: no evidence, steps to reproduce, references or names. */
function findingContext(
  finding: FindingRow,
  titles: ReadonlyMap<string, string>,
): AiFindingContext {
  return {
    code: finding.code,
    title: finding.title,
    riskLevel: finding.riskLevel,
    status: finding.status,
    areaTitle: titles.get(finding.areaKey) ?? null,
    affectedAsset: finding.affectedAsset,
    description: finding.description,
    remediation: finding.remediationIsAiDraft ? null : finding.remediation,
  };
}

function isReportable(finding: FindingRow): boolean {
  return finding.status !== 'FALSE_POSITIVE' && !finding.internalOnly;
}

function permissions(audit: AuditRow, role: Role, userId: string) {
  const isAssignedToAudit = audit.assignees.some((a) => a.user.id === userId);
  return {
    canView: can(role, 'audit.view', { isAssignedToAudit }),
    canEditSummary: can(role, 'audit.update', { isAssignedToAudit }),
    canEditRemediation: can(role, 'finding.update', { isAssignedToAudit }),
  };
}

async function availability(orgId: string) {
  const { settings } = await getOrganizationSettings(orgId);
  if (!settings.aiAssistEnabled) {
    return { provider: null, reason: 'org_setting_off' as const };
  }
  const provider = getAiProvider();
  if (!provider) {
    return { provider: null, reason: 'not_configured' as const };
  }
  return { provider, reason: null };
}

function assertEditable(audit: AuditRow): void {
  if (!isAuditChecklistEditable(audit.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot change report text while the audit is ${audit.status}`,
    });
  }
}

function toFindingDto(finding: FindingRow): AiDraftFindingDto {
  return {
    id: finding.id,
    code: finding.code,
    title: finding.title,
    riskLevel: finding.riskLevel,
    status: finding.status,
    remediation: finding.remediation,
    remediationIsAiDraft: finding.remediationIsAiDraft,
  };
}

async function loadState(options: {
  readonly orgId: string;
  readonly audit: AuditRow;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly reason: 'org_setting_off' | 'not_configured' | null;
}): Promise<AiDraftStateDto> {
  const perms = permissions(options.audit, options.actorRole, options.actorUserId);
  const findings = await getRepositories().findings.listByAudit(options.orgId, options.audit.id);
  return {
    available: options.reason === null,
    unavailableReason: options.reason,
    editable: isAuditChecklistEditable(options.audit.status),
    canEditSummary: perms.canEditSummary,
    canEditRemediation: perms.canEditRemediation,
    summaryOverview: options.audit.summaryOverview,
    summaryOverviewIsAiDraft: options.audit.summaryOverviewIsAiDraft,
    findings: findings.filter((f) => f.status !== 'FALSE_POSITIVE').map(toFindingDto),
  };
}

export async function getAiDraftStateForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly aiDrafts: AiDraftStateDto }> {
  const audit = await getRepositories().audits.getById(options.orgId, options.auditId);
  if (!permissions(audit, options.actorRole, options.actorUserId).canView) {
    throw new ForbiddenError();
  }
  const { reason } = await availability(options.orgId);
  return { aiDrafts: await loadState({ ...options, audit, reason }) };
}

/**
 * FR-82 / PLAN 8.3: drafts the Audit Summary overview or one finding's remediation with the
 * configured provider. The text is stored marked as an AI draft, which blocks publishing until a
 * person edits or approves it. Human-written text is never overwritten: a target that already
 * has text a person wrote must be discarded first.
 */
export async function generateAiDraftForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: AiDraftGenerateInput;
}): Promise<{ readonly aiDrafts: AiDraftStateDto }> {
  const repos = getRepositories();
  const audit = await repos.audits.getById(options.orgId, options.auditId);
  const perms = permissions(audit, options.actorRole, options.actorUserId);
  const allowed =
    options.input.target === 'summary_overview' ? perms.canEditSummary : perms.canEditRemediation;
  if (!allowed) {
    throw new ForbiddenError();
  }
  assertEditable(audit);

  const { provider, reason } = await availability(options.orgId);
  if (!provider) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message:
        reason === 'org_setting_off'
          ? 'AI assist is switched off for this organization. An owner can switch it on in Settings.'
          : 'AI assist is not set up on this server.',
    });
  }

  const findings = await repos.findings.listByAudit(options.orgId, audit.id);
  const titles = areaTitles(audit);
  let prompt;
  let finding: FindingRow | undefined;
  if (options.input.target === 'summary_overview') {
    if (audit.summaryOverview && !audit.summaryOverviewIsAiDraft) {
      throw new ApiError({
        code: 'CONFLICT',
        status: 409,
        message:
          'The summary overview was written by a person. Clear it before drafting a new one.',
      });
    }
    prompt = buildSummaryOverviewPrompt(
      auditContext(audit),
      findings.filter(isReportable).map((f) => findingContext(f, titles)),
    );
  } else {
    const findingId = options.input.findingId;
    finding = findings.find((f) => f.id === findingId);
    if (!finding) {
      throw new NotFoundError('Finding not found');
    }
    if (finding.remediation && !finding.remediationIsAiDraft) {
      throw new ApiError({
        code: 'CONFLICT',
        status: 409,
        message: `The remediation for ${finding.code} was written by a person. Clear it before drafting a new one.`,
      });
    }
    prompt = buildRemediationPrompt(auditContext(audit), findingContext(finding, titles));
  }

  const decision = await draftLimiter.consume(`${options.orgId}:${options.actorUserId}`);
  if (!decision.allowed) {
    throw new RateLimitedError(
      decision.retryAfterSeconds,
      'You have drafted a lot of text in the last hour. Try again later.',
    );
  }

  let text: string;
  let model: string;
  try {
    const result = await provider.generate(prompt);
    text = cleanAiDraftText(result.text);
    model = result.model;
  } catch (error) {
    if (error instanceof AiProviderError) {
      throw new ApiError({ code: 'SERVICE_UNAVAILABLE', status: 503, message: error.message });
    }
    throw error;
  }
  if (text.length === 0) {
    throw new ApiError({
      code: 'SERVICE_UNAVAILABLE',
      status: 503,
      message: 'The AI service returned no usable text. Try again.',
    });
  }

  let updatedAudit = audit;
  if (options.input.target === 'summary_overview') {
    await repos.audits.update(
      options.orgId,
      audit.id,
      { summaryOverview: text, summaryOverviewIsAiDraft: true },
      { requireEditableAudit: true },
    );
    updatedAudit = await repos.audits.getById(options.orgId, audit.id);
  } else if (finding) {
    await repos.findings.update(
      options.orgId,
      finding.id,
      { remediation: text, remediationIsAiDraft: true },
      { requireEditableAudit: true },
    );
  }

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.AI_DRAFT_GENERATED,
    entityType: finding ? ActivityEntityType.FINDING : ActivityEntityType.AUDIT,
    entityId: finding ? finding.id : audit.id,
    clientIp: options.clientIp,
    meta: {
      auditId: audit.id,
      target: options.input.target,
      provider: provider.name,
      model,
      ...(finding ? { code: finding.code } : {}),
    },
  });

  return {
    aiDrafts: await loadState({
      orgId: options.orgId,
      audit: updatedAudit,
      actorRole: options.actorRole,
      actorUserId: options.actorUserId,
      reason,
    }),
  };
}

/**
 * Approves, discards or (summary only) edits AI-drafted text. Approving and editing drop the
 * "AI draft" mark; the text is then the person's own and counts as reviewed for publishing.
 */
export async function reviewAiDraftForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: AiDraftReviewInput;
}): Promise<{ readonly aiDrafts: AiDraftStateDto }> {
  const repos = getRepositories();
  const audit = await repos.audits.getById(options.orgId, options.auditId);
  const perms = permissions(audit, options.actorRole, options.actorUserId);
  const input = options.input;
  const allowed =
    input.target === 'summary_overview' ? perms.canEditSummary : perms.canEditRemediation;
  if (!allowed) {
    throw new ForbiddenError();
  }
  assertEditable(audit);

  if (input.target === 'summary_overview') {
    if (input.action === 'approve' && !audit.summaryOverviewIsAiDraft) {
      throw new ApiError({
        code: 'CONFLICT',
        status: 409,
        message: 'The summary overview is not an AI draft.',
      });
    }
    await repos.audits.update(
      options.orgId,
      audit.id,
      input.action === 'edit'
        ? { summaryOverview: input.text }
        : input.action === 'approve'
          ? { summaryOverviewIsAiDraft: false }
          : { summaryOverview: null },
      { requireEditableAudit: true },
    );
  } else {
    const findingId = input.findingId;
    const finding = (await repos.findings.listByAudit(options.orgId, audit.id)).find(
      (f) => f.id === findingId,
    );
    if (!finding) {
      throw new NotFoundError('Finding not found');
    }
    if (!finding.remediationIsAiDraft) {
      throw new ApiError({
        code: 'CONFLICT',
        status: 409,
        message: `The remediation for ${finding.code} is not an AI draft.`,
      });
    }
    await repos.findings.update(
      options.orgId,
      finding.id,
      input.action === 'approve' ? { remediationIsAiDraft: false } : { remediation: null },
      { requireEditableAudit: true },
    );
  }

  const { reason } = await availability(options.orgId);
  return {
    aiDrafts: await loadState({
      orgId: options.orgId,
      audit: await repos.audits.getById(options.orgId, audit.id),
      actorRole: options.actorRole,
      actorUserId: options.actorUserId,
      reason,
    }),
  };
}
