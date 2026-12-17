import { z } from 'zod';

import { SeCampaignTypeSchema, type SeCampaignType } from './enums.js';
import {
  campaignRates,
  MAX_CAMPAIGN_COUNT,
  SeCampaignMetricsSchema,
  type SeCampaignMetrics,
  type SeCampaignRates,
} from './modules.js';
import { type ResolvedProfile } from './profile.js';
import { MAX_LONG_TEXT_LENGTH } from './schemas.js';
import { SeCampaignApprovalSchema, type SeCampaignApproval } from './status.js';

const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Returns `true` when the resolved profile enables the Social Engineering Campaigns module
 * (`FR-99`, `PLAN 5.9`), avoiding hardcoded party/objective checks.
 */
export function doesProfileIncludeSeCampaigns(profile: Pick<ResolvedProfile, 'modules'>): boolean {
  return profile.modules.includes('social_engineering_campaigns');
}

/**
 * Strict aggregate-only request schema for `POST /api/v1/audits/:id/se-campaigns` (`FR-99`, `PLAN 5.9`).
 * Rejects unknown keys (such as individual recipient lists or names), enforces `startAt <= endAt`,
 * blocks `metrics` unless valid `approval` is supplied, and enforces `metrics.sent <= populationSize`.
 */
export const CreateSeCampaignInputBaseSchema = z.strictObject({
  type: SeCampaignTypeSchema,
  populationSize: z.number().int().min(1).max(MAX_CAMPAIGN_COUNT),
  approval: SeCampaignApprovalSchema.nullable().optional(),
  startAt: isoDateOrDateTime.nullable().optional(),
  endAt: isoDateOrDateTime.nullable().optional(),
  metrics: SeCampaignMetricsSchema.nullable().optional(),
  notes: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
});

export const CreateSeCampaignInputSchema = CreateSeCampaignInputBaseSchema.superRefine(
  (val, ctx) => {
    if (
      typeof val.startAt === 'string' &&
      typeof val.endAt === 'string' &&
      Date.parse(val.endAt) < Date.parse(val.startAt)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['endAt'],
        message: 'endAt must not be earlier than startAt',
      });
    }
    if (val.metrics !== undefined && val.metrics !== null) {
      if (val.approval === undefined || val.approval === null) {
        ctx.addIssue({
          code: 'custom',
          path: ['metrics'],
          message:
            'Social engineering campaign approval with signed evidence is required before recording metrics',
        });
      }
      if (val.metrics.sent > val.populationSize) {
        ctx.addIssue({
          code: 'custom',
          path: ['metrics', 'sent'],
          message: 'sent cannot exceed populationSize',
        });
      }
      if (
        val.metrics.populationSize !== undefined &&
        val.metrics.populationSize !== val.populationSize
      ) {
        ctx.addIssue({
          code: 'custom',
          path: ['metrics', 'populationSize'],
          message: 'metrics.populationSize must match campaign populationSize',
        });
      }
    }
  },
);
export const CreateSeCampaignInput = CreateSeCampaignInputSchema;
export type CreateSeCampaignInput = z.output<typeof CreateSeCampaignInputSchema>;
export type CreateSeCampaignRequestInput = z.input<typeof CreateSeCampaignInputSchema>;

/**
 * Strict aggregate-only request schema for `PATCH /api/v1/se-campaigns/:id` (`FR-99`, `PLAN 5.9`).
 */
export const UpdateSeCampaignInputBaseSchema = z.strictObject({
  type: SeCampaignTypeSchema.optional(),
  populationSize: z.number().int().min(1).max(MAX_CAMPAIGN_COUNT).optional(),
  approval: SeCampaignApprovalSchema.nullable().optional(),
  startAt: isoDateOrDateTime.nullable().optional(),
  endAt: isoDateOrDateTime.nullable().optional(),
  metrics: SeCampaignMetricsSchema.nullable().optional(),
  notes: z.string().trim().max(MAX_LONG_TEXT_LENGTH).nullable().optional(),
});

export const UpdateSeCampaignInputSchema = UpdateSeCampaignInputBaseSchema.superRefine(
  (val, ctx) => {
    const hasAnyField =
      val.type !== undefined ||
      val.populationSize !== undefined ||
      val.approval !== undefined ||
      val.startAt !== undefined ||
      val.endAt !== undefined ||
      val.metrics !== undefined ||
      val.notes !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one social engineering campaign field must be provided',
      });
    }
    if (
      typeof val.startAt === 'string' &&
      typeof val.endAt === 'string' &&
      Date.parse(val.endAt) < Date.parse(val.startAt)
    ) {
      ctx.addIssue({
        code: 'custom',
        path: ['endAt'],
        message: 'endAt must not be earlier than startAt',
      });
    }
  },
);
export const UpdateSeCampaignInput = UpdateSeCampaignInputSchema;
export type UpdateSeCampaignInput = z.output<typeof UpdateSeCampaignInputSchema>;
export type UpdateSeCampaignRequestInput = z.input<typeof UpdateSeCampaignInputSchema>;

/**
 * Extracts the evidence document ID from a validated `SeCampaignApproval` record.
 */
export function extractSeCampaignApprovalEvidenceId(
  approval: SeCampaignApproval | null | undefined,
): string | null {
  if (!approval) {
    return null;
  }
  const raw = approval.evidenceId ?? approval.documentEvidenceId;
  return typeof raw === 'string' && raw.trim().length > 0 ? raw.trim() : null;
}

/**
 * Normalizes a `SeCampaignApproval` object so `evidenceId` is always populated consistently.
 */
export function normalizeSeCampaignApproval(approval: SeCampaignApproval): SeCampaignApproval {
  const evidenceId = extractSeCampaignApprovalEvidenceId(approval);
  return Object.freeze({
    name: approval.name.trim(),
    role: approval.role.trim(),
    date: approval.date,
    ...(evidenceId ? { evidenceId } : {}),
  });
}

/**
 * Safely parses a stored `SocialEngineeringCampaign.approval` JSON column (`{}` when unapproved).
 */
export function parseStoredSeCampaignApproval(raw: unknown): SeCampaignApproval | null {
  if (!isPlainRecord(raw)) {
    return null;
  }
  const normalized = {
    ...raw,
    ...(Object.hasOwn(raw, 'date') && raw['date'] instanceof Date
      ? { date: raw['date'].toISOString() }
      : {}),
  };
  const parsed = SeCampaignApprovalSchema.safeParse(normalized);
  return parsed.success ? normalizeSeCampaignApproval(parsed.data) : null;
}

/**
 * Returns `true` iff `rawApproval` satisfies `SeCampaignApprovalSchema` (`FR-99`, `PLAN 5.9`).
 */
export function isSeCampaignApproved(rawApproval: unknown): boolean {
  return parseStoredSeCampaignApproval(rawApproval) !== null;
}

/**
 * Safely parses a stored `SocialEngineeringCampaign.metrics` JSON column (`{}` when not yet recorded).
 */
export function parseStoredSeCampaignMetrics(raw: unknown): SeCampaignMetrics | null {
  if (!isPlainRecord(raw) || Object.keys(raw).length === 0) {
    return null;
  }
  const parsed = SeCampaignMetricsSchema.safeParse(raw);
  return parsed.success ? parsed.data : null;
}

/**
 * Computes funnel percentage rates via `campaignRates` when valid aggregate metrics are present,
 * or `null` when metrics have not been recorded yet.
 */
export function computeSeCampaignRatesOrNull(
  metrics: SeCampaignMetrics | null | undefined,
): SeCampaignRates | null {
  if (!metrics) {
    return null;
  }
  return campaignRates(metrics);
}

export interface SeCampaignSummary {
  readonly total: number;
  readonly approved: number;
  readonly unapproved: number;
  readonly measured: number;
  readonly byType: Readonly<Record<SeCampaignType, number>>;
}

export function summarizeSeCampaigns(
  campaigns: ReadonlyArray<{
    readonly type: SeCampaignType;
    readonly isApproved: boolean;
    readonly metrics: SeCampaignMetrics | null;
  }>,
): SeCampaignSummary {
  const byType: Record<SeCampaignType, number> = {
    PHISHING: 0,
    VISHING: 0,
    SMISHING: 0,
    PHYSICAL: 0,
    PRETEXTING: 0,
  };
  let approved = 0;
  let measured = 0;
  for (const camp of campaigns) {
    byType[camp.type] += 1;
    if (camp.isApproved) {
      approved += 1;
    }
    if (camp.metrics !== null) {
      measured += 1;
    }
  }
  return Object.freeze({
    total: campaigns.length,
    approved,
    unapproved: campaigns.length - approved,
    measured,
    byType: Object.freeze(byType),
  });
}
