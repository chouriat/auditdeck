import { z } from 'zod';

import {
  EventTrigger,
  EventTriggerSchema,
  GateKey,
  ModuleKey,
  type DeadlineStatus,
  type EventTrigger as EventTriggerType,
} from './enums.js';
import { deadlineStatus } from './modules.js';
import { type ResolvedProfile } from './profile.js';
import { MAX_LIST_ITEMS, MAX_LONG_TEXT_LENGTH, MAX_SHORT_TEXT_LENGTH } from './schemas.js';

const shortString = z.string().trim().min(1).max(MAX_SHORT_TEXT_LENGTH);
const longTextString = z.string().trim().min(1).max(MAX_LONG_TEXT_LENGTH);
const isoDateOrDateTime = z
  .union([z.iso.datetime(), z.iso.date()])
  .refine((val) => !Number.isNaN(Date.parse(val)), {
    message: 'Must be a valid ISO-8601 date or timestamp',
  });

/**
 * Returns `true` when the resolved audit profile includes the `trigger_event` module (`FR-101`).
 */
export function doesProfileIncludeTriggerEvent(profile: Pick<ResolvedProfile, 'modules'>): boolean {
  return profile.modules.includes(ModuleKey.trigger_event);
}

/**
 * Returns `true` when the resolved audit profile includes the `timeline` module (`FR-101`).
 */
export function doesProfileIncludeTimeline(profile: Pick<ResolvedProfile, 'modules'>): boolean {
  return profile.modules.includes(ModuleKey.timeline);
}

/**
 * Returns `true` when the resolved audit profile enforces `root_cause_recorded_for_incidents`
 * (`FR-101`, `PLAN 5.11`).
 */
export function doesProfileRequireIncidentRootCause(
  profile: Pick<ResolvedProfile, 'publishGates'>,
): boolean {
  return profile.publishGates.includes(GateKey.root_cause_recorded_for_incidents);
}

/**
 * Returns `true` for incident triggers (`SECURITY_INCIDENT` or `DATA_BREACH`) that require a
 * recorded root cause before publishing (`FR-101`, `PLAN 5.11`).
 */
export function doesEventTriggerRequireRootCause(
  trigger: EventTriggerType | null | undefined,
): boolean {
  return trigger === EventTrigger.SECURITY_INCIDENT || trigger === EventTrigger.DATA_BREACH;
}

export interface ExtractedEventDrivenDetails {
  readonly trigger: EventTriggerType | null;
  readonly triggerDate: string | null;
  readonly triggerReference: string | null;
  readonly deadline: string | null;
  readonly deadlineStatus: DeadlineStatus | null;
  readonly rootCause: string | null;
  readonly lessonsLearned: string | null;
  readonly requiresRootCause: boolean;
}

function readTrimmedStringOrNull(
  bucket: Readonly<Record<string, unknown>>,
  key: string,
): string | null {
  if (!Object.hasOwn(bucket, key)) {
    return null;
  }
  const raw = bucket[key];
  if (typeof raw !== 'string') {
    return null;
  }
  const trimmed = raw.trim();
  return trimmed.length > 0 ? trimmed : null;
}

/**
 * Extracts validated event-driven trigger, deadline, UTC `deadlineStatus`, `rootCause`, and
 * `lessonsLearned` from `objectiveDetails` (`FR-101`, `PLAN 5.11`).
 */
export function extractEventDrivenDetails(
  objectiveDetails: unknown,
  now: Date = new Date(),
): ExtractedEventDrivenDetails {
  let bucket: Readonly<Record<string, unknown>> = {};
  if (
    typeof objectiveDetails === 'object' &&
    objectiveDetails !== null &&
    !Array.isArray(objectiveDetails)
  ) {
    const record = objectiveDetails as Record<string, unknown>;
    if (
      Object.hasOwn(record, 'EVENT_DRIVEN') &&
      typeof record.EVENT_DRIVEN === 'object' &&
      record.EVENT_DRIVEN !== null &&
      !Array.isArray(record.EVENT_DRIVEN)
    ) {
      bucket = record.EVENT_DRIVEN as Record<string, unknown>;
    } else {
      bucket = record;
    }
  }

  const rawTrigger = readTrimmedStringOrNull(bucket, 'trigger');
  const parsedTrigger = rawTrigger !== null ? EventTriggerSchema.safeParse(rawTrigger) : null;
  const trigger = parsedTrigger && parsedTrigger.success ? parsedTrigger.data : null;

  const triggerDate = readTrimmedStringOrNull(bucket, 'triggerDate');
  const triggerReference = readTrimmedStringOrNull(bucket, 'triggerReference');
  const deadline = readTrimmedStringOrNull(bucket, 'deadline');
  let computedDeadlineStatus: DeadlineStatus | null = null;
  if (deadline !== null) {
    try {
      computedDeadlineStatus = deadlineStatus(deadline, now);
    } catch {
      computedDeadlineStatus = null;
    }
  }

  const rootCause = readTrimmedStringOrNull(bucket, 'rootCause');
  const lessonsLearned = readTrimmedStringOrNull(bucket, 'lessonsLearned');

  return Object.freeze({
    trigger,
    triggerDate,
    triggerReference,
    deadline,
    deadlineStatus: computedDeadlineStatus,
    rootCause,
    lessonsLearned,
    requiresRootCause: doesEventTriggerRequireRootCause(trigger),
  });
}

// ---- Chronological timeline schemas (`POST /api/v1/audits/:id/timeline`, `PATCH /api/v1/timeline/:id`) ----

export const CreateTimelineEntryInputSchema = z.strictObject({
  at: isoDateOrDateTime,
  description: longTextString,
  source: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  evidenceIds: z.array(shortString).max(MAX_LIST_ITEMS).default([]),
});
export const CreateTimelineEntryInput = CreateTimelineEntryInputSchema;
export type CreateTimelineEntryInput = z.output<typeof CreateTimelineEntryInputSchema>;
export type CreateTimelineEntryRequestInput = z.input<typeof CreateTimelineEntryInputSchema>;

export const UpdateTimelineEntryInputBaseSchema = z.strictObject({
  at: isoDateOrDateTime.optional(),
  description: longTextString.optional(),
  source: z.string().trim().max(MAX_SHORT_TEXT_LENGTH).nullable().optional(),
  evidenceIds: z.array(shortString).max(MAX_LIST_ITEMS).optional(),
});

export const UpdateTimelineEntryInputSchema = UpdateTimelineEntryInputBaseSchema.superRefine(
  (val, ctx) => {
    const hasAnyField =
      val.at !== undefined ||
      val.description !== undefined ||
      val.source !== undefined ||
      val.evidenceIds !== undefined;
    if (!hasAnyField) {
      ctx.addIssue({
        code: 'custom',
        message: 'At least one timeline entry field must be provided',
      });
    }
  },
);
export const UpdateTimelineEntryInput = UpdateTimelineEntryInputSchema;
export type UpdateTimelineEntryInput = z.output<typeof UpdateTimelineEntryInputSchema>;
export type UpdateTimelineEntryRequestInput = z.input<typeof UpdateTimelineEntryInputSchema>;
