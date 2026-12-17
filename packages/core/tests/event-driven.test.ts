import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActivityAction,
  AuditProfilesConfigSchema,
  CreateTimelineEntryInputSchema,
  describeAuditActivityEntry,
  doesEventTriggerRequireRootCause,
  doesProfileIncludeTimeline,
  doesProfileIncludeTriggerEvent,
  doesProfileRequireIncidentRootCause,
  extractEventDrivenDetails,
  MAX_LONG_TEXT_LENGTH,
  resolveProfile,
  UpdateTimelineEntryInputSchema,
  validateAuditDetails,
} from '../src/index.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const PROFILES_YAML = readFileSync(
  resolve(THIS_DIR, '../../../content/audit-profiles.yaml'),
  'utf8',
);
const PROFILES_CONFIG = AuditProfilesConfigSchema.parse(parse(PROFILES_YAML));

describe('Task 5.11 — Event-driven trigger, deadline status, root cause & timeline helpers (FR-101)', () => {
  it('detects trigger_event, timeline, and root_cause_recorded_for_incidents from resolved profile', () => {
    const eventProfile = resolveProfile(PROFILES_CONFIG, 'INTERNAL', ['EVENT_DRIVEN']);
    expect(doesProfileIncludeTriggerEvent(eventProfile)).toBe(true);
    expect(doesProfileIncludeTimeline(eventProfile)).toBe(true);
    expect(doesProfileRequireIncidentRootCause(eventProfile)).toBe(true);

    const vulnProfile = resolveProfile(PROFILES_CONFIG, 'INTERNAL', [
      'VULNERABILITY_CONFIGURATION',
    ]);
    expect(doesProfileIncludeTriggerEvent(vulnProfile)).toBe(false);
    expect(doesProfileIncludeTimeline(vulnProfile)).toBe(false);
    expect(doesProfileRequireIncidentRootCause(vulnProfile)).toBe(false);
  });

  it('extracts trigger, overdue/due-soon/on-track deadline status, root cause, and lessons learned', () => {
    const now = new Date('2026-12-17T12:00:00.000Z');

    const overdueIncident = extractEventDrivenDetails(
      {
        EVENT_DRIVEN: {
          trigger: 'SECURITY_INCIDENT',
          triggerDate: '2026-11-01',
          deadline: '2026-11-15',
          triggerReference: 'INC-2026-441',
          rootCause: 'Leaked CI deploy token lacked IP restriction.',
          lessonsLearned: 'Rotate short-lived OIDC tokens per workflow.',
        },
      },
      now,
    );
    expect(overdueIncident.trigger).toBe('SECURITY_INCIDENT');
    expect(overdueIncident.deadlineStatus).toBe('OVERDUE');
    expect(overdueIncident.requiresRootCause).toBe(true);
    expect(overdueIncident.rootCause).toBe('Leaked CI deploy token lacked IP restriction.');
    expect(overdueIncident.lessonsLearned).toBe('Rotate short-lived OIDC tokens per workflow.');

    expect(doesEventTriggerRequireRootCause('SECURITY_INCIDENT')).toBe(true);
    expect(doesEventTriggerRequireRootCause('DATA_BREACH')).toBe(true);
    expect(doesEventTriggerRequireRootCause('MAJOR_CHANGE_OR_RELEASE')).toBe(false);
  });

  it('validates optional rootCause and lessonsLearned inside objectiveDetails.EVENT_DRIVEN', () => {
    const eventProfile = resolveProfile(PROFILES_CONFIG, 'INTERNAL', ['EVENT_DRIVEN']);
    const baseParty = {
      purpose: 'ROUTINE_CONTROL_CHECK',
      independenceNote: 'Independent security review.',
    };

    const validResult = validateAuditDetails(eventProfile, baseParty, {
      EVENT_DRIVEN: {
        trigger: 'DATA_BREACH',
        triggerDate: '2026-12-01',
        deadline: '2026-12-20',
        rootCause: 'Misconfigured public S3 export bucket.',
        lessonsLearned: 'Enforce organization-wide S3 Block Public Access SCP.',
      },
    });
    expect(validResult.valid).toBe(true);

    const nonStringRootCause = validateAuditDetails(eventProfile, baseParty, {
      EVENT_DRIVEN: {
        trigger: 'DATA_BREACH',
        triggerDate: '2026-12-01',
        deadline: '2026-12-20',
        rootCause: 12345,
      },
    });
    expect(nonStringRootCause.valid).toBe(false);
    expect(nonStringRootCause.fieldErrors.rootCause).toContain('must be a string');

    const oversizedLessons = validateAuditDetails(eventProfile, baseParty, {
      EVENT_DRIVEN: {
        trigger: 'DATA_BREACH',
        triggerDate: '2026-12-01',
        deadline: '2026-12-20',
        lessonsLearned: 'x'.repeat(MAX_LONG_TEXT_LENGTH + 1),
      },
    });
    expect(oversizedLessons.valid).toBe(false);
  });

  it('validates timeline entry create/update schemas and formats timeline activity entries', () => {
    const created = CreateTimelineEntryInputSchema.parse({
      at: '2026-12-01T08:15:00.000Z',
      description: '  SIEM alert triggered on anomalous S3 GetObject burst  ',
      source: 'CloudTrail / SIEM',
      evidenceIds: ['ev-1'],
    });
    expect(created.description).toBe('SIEM alert triggered on anomalous S3 GetObject burst');
    expect(
      CreateTimelineEntryInputSchema.safeParse({
        at: 'not-a-date',
        description: 'Bad date',
      }).success,
    ).toBe(false);
    expect(UpdateTimelineEntryInputSchema.safeParse({}).success).toBe(false);

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.TIMELINE_ENTRY_CREATED,
        entityType: 'TimelineEntry',
        actorName: 'Auditor Sam',
        meta: { source: 'CloudTrail' },
      }),
    ).toBe('Auditor Sam added a timeline entry (CloudTrail)');
  });
});
