import { describe, expect, it } from 'vitest';

import {
  AuditObjective,
  AuditParty,
  buildAuditWizardPreview,
  EventTrigger,
  extractProfileEventTrigger,
  extractProfileFrameworkKeys,
  extractReferencedEvidenceIdsFromAuditInput,
  normalizeWizardDetailsForProfile,
  resolveProfile,
  TargetType,
  validateAuditDetails,
  validateWizardAuditeeSelection,
} from '../src/index.js';
import { getRealLoadedContent } from './fixtures/report-fixtures.js';

describe('Audit wizard pure helpers (FR-30, FR-90..FR-93 / PLAN 4.1)', () => {
  const loaded = getRealLoadedContent();

  it('normalizes party auditee field, buckets objective details, and validates auditeeIsSelf', () => {
    const extProfile = resolveProfile(loaded.auditProfiles, AuditParty.EXTERNAL, [
      AuditObjective.COMPLIANCE,
    ]);
    const intProfile = resolveProfile(loaded.auditProfiles, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    expect(validateWizardAuditeeSelection(intProfile, { isSelf: true })).toBeNull();
    expect(validateWizardAuditeeSelection(intProfile, { isSelf: false })).toMatch(
      /own organization/,
    );
    expect(validateWizardAuditeeSelection(extProfile, { isSelf: false })).toBeNull();
    expect(validateWizardAuditeeSelection(extProfile, { isSelf: true })).toMatch(
      /external supplier or client/,
    );

    // Auto-fills partyDetails.auditee from auditeeId and buckets flat frameworks under COMPLIANCE
    const normalized = normalizeWizardDetailsForProfile(
      extProfile,
      'auditee-client-1',
      {
        assessorFirm: 'Veritas LLP',
        accreditation: 'ISO_CERTIFICATION_BODY',
        engagementType: 'ISO27001_STAGE2',
        independenceDeclaration: 'Confirmed independent.',
        periodUnderReview: { start: '2025-01-01', end: '2025-12-31' },
      },
      {
        frameworks: ['ISO27001-2022'],
      },
    );
    expect(normalized.mismatchFieldErrors).toEqual({});
    expect(normalized.partyDetails.auditee).toBe('auditee-client-1');
    expect(normalized.objectiveDetails).toEqual({
      COMPLIANCE: {
        frameworks: ['ISO27001-2022'],
      },
    });
    expect(
      validateAuditDetails(extProfile, normalized.partyDetails, normalized.objectiveDetails).valid,
    ).toBe(true);

    // Flags contradictory partyDetails.auditee
    const mismatched = normalizeWizardDetailsForProfile(
      extProfile,
      'auditee-client-1',
      { auditee: 'auditee-other' },
      {},
    );
    expect(mismatched.mismatchFieldErrors.auditee).toMatch(/match/);
  });

  it('extracts frameworks, event triggers, and referenced evidence IDs strictly from profile field types', () => {
    const profile = resolveProfile(loaded.auditProfiles, AuditParty.EXTERNAL, [
      AuditObjective.COMPLIANCE,
      AuditObjective.PENETRATION_SOCIAL_ENGINEERING,
      AuditObjective.EVENT_DRIVEN,
    ]);

    const objectiveDetails = {
      COMPLIANCE: { frameworks: ['ISO27001-2022', 'SOC2'] },
      EVENT_DRIVEN: {
        trigger: EventTrigger.SECURITY_INCIDENT,
        triggerDate: '2026-12-01',
        deadline: '2026-12-20',
      },
      PENETRATION_SOCIAL_ENGINEERING: {
        testApproach: 'GREY_BOX',
        rulesOfEngagement: {
          allowedTechniques: ['Authenticated API testing'],
          emergencyStopContact: 'soc@example.test',
          dataHandling: 'Purge within 14 days',
          signedBy: 'CISO',
          signedDate: '2026-11-30',
          documentEvidenceId: 'ev-roe-1',
        },
      },
    };

    expect(extractProfileFrameworkKeys(profile, {}, objectiveDetails)).toEqual([
      'ISO27001-2022',
      'SOC2',
    ]);
    expect(extractProfileEventTrigger(profile, {}, objectiveDetails)).toBe(
      EventTrigger.SECURITY_INCIDENT,
    );
    expect(
      extractReferencedEvidenceIdsFromAuditInput({
        profile,
        partyDetails: {},
        objectiveDetails,
        authorization: {
          name: 'CEO',
          role: 'Chief Executive Officer',
          date: '2026-11-29',
          documentEvidenceId: 'ev-auth-1',
        },
      }),
    ).toEqual(['ev-auth-1', 'ev-roe-1']);
  });

  it('builds wizard previews with formatted titles, per-area item counts, and event-driven trigger filtering', () => {
    const webTemplate = loaded.templates.find((t) => t.key === 'web-app-security-audit')!;
    const eventTemplate = loaded.templates.find((t) => t.key === 'event-driven-review')!;

    // 1. Internal website vulnerability audit excludes MOBILE_*-only items (SC-07, EH-06)
    const webPreview = buildAuditWizardPreview({
      config: loaded.auditProfiles,
      party: AuditParty.INTERNAL,
      objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
      auditeeName: 'Acme Corp',
      targets: [{ name: 'Acme Portal', type: TargetType.WEBSITE }],
      templates: [webTemplate],
    });
    expect(webPreview.defaultTitle).toBe('Website Security Audit Checklist for Acme Portal');
    expect(webPreview.templateSummaries).toHaveLength(1);
    expect(webPreview.templateSummaries[0]?.areas).toHaveLength(10);
    expect(webPreview.items.some((i) => i.itemKey === 'SC-07' || i.itemKey === 'EH-06')).toBe(
      false,
    );

    // 2. Event-driven SECURITY_INCIDENT keeps only EVI items and marks EVC/EVR as No applicable items
    const incidentPreview = buildAuditWizardPreview({
      config: loaded.auditProfiles,
      party: AuditParty.INTERNAL,
      objectives: [AuditObjective.EVENT_DRIVEN],
      auditeeName: 'Acme Corp',
      targets: [
        { name: 'Acme Corp', type: TargetType.ORGANIZATION },
        { name: 'Acme Portal', type: TargetType.WEBSITE },
      ],
      templates: [eventTemplate],
      objectiveDetails: {
        EVENT_DRIVEN: {
          trigger: EventTrigger.SECURITY_INCIDENT,
        },
      },
    });
    expect(incidentPreview.trigger).toBe(EventTrigger.SECURITY_INCIDENT);
    expect(incidentPreview.items.every((i) => i.areaKey === 'EVI')).toBe(true);
    const evcSummary = incidentPreview.templateSummaries[0]?.areas.find((a) => a.areaKey === 'EVC');
    expect(evcSummary?.itemCount).toBe(0);
    expect(evcSummary?.hasApplicableItems).toBe(false);
    expect(evcSummary?.emptyStateLabel).toBe('No applicable items');
  });
});
