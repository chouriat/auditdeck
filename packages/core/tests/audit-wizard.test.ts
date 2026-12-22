import { describe, expect, it } from 'vitest';

import {
  AuditObjective,
  AuditParty,
  buildAuditWizardPreview,
  buildFollowUpWizardPrefill,
  EventTrigger,
  extractProfileEventTrigger,
  extractProfileFrameworkKeys,
  extractReferencedEvidenceIdsFromAuditInput,
  ItemResult,
  normalizeWizardDetailsForProfile,
  resolveProfile,
  ScheduledAuditKind,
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

  it('builds follow-up wizard prefill preserving target(s), profile details, templates, and failed items only (PLAN 6.3)', () => {
    const prefill = buildFollowUpWizardPrefill({
      followUpId: 'sched_01',
      kind: ScheduledAuditKind.RETEST,
      dueDate: new Date('2027-01-22T00:00:00.000Z'),
      scheduledTarget: {
        id: 'tgt_portal',
        auditeeId: 'auditee_self',
        auditeeIsSelf: true,
      },
      sourceAudit: {
        id: 'audit_src_01',
        title: '🔒 Website Security Audit Checklist for Portal',
        auditeeId: 'auditee_self',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        targetIds: ['tgt_portal', 'tgt_api'],
        templateVersionIds: ['tpl_ver_web_v1'],
        templateKeys: ['web-app-security-audit'],
        partyDetails: {
          purpose: 'ROUTINE',
          independenceNote: 'Independent internal security team.',
        },
        objectiveDetails: {
          VULNERABILITY_CONFIGURATION: {
            baselines: ['OWASP ASVS 5.0 L2'],
          },
        },
        scope: {
          inScope: ['https://portal.example.test', 'https://api.example.test'],
          outOfScope: ['https://legacy.example.test'],
        },
        authorization: {
          name: 'Alex Owner',
          role: 'CISO',
          date: '2026-12-15',
        },
        items: [
          {
            itemKey: 'IG-01',
            areaKey: 'IG',
            templateKey: 'web-app-security-audit',
            title: 'Fingerprint server banners',
            result: ItemResult.PASS,
          },
          {
            itemKey: 'AC-03',
            areaKey: 'AC',
            templateKey: 'web-app-security-audit',
            title: 'Enforce organization-scoped object access',
            result: ItemResult.FAIL,
          },
          {
            itemKey: 'SM-01',
            areaKey: 'SM',
            templateKey: 'web-app-security-audit',
            title: 'Cookie Secure and HttpOnly attributes',
            result: ItemResult.PARTIAL,
          },
          {
            itemKey: 'CUST-01',
            areaKey: 'AC',
            templateKey: 'web-app-security-audit',
            title: 'Custom tenant header check',
            result: ItemResult.FAIL,
            isCustom: true,
          },
        ],
      },
    });

    expect(prefill.followUpId).toBe('sched_01');
    expect(prefill.kind).toBe('RETEST');
    expect(prefill.auditeeId).toBe('auditee_self');
    expect(prefill.targetIds).toEqual(['tgt_portal', 'tgt_api']);
    expect(prefill.party).toBe('INTERNAL');
    expect(prefill.objectives).toEqual(['VULNERABILITY_CONFIGURATION']);
    expect(prefill.templateVersionIds).toEqual(['tpl_ver_web_v1']);
    expect(prefill.suggestedTitle).toBe('🔒 Website Security Audit Checklist for Portal — Re-test');
    expect(prefill.authorization).toEqual({ name: 'Alex Owner', role: 'CISO' });
    expect(prefill.scope).toEqual({
      inScope: ['https://portal.example.test', 'https://api.example.test'],
      outOfScope: ['https://legacy.example.test'],
    });
    expect(prefill.failedItemKeys).toEqual(['AC-03', 'CUST-01']);
    expect(prefill.failedItems).toEqual([
      {
        itemKey: 'AC-03',
        areaKey: 'AC',
        templateKey: 'web-app-security-audit',
        title: 'Enforce organization-scoped object access',
        isCustom: false,
      },
      {
        itemKey: 'CUST-01',
        areaKey: 'AC',
        templateKey: 'web-app-security-audit',
        title: 'Custom tenant header check',
        isCustom: true,
      },
    ]);
  });

  it('drops signedBy, signedDate, and documentEvidenceId from rulesOfEngagement in buildFollowUpWizardPrefill (Task 10.2 / FR-111)', () => {
    const prefill = buildFollowUpWizardPrefill({
      followUpId: 'sched_retest_pentest',
      kind: 'RETEST',
      dueDate: '2027-01-15',
      scheduledTarget: {
        id: 'tgt_api',
        auditeeId: 'auditee_self',
        auditeeIsSelf: true,
      },
      sourceAudit: {
        id: 'audit_pentest_src',
        title: 'Portal Penetration Test',
        auditeeId: 'auditee_self',
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
        targetIds: ['tgt_api'],
        templateVersionIds: ['tpl_ver_wstg_v1'],
        templateKeys: ['owasp-wstg-4-2'],
        partyDetails: {
          purpose: 'ROUTINE_CONTROL_CHECK',
          independenceNote: 'Dedicated offensive security team.',
        },
        objectiveDetails: {
          PENETRATION_SOCIAL_ENGINEERING: {
            testApproach: 'GREY_BOX',
            rulesOfEngagement: {
              allowedTechniques: ['Authenticated OWASP WSTG testing'],
              forbiddenTechniques: ['Volumetric DoS'],
              sourceIps: ['198.51.100.10/32'],
              testingWindows: 'Weekdays 09:00-17:00 UTC',
              emergencyStopContact: 'soc@example.test',
              dataHandling: 'Purge artifacts within 7 days.',
              thirdPartyPermission: 'Hosting authorization #HP-42',
              stopConditions: 'Stop on emergency contact request.',
              signedBy: 'Dana Director, VP Security',
              signedDate: '2026-12-17',
              documentEvidenceId: 'ev_prior_signed_roe',
            },
          },
        },
        scope: {
          inScope: ['https://api.portal.example.test'],
          outOfScope: [],
          windowStart: '2026-12-18',
          windowEnd: '2026-12-22',
        },
        authorization: {
          name: 'Dana Director',
          role: 'VP Security',
          date: '2026-12-16',
        },
        items: [],
      },
    });

    const pentestDetails = prefill.objectiveDetails['PENETRATION_SOCIAL_ENGINEERING'] as Record<
      string,
      unknown
    >;
    const roe = pentestDetails['rulesOfEngagement'] as Record<string, unknown>;
    expect(roe['allowedTechniques']).toEqual(['Authenticated OWASP WSTG testing']);
    expect(roe['thirdPartyPermission']).toBe('Hosting authorization #HP-42');
    expect(roe['stopConditions']).toBe('Stop on emergency contact request.');
    expect(roe['signedBy']).toBeUndefined();
    expect(roe['signedDate']).toBeUndefined();
    expect(roe['documentEvidenceId']).toBeUndefined();
  });
});
