import { describe, expect, it } from 'vitest';

import {
  AuditObjective,
  AuditParty,
  AutomatedScanningSchema,
  AVAILABLE_SCAN_KINDS,
  buildFollowUpWizardPrefill,
  changedEngagementTerms,
  evaluateScanHours,
  extractRulesOfEngagementFromDetails,
  formatAutomatedScanningHours,
  formatAutomatedScanningRate,
  isRulesOfEngagementSigned,
  MATERIAL_ENGAGEMENT_TERMS,
  RulesOfEngagementBaseSchema,
  RulesOfEngagementSchema,
  SCAN_KIND_META,
  ScanKindValues,
} from '../src/index.js';

describe('Task 11.1 — Signed permission to scan (FR-120)', () => {
  it('offers only the kinds a scanner exists for, with plain client wording for every scan kind', () => {
    expect(AVAILABLE_SCAN_KINDS).toEqual([
      'KNOWN_VULNERABILITIES',
      'WEBSITE_PASSIVE',
      'WEBSITE_ACTIVE',
      'OPEN_PORTS',
      'SIGNED_IN',
    ]);
    expect(Object.isFrozen(AVAILABLE_SCAN_KINDS)).toBe(true);

    expect(SCAN_KIND_META.WEBSITE_ACTIVE.description).toBe(
      'Sends attack-like requests and submits forms. This can create test records, send emails and slow the site down.',
    );

    for (const kind of ScanKindValues) {
      const meta = SCAN_KIND_META[kind];
      expect(meta.label.length).toBeGreaterThan(3);
      expect(meta.description.length).toBeGreaterThan(20);
      // Plain client wording — never raw enum identifiers
      expect(meta.label).not.toContain('_');
      expect(meta.description).not.toContain('_');
    }
  });

  describe('AutomatedScanningSchema and RulesOfEngagementSchema limits', () => {
    const baseRoe = {
      allowedTechniques: ['Authenticated OWASP WSTG testing'],
      forbiddenTechniques: ['Volumetric DoS'],
      sourceIps: ['198.51.100.24/32'],
      emergencyStopContact: 'soc@example.test',
      dataHandling: 'Purge captures within 7 days.',
    };

    it('keeps missing automatedScanning valid (meaning no automated scanning) and preserves signed status', () => {
      const parsed = RulesOfEngagementSchema.parse({
        ...baseRoe,
        signedBy: 'Dana Director, VP Security',
        signedDate: '2026-12-20',
        documentEvidenceId: 'ev_signed_roe_01',
      });
      expect(parsed.automatedScanning).toBeUndefined();

      const details = {
        PENETRATION_SOCIAL_ENGINEERING: {
          rulesOfEngagement: parsed,
        },
      };
      expect(isRulesOfEngagementSigned(details)).toBe(true);
      expect(extractRulesOfEngagementFromDetails(details)?.automatedScanning).toBeUndefined();
    });

    it('defaults maxRequestsPerSecond to 10 and enforces integer bounds 1..50', () => {
      const defaulted = AutomatedScanningSchema.parse({
        kinds: ['KNOWN_VULNERABILITIES'],
      });
      expect(defaulted.maxRequestsPerSecond).toBe(10);

      expect(
        AutomatedScanningSchema.parse({
          kinds: ['OPEN_PORTS'],
          maxRequestsPerSecond: 1,
        }).maxRequestsPerSecond,
      ).toBe(1);

      expect(
        AutomatedScanningSchema.parse({
          kinds: ['OPEN_PORTS'],
          maxRequestsPerSecond: 50,
        }).maxRequestsPerSecond,
      ).toBe(50);

      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['OPEN_PORTS'],
          maxRequestsPerSecond: 0,
        }).success,
      ).toBe(false);

      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['OPEN_PORTS'],
          maxRequestsPerSecond: -5,
        }).success,
      ).toBe(false);

      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['OPEN_PORTS'],
          maxRequestsPerSecond: 51,
        }).success,
      ).toBe(false);

      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['OPEN_PORTS'],
          maxRequestsPerSecond: 2.5,
        }).success,
      ).toBe(false);
    });

    it('requires at least 1 scan kind and requires a WEBSITE_* kind when SIGNED_IN is included', () => {
      expect(AutomatedScanningSchema.safeParse({ kinds: [] }).success).toBe(false);
      expect(AutomatedScanningSchema.safeParse({ kinds: ['UNKNOWN_KIND'] }).success).toBe(false);

      // SIGNED_IN without WEBSITE_PASSIVE or WEBSITE_ACTIVE is rejected
      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['SIGNED_IN'],
        }).success,
      ).toBe(false);
      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['KNOWN_VULNERABILITIES', 'OPEN_PORTS', 'SIGNED_IN'],
        }).success,
      ).toBe(false);

      // SIGNED_IN with WEBSITE_PASSIVE or WEBSITE_ACTIVE is accepted
      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['WEBSITE_PASSIVE', 'SIGNED_IN'],
        }).success,
      ).toBe(true);
      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['WEBSITE_ACTIVE', 'SIGNED_IN'],
        }).success,
      ).toBe(true);
    });

    it('validates optional hours (IANA timeZone, MON..SUN days, HH:mm bounds, overnight allowed, equal times rejected)', () => {
      const validOvernight = AutomatedScanningSchema.parse({
        kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
        maxRequestsPerSecond: 15,
        hours: {
          timeZone: 'Europe/Paris',
          days: ['MON', 'TUE', 'WED', 'THU', 'FRI'],
          from: '22:00',
          to: '06:00',
        },
      });
      expect(validOvernight.hours?.to).toBe('06:00');

      // Invalid IANA time zones
      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['KNOWN_VULNERABILITIES'],
          hours: {
            timeZone: 'Mars/Olympus_Mons',
            days: ['MON'],
            from: '09:00',
            to: '17:00',
          },
        }).success,
      ).toBe(false);

      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['KNOWN_VULNERABILITIES'],
          hours: {
            timeZone: '+02:00',
            days: ['MON'],
            from: '09:00',
            to: '17:00',
          },
        }).success,
      ).toBe(false);

      // Empty days
      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['KNOWN_VULNERABILITIES'],
          hours: {
            timeZone: 'UTC',
            days: [],
            from: '09:00',
            to: '17:00',
          },
        }).success,
      ).toBe(false);

      // Malformed or identical HH:mm
      for (const badFrom of ['9:00', '24:00', '12:60', 'noon']) {
        expect(
          AutomatedScanningSchema.safeParse({
            kinds: ['KNOWN_VULNERABILITIES'],
            hours: {
              timeZone: 'UTC',
              days: ['MON'],
              from: badFrom,
              to: '17:00',
            },
          }).success,
        ).toBe(false);
      }

      expect(
        AutomatedScanningSchema.safeParse({
          kinds: ['KNOWN_VULNERABILITIES'],
          hours: {
            timeZone: 'UTC',
            days: ['MON'],
            from: '09:00',
            to: '09:00',
          },
        }).success,
      ).toBe(false);

      // RulesOfEngagementBaseSchema.partial() remains usable for draft/patch schemas
      const partialParsed = RulesOfEngagementBaseSchema.partial().parse({
        automatedScanning: {
          kinds: ['WEBSITE_PASSIVE'],
        },
      });
      expect(partialParsed.automatedScanning?.maxRequestsPerSecond).toBe(10);
    });
  });

  describe('MATERIAL_ENGAGEMENT_TERMS and changedEngagementTerms', () => {
    const baseScope = {
      inScope: ['https://app.example.test'],
      outOfScope: [],
      windowStart: '2026-12-20',
      windowEnd: '2026-12-27',
    };
    const baseRoe = {
      allowedTechniques: ['OWASP WSTG testing'],
      forbiddenTechniques: ['DoS'],
      sourceIps: ['198.51.100.24/32'],
      emergencyStopContact: 'soc@example.test',
      dataHandling: 'Purge within 7 days.',
    };

    it('includes automatedScanning in MATERIAL_ENGAGEMENT_TERMS and treats missing and null as equal', () => {
      expect(MATERIAL_ENGAGEMENT_TERMS).toContain('automatedScanning');

      expect(
        changedEngagementTerms(
          { scope: baseScope, rulesOfEngagement: { ...baseRoe } },
          { scope: baseScope, rulesOfEngagement: { ...baseRoe, automatedScanning: null } },
        ),
      ).toEqual([]);

      expect(
        changedEngagementTerms(
          {
            scope: baseScope,
            rulesOfEngagement: {
              ...baseRoe,
              automatedScanning: { kinds: ['KNOWN_VULNERABILITIES'], maxRequestsPerSecond: 10 },
            },
          },
          {
            scope: baseScope,
            rulesOfEngagement: {
              ...baseRoe,
              automatedScanning: { kinds: ['KNOWN_VULNERABILITIES'], hours: null },
            },
          },
        ),
      ).toEqual([]);
    });

    it('ignores order and duplicates on kinds and hours.days', () => {
      const prev = {
        scope: baseScope,
        rulesOfEngagement: {
          ...baseRoe,
          automatedScanning: {
            kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
            maxRequestsPerSecond: 10,
            hours: {
              timeZone: 'Europe/Paris',
              days: ['MON', 'WED', 'FRI'],
              from: '09:00',
              to: '17:00',
            },
          },
        },
      };

      const reorderedWithDuplicates = {
        scope: baseScope,
        rulesOfEngagement: {
          ...baseRoe,
          automatedScanning: {
            kinds: ['WEBSITE_PASSIVE', 'KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
            hours: {
              timeZone: ' Europe/Paris ',
              days: ['FRI', 'MON', 'WED', 'FRI'],
              from: '09:00',
              to: '17:00',
            },
          },
        },
      };

      expect(changedEngagementTerms(prev, reorderedWithDuplicates)).toEqual([]);
    });

    it('reports automatedScanning whenever added, removed, or any sub-field changes', () => {
      const baseWithScanning = {
        scope: baseScope,
        rulesOfEngagement: {
          ...baseRoe,
          automatedScanning: {
            kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
            maxRequestsPerSecond: 10,
            hours: {
              timeZone: 'Europe/Paris',
              days: ['MON', 'TUE', 'WED'],
              from: '09:00',
              to: '17:00',
            },
          },
        },
      };

      // Added
      expect(
        changedEngagementTerms({ scope: baseScope, rulesOfEngagement: baseRoe }, baseWithScanning),
      ).toEqual(['automatedScanning']);

      // Removed (null or omitted)
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: { ...baseRoe, automatedScanning: null },
        }),
      ).toEqual(['automatedScanning']);

      // kinds changed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              ...baseWithScanning.rulesOfEngagement.automatedScanning,
              kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_ACTIVE'],
            },
          },
        }),
      ).toEqual(['automatedScanning']);

      // maxRequestsPerSecond changed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              ...baseWithScanning.rulesOfEngagement.automatedScanning,
              maxRequestsPerSecond: 20,
            },
          },
        }),
      ).toEqual(['automatedScanning']);

      // hours removed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
              maxRequestsPerSecond: 10,
            },
          },
        }),
      ).toEqual(['automatedScanning']);

      // hours.timeZone changed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              ...baseWithScanning.rulesOfEngagement.automatedScanning,
              hours: {
                ...baseWithScanning.rulesOfEngagement.automatedScanning.hours,
                timeZone: 'UTC',
              },
            },
          },
        }),
      ).toEqual(['automatedScanning']);

      // hours.days changed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              ...baseWithScanning.rulesOfEngagement.automatedScanning,
              hours: {
                ...baseWithScanning.rulesOfEngagement.automatedScanning.hours,
                days: ['MON', 'TUE', 'WED', 'THU'],
              },
            },
          },
        }),
      ).toEqual(['automatedScanning']);

      // hours.from changed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              ...baseWithScanning.rulesOfEngagement.automatedScanning,
              hours: {
                ...baseWithScanning.rulesOfEngagement.automatedScanning.hours,
                from: '08:30',
              },
            },
          },
        }),
      ).toEqual(['automatedScanning']);

      // hours.to changed
      expect(
        changedEngagementTerms(baseWithScanning, {
          scope: baseScope,
          rulesOfEngagement: {
            ...baseRoe,
            automatedScanning: {
              ...baseWithScanning.rulesOfEngagement.automatedScanning,
              hours: {
                ...baseWithScanning.rulesOfEngagement.automatedScanning.hours,
                to: '18:00',
              },
            },
          },
        }),
      ).toEqual(['automatedScanning']);
    });
  });

  describe('buildFollowUpWizardPrefill', () => {
    it('keeps automatedScanning while dropping signature fields', () => {
      const prefill = buildFollowUpWizardPrefill({
        followUpId: 'sched_retest_scan_01',
        kind: 'RETEST',
        dueDate: '2027-01-20',
        scheduledTarget: {
          id: 'tgt_web',
          auditeeId: 'auditee_acme',
          auditeeIsSelf: false,
        },
        sourceAudit: {
          id: 'audit_src_scan_01',
          title: 'Acme Portal Pentest',
          auditeeId: 'auditee_acme',
          party: AuditParty.EXTERNAL,
          objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
          targetIds: ['tgt_web'],
          templateVersionIds: ['tpl_ver_wstg_1'],
          templateKeys: ['owasp-wstg-4-2'],
          partyDetails: {},
          objectiveDetails: {
            PENETRATION_SOCIAL_ENGINEERING: {
              testApproach: 'BLACK_BOX',
              rulesOfEngagement: {
                allowedTechniques: ['External web testing'],
                forbiddenTechniques: ['DoS'],
                sourceIps: ['198.51.100.55'],
                emergencyStopContact: 'soc@acme.test',
                dataHandling: 'Purge within 14 days.',
                automatedScanning: {
                  kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
                  maxRequestsPerSecond: 12,
                  hours: {
                    timeZone: 'Europe/Paris',
                    days: ['MON', 'TUE', 'WED', 'THU', 'FRI'],
                    from: '20:00',
                    to: '05:00',
                  },
                },
                signedBy: 'Alex Client, CISO',
                signedDate: '2026-12-18',
                documentEvidenceId: 'ev_signed_doc_99',
              },
            },
          },
          scope: {
            inScope: ['https://portal.acme.test'],
            outOfScope: [],
          },
          authorization: null,
          items: [],
        },
      });

      const pentest = prefill.objectiveDetails['PENETRATION_SOCIAL_ENGINEERING'] as Record<
        string,
        unknown
      >;
      const roe = pentest['rulesOfEngagement'] as Record<string, unknown>;
      expect(roe['automatedScanning']).toEqual({
        kinds: ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE'],
        maxRequestsPerSecond: 12,
        hours: {
          timeZone: 'Europe/Paris',
          days: ['MON', 'TUE', 'WED', 'THU', 'FRI'],
          from: '20:00',
          to: '05:00',
        },
      });
      expect(roe['signedBy']).toBeUndefined();
      expect(roe['signedDate']).toBeUndefined();
      expect(roe['documentEvidenceId']).toBeUndefined();
    });
  });

  describe('evaluateScanHours', () => {
    it('returns open with null closesAt when hours is omitted or null', () => {
      const now = new Date('2026-12-21T14:00:00Z');
      expect(evaluateScanHours(undefined, now)).toEqual({ open: true, closesAt: null });
      expect(evaluateScanHours(null, now)).toEqual({ open: true, closesAt: null });
    });

    it('evaluates same-day windows inside, at boundaries, and outside permitted hours/days', () => {
      // Europe/Paris in December is CET (UTC+1)
      const hours = {
        timeZone: 'Europe/Paris',
        days: ['MON', 'TUE', 'WED', 'THU', 'FRI'] as const,
        from: '09:00',
        to: '17:00',
      };

      // Monday 2026-12-21 08:59 CET (07:59 UTC) -> outside
      expect(evaluateScanHours(hours, new Date('2026-12-21T07:59:00Z'))).toEqual({
        open: false,
        closesAt: null,
        reason: 'outside_hours',
      });

      // Monday 2026-12-21 09:00 CET (08:00 UTC) -> open, closes 17:00 CET (16:00 UTC)
      const atStart = evaluateScanHours(hours, new Date('2026-12-21T08:00:00Z'));
      expect(atStart.open).toBe(true);
      expect(atStart.closesAt?.toISOString()).toBe('2026-12-21T16:00:00.000Z');

      // Monday 2026-12-21 13:25:40 CET (12:25:40 UTC) -> open, closes 16:00 UTC
      const midDay = evaluateScanHours(hours, new Date('2026-12-21T12:25:40Z'));
      expect(midDay.open).toBe(true);
      expect(midDay.closesAt?.toISOString()).toBe('2026-12-21T16:00:00.000Z');

      // Monday 2026-12-21 17:00 CET (16:00 UTC) -> closed at exact end boundary
      expect(evaluateScanHours(hours, new Date('2026-12-21T16:00:00Z'))).toEqual({
        open: false,
        closesAt: null,
        reason: 'outside_hours',
      });

      // Saturday 2026-12-26 11:00 CET (10:00 UTC) -> closed (day not permitted)
      expect(evaluateScanHours(hours, new Date('2026-12-26T10:00:00Z'))).toEqual({
        open: false,
        closesAt: null,
        reason: 'outside_hours',
      });
    });

    it('attributes overnight windows to the day they start', () => {
      // Permitted only on Monday and Wednesday nights, 22:00 -> 06:00 next morning (UTC)
      const overnight = {
        timeZone: 'UTC',
        days: ['MON', 'WED'] as const,
        from: '22:00',
        to: '06:00',
      };

      // Monday 2026-12-21 03:00 UTC -> started Sunday (SUN not permitted) -> closed
      expect(evaluateScanHours(overnight, new Date('2026-12-21T03:00:00Z'))).toEqual({
        open: false,
        closesAt: null,
        reason: 'outside_hours',
      });

      // Monday 2026-12-21 22:30 UTC -> started Monday (permitted) -> open until Tuesday 06:00 UTC
      const monEvening = evaluateScanHours(overnight, new Date('2026-12-21T22:30:00Z'));
      expect(monEvening.open).toBe(true);
      expect(monEvening.closesAt?.toISOString()).toBe('2026-12-22T06:00:00.000Z');

      // Tuesday 2026-12-22 02:15 UTC -> started Monday (permitted!) -> open until Tuesday 06:00 UTC
      const tueMorning = evaluateScanHours(overnight, new Date('2026-12-22T02:15:00Z'));
      expect(tueMorning.open).toBe(true);
      expect(tueMorning.closesAt?.toISOString()).toBe('2026-12-22T06:00:00.000Z');

      // Tuesday 2026-12-22 06:00 UTC -> exact end -> closed
      expect(evaluateScanHours(overnight, new Date('2026-12-22T06:00:00Z')).open).toBe(false);

      // Tuesday 2026-12-22 23:00 UTC -> Tuesday night not permitted -> closed
      expect(evaluateScanHours(overnight, new Date('2026-12-22T23:00:00Z')).open).toBe(false);

      // Wednesday 2026-12-23 02:00 UTC -> started Tuesday (not permitted!) -> closed
      expect(evaluateScanHours(overnight, new Date('2026-12-23T02:00:00Z')).open).toBe(false);

      // Wednesday 2026-12-23 22:00 UTC -> started Wednesday (permitted) -> closes Thursday 06:00 UTC
      const wedEvening = evaluateScanHours(overnight, new Date('2026-12-23T22:00:00Z'));
      expect(wedEvening.open).toBe(true);
      expect(wedEvening.closesAt?.toISOString()).toBe('2026-12-24T06:00:00.000Z');
    });

    it('resolves exact closing instants across daylight-saving spring-forward (skipped hour)', () => {
      // America/New_York springs forward on Sunday 2026-03-08:
      // 01:59 EST (06:59 UTC) -> 03:00 EDT (07:00 UTC); 02:00..02:59 does not exist.
      const spanningSpringForward = {
        timeZone: 'America/New_York',
        days: ['SUN'] as const,
        from: '01:00',
        to: '04:00',
      };

      // At 01:30 EST (06:30 UTC), 04:00 EDT is 08:00 UTC (90 real minutes later, not 150)
      const verdictSpan = evaluateScanHours(
        spanningSpringForward,
        new Date('2026-03-08T06:30:00Z'),
      );
      expect(verdictSpan.open).toBe(true);
      expect(verdictSpan.closesAt?.toISOString()).toBe('2026-03-08T08:00:00.000Z');
      expect(evaluateScanHours(spanningSpringForward, verdictSpan.closesAt!).open).toBe(false);

      // Closing time landing inside the skipped hour (02:30) clamps to the 02:00 -> 03:00 jump (07:00 UTC)
      const endingInSkippedGap = {
        timeZone: 'America/New_York',
        days: ['SUN'] as const,
        from: '01:00',
        to: '02:30',
      };
      const verdictGap = evaluateScanHours(endingInSkippedGap, new Date('2026-03-08T06:30:00Z'));
      expect(verdictGap.open).toBe(true);
      expect(verdictGap.closesAt?.toISOString()).toBe('2026-03-08T07:00:00.000Z');
      expect(evaluateScanHours(endingInSkippedGap, verdictGap.closesAt!).open).toBe(false);
    });

    it('resolves exact closing instants across daylight-saving fall-back (repeated hour)', () => {
      // America/New_York falls back on Sunday 2026-11-01:
      // 01:59 EDT (05:59 UTC) -> 01:00 EST (06:00 UTC); 02:00 EST is 07:00 UTC; 03:00 EST is 08:00 UTC.
      const spanningFallBack = {
        timeZone: 'America/New_York',
        days: ['SUN'] as const,
        from: '00:30',
        to: '03:00',
      };

      // At 01:30 EDT (05:30 UTC), 03:00 EST is 08:00 UTC (150 real minutes later, not 90)
      const verdictSpan = evaluateScanHours(spanningFallBack, new Date('2026-11-01T05:30:00Z'));
      expect(verdictSpan.open).toBe(true);
      expect(verdictSpan.closesAt?.toISOString()).toBe('2026-11-01T08:00:00.000Z');
      expect(evaluateScanHours(spanningFallBack, verdictSpan.closesAt!).open).toBe(false);

      // Window ending inside the repeated hour (01:30):
      const endingInRepeatedHour = {
        timeZone: 'America/New_York',
        days: ['SUN'] as const,
        from: '00:00',
        to: '01:30',
      };

      // 1st pass: 01:15 EDT (05:15 UTC) closes at 01:30 EDT (05:30 UTC)
      const firstPass = evaluateScanHours(endingInRepeatedHour, new Date('2026-11-01T05:15:00Z'));
      expect(firstPass.open).toBe(true);
      expect(firstPass.closesAt?.toISOString()).toBe('2026-11-01T05:30:00.000Z');
      expect(evaluateScanHours(endingInRepeatedHour, new Date('2026-11-01T05:30:00Z')).open).toBe(
        false,
      );

      // 2nd pass: 01:15 EST (06:15 UTC) closes at 01:30 EST (06:30 UTC)
      const secondPass = evaluateScanHours(endingInRepeatedHour, new Date('2026-11-01T06:15:00Z'));
      expect(secondPass.open).toBe(true);
      expect(secondPass.closesAt?.toISOString()).toBe('2026-11-01T06:30:00.000Z');
      expect(evaluateScanHours(endingInRepeatedHour, new Date('2026-11-01T06:30:00Z')).open).toBe(
        false,
      );
    });

    it('fails closed on invalid Date or invalid hours configuration', () => {
      const validHours = {
        timeZone: 'UTC',
        days: ['MON'] as const,
        from: '09:00',
        to: '17:00',
      };
      expect(evaluateScanHours(validHours, new Date('not-a-date'))).toEqual({
        open: false,
        closesAt: null,
        reason: 'invalid_hours',
      });

      expect(
        evaluateScanHours(
          {
            timeZone: 'Invalid/Zone',
            days: ['MON'],
            from: '09:00',
            to: '17:00',
          },
          new Date('2026-12-21T12:00:00Z'),
        ),
      ).toEqual({
        open: false,
        closesAt: null,
        reason: 'invalid_hours',
      });
    });

    it('formats human-readable rate and hours strings cleanly', () => {
      expect(formatAutomatedScanningRate(1)).toBe('Up to 1 request per second');
      expect(formatAutomatedScanningRate(10)).toBe('Up to 10 requests per second');
      expect(formatAutomatedScanningHours(undefined)).toBe(
        'Any time during the agreed testing dates (no daily hour restriction)',
      );
      expect(
        formatAutomatedScanningHours({
          timeZone: 'Europe/Paris',
          days: ['FRI', 'MON'],
          from: '22:00',
          to: '06:00',
        }),
      ).toBe('Monday, Friday, 22:00 to 06:00 next day (Europe/Paris)');
    });
  });
});
