import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActivityAction,
  AuditObjective,
  AuditOpinion,
  AuditParty,
  AuditProfilesConfigSchema,
  canTransition,
  describeAuditActivityEntry,
  doesProfileIncludeOpinion,
  doesProfileRequireIndependenceDeclaration,
  doesProfileUseConformityScheme,
  FindingClassification,
  FindingStatus,
  RecordAuditOpinionInputSchema,
  resolveProfile,
  Role,
  summarizeFindingClassifications,
  toDraftValidationProfile,
  validateAuditDetails,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const profilesConfig = AuditProfilesConfigSchema.parse(
  parse(readFileSync(path.join(repoRoot, 'content', 'audit-profiles.yaml'), 'utf8')),
);

describe('Task 5.4: External audit conformity classification, opinion & DRAFT independence gate (FR-95)', () => {
  it('validates RecordAuditOpinionInputSchema strictly', () => {
    for (const value of [
      AuditOpinion.CONFORMS,
      AuditOpinion.CONFORMS_WITH_EXCEPTIONS,
      AuditOpinion.DOES_NOT_CONFORM,
      AuditOpinion.NO_OPINION,
    ] as const) {
      const parsed = RecordAuditOpinionInputSchema.safeParse({
        value,
        statement: '  Controls operated effectively throughout the review period.  ',
      });
      expect(parsed.success).toBe(true);
      if (parsed.success) {
        expect(parsed.data).toEqual({
          value,
          statement: 'Controls operated effectively throughout the review period.',
        });
      }
    }

    expect(
      RecordAuditOpinionInputSchema.safeParse({
        value: AuditOpinion.CONFORMS,
        statement: '   ',
      }).success,
    ).toBe(false);

    expect(
      RecordAuditOpinionInputSchema.safeParse({
        value: 'QUALIFIED',
        statement: 'Invalid enum value.',
      }).success,
    ).toBe(false);

    expect(
      RecordAuditOpinionInputSchema.safeParse({
        value: AuditOpinion.CONFORMS,
        statement: 'Valid statement.',
        decidedById: 'spoofed_user_id',
      }).success,
    ).toBe(false);
  });

  it('derives profile capabilities and DRAFT validation profile strictly from ResolvedProfile', () => {
    const internalVuln = resolveProfile(profilesConfig, AuditParty.INTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);
    const secondPartyComp = resolveProfile(profilesConfig, AuditParty.SECOND_PARTY, [
      AuditObjective.COMPLIANCE,
    ]);
    const externalVuln = resolveProfile(profilesConfig, AuditParty.EXTERNAL, [
      AuditObjective.VULNERABILITY_CONFIGURATION,
    ]);

    expect(doesProfileUseConformityScheme(internalVuln)).toBe(false);
    expect(doesProfileIncludeOpinion(internalVuln)).toBe(false);
    expect(doesProfileRequireIndependenceDeclaration(internalVuln)).toBe(false);

    expect(doesProfileUseConformityScheme(secondPartyComp)).toBe(false);
    expect(doesProfileIncludeOpinion(secondPartyComp)).toBe(false);
    expect(doesProfileRequireIndependenceDeclaration(secondPartyComp)).toBe(false);

    expect(doesProfileUseConformityScheme(externalVuln)).toBe(true);
    expect(doesProfileIncludeOpinion(externalVuln)).toBe(true);
    expect(doesProfileRequireIndependenceDeclaration(externalVuln)).toBe(true);

    // INTERNAL draft validation still requires purpose & independenceNote up front
    const internalDraftCheck = validateAuditDetails(toDraftValidationProfile(internalVuln), {}, {});
    expect(internalDraftCheck.valid).toBe(false);
    expect(Object.keys(internalDraftCheck.fieldErrors)).toEqual(
      expect.arrayContaining(['purpose', 'independenceNote']),
    );

    // EXTERNAL draft validation allows deferring independenceDeclaration in DRAFT while enforcing all other required fields
    const externalPartyWithoutIndependence = {
      auditee: 'aud_client_1',
      assessorFirm: 'Veritas Assurance LLP',
      accreditation: 'ISO_CERTIFICATION_BODY',
      engagementType: 'ISO27001_STAGE2',
      periodUnderReview: { start: '2026-01-01', end: '2026-11-30' },
    };

    const draftValid = validateAuditDetails(
      toDraftValidationProfile(externalVuln),
      externalPartyWithoutIndependence,
      {},
    );
    expect(draftValid.valid).toBe(true);

    // Non-empty / type bounds still run if independenceDeclaration is supplied in DRAFT
    const draftWhitespace = validateAuditDetails(
      toDraftValidationProfile(externalVuln),
      { ...externalPartyWithoutIndependence, independenceDeclaration: '   ' },
      {},
    );
    expect(draftWhitespace.valid).toBe(false);
    expect(draftWhitespace.fieldErrors.independenceDeclaration).toMatch(/must not be empty/i);

    // Leaving DRAFT (DRAFT -> IN_PROGRESS) is strictly blocked until independenceDeclaration is recorded
    const blockedStart = canTransition('DRAFT', 'IN_PROGRESS', Role.LEAD_AUDITOR, externalVuln, {
      authorization: { name: 'Claire Moreau', role: 'CEO', date: '2026-12-01' },
      scope: { inScope: ['https://client.example.test'], outOfScope: [] },
      partyDetails: externalPartyWithoutIndependence,
      objectiveDetails: {},
    });
    expect(blockedStart.allowed).toBe(false);
    expect(blockedStart.reasonCode).toBe('PRECONDITION_FAILED');
    expect(blockedStart.reasons.join(' ')).toMatch(/Independence/i);

    const allowedStart = canTransition('DRAFT', 'IN_PROGRESS', Role.LEAD_AUDITOR, externalVuln, {
      authorization: { name: 'Claire Moreau', role: 'CEO', date: '2026-12-01' },
      scope: { inScope: ['https://client.example.test'], outOfScope: [] },
      partyDetails: {
        ...externalPartyWithoutIndependence,
        independenceDeclaration: 'Confirmed independent under ISO/IEC 17021-1.',
      },
      objectiveDetails: {},
    });
    expect(allowedStart).toEqual({ allowed: true, reasons: [] });
  });

  it('summarizes conformity classifications while ignoring FALSE_POSITIVE findings', () => {
    const summary = summarizeFindingClassifications([
      {
        code: 'F-001',
        status: FindingStatus.OPEN,
        classification: FindingClassification.MAJOR_NONCONFORMITY,
      },
      {
        code: 'F-002',
        status: FindingStatus.IN_REMEDIATION,
        classification: FindingClassification.MINOR_NONCONFORMITY,
      },
      {
        code: 'F-003',
        status: FindingStatus.OPEN,
        classification: null,
      },
      {
        code: 'F-004',
        status: FindingStatus.FALSE_POSITIVE,
        classification: null,
      },
      {
        code: 'F-005',
        status: FindingStatus.VERIFIED,
        classification: FindingClassification.OBSERVATION,
      },
    ]);

    expect(summary).toEqual({
      reportableCount: 4,
      classifiedCount: 3,
      unclassifiedCount: 1,
      unclassifiedCodes: ['F-003'],
      countsByClassification: {
        MAJOR_NONCONFORMITY: 1,
        MINOR_NONCONFORMITY: 1,
        OBSERVATION: 1,
        OPPORTUNITY_FOR_IMPROVEMENT: 0,
      },
    });
  });

  it('describes external audit opinion and independence declaration activity entries cleanly', () => {
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_OPINION_RECORDED,
        entityType: 'Audit',
        actorName: 'Elena Lead',
        meta: { opinion: AuditOpinion.CONFORMS_WITH_EXCEPTIONS },
      }),
    ).toBe('Elena Lead recorded external audit opinion CONFORMS_WITH_EXCEPTIONS');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.AUDIT_UPDATED,
        entityType: 'Audit',
        actorName: 'Elena Lead',
        meta: {
          updatedFields: ['partyDetails'],
          recordedIndependenceDeclaration: true,
        },
      }),
    ).toBe('Elena Lead recorded independence declaration');
  });
});
