import { readFileSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  ActivityAction,
  AuditProfilesConfigSchema,
  AuditRiskMatrixQuerySchema,
  CreateAssetInputSchema,
  CreateRiskEntryInputSchema,
  DEFAULT_RISK_APPETITE,
  describeAuditActivityEntry,
  doesProfileIncludeAssetRegister,
  doesProfileIncludeRiskRegister,
  draftActionsFromMitigatedRisks,
  enrichRiskEntryWithLevels,
  extractAuditRiskAppetite,
  resolveProfile,
  summarizeRiskRegisterMatrix,
  UpdateAssetInputSchema,
  UpdateRiskEntryInputSchema,
} from '../src/index.js';

const THIS_DIR = dirname(fileURLToPath(import.meta.url));
const PROFILES_YAML = readFileSync(
  resolve(THIS_DIR, '../../../content/audit-profiles.yaml'),
  'utf8',
);
const PROFILES_CONFIG = AuditProfilesConfigSchema.parse(parse(PROFILES_YAML));

describe('Task 5.10 — Risk register & asset inventory helpers and schemas (FR-100)', () => {
  it('detects asset_register and risk_register modules from resolved profiles without hardcoding party/objective', () => {
    const riskProfile = resolveProfile(PROFILES_CONFIG, 'INTERNAL', ['RISK_ASSESSMENT']);
    expect(doesProfileIncludeAssetRegister(riskProfile)).toBe(true);
    expect(doesProfileIncludeRiskRegister(riskProfile)).toBe(true);

    const configProfile = resolveProfile(PROFILES_CONFIG, 'INTERNAL', [
      'VULNERABILITY_CONFIGURATION',
    ]);
    expect(doesProfileIncludeAssetRegister(configProfile)).toBe(false);
    expect(doesProfileIncludeRiskRegister(configProfile)).toBe(false);
  });

  it('extracts riskAppetite from objectiveDetails.RISK_ASSESSMENT with fallback to 9', () => {
    expect(extractAuditRiskAppetite({ RISK_ASSESSMENT: { riskAppetite: 12 } })).toBe(12);
    expect(extractAuditRiskAppetite({})).toBe(DEFAULT_RISK_APPETITE);
    expect(extractAuditRiskAppetite({ RISK_ASSESSMENT: { riskAppetite: 0 } })).toBe(9);
    expect(extractAuditRiskAppetite({ RISK_ASSESSMENT: { riskAppetite: 26 } })).toBe(9);
  });

  it('validates asset and risk entry input schemas and rejects conflicting acceptance fields', () => {
    const validAsset = CreateAssetInputSchema.parse({
      name: '  Customer Billing Database  ',
      type: 'Database',
      owner: 'Platform Team',
      confidentiality: 5,
      integrity: 5,
      availability: 4,
    });
    expect(validAsset.name).toBe('Customer Billing Database');
    expect(
      CreateAssetInputSchema.safeParse({
        name: 'Bad CIA',
        type: 'Database',
        confidentiality: 6,
        integrity: 3,
        availability: 3,
      }).success,
    ).toBe(false);
    expect(UpdateAssetInputSchema.safeParse({}).success).toBe(false);

    const validRisk = CreateRiskEntryInputSchema.parse({
      title: 'Unauthorized access to billing database',
      assetIds: ['asset-1'],
      threat: 'Credential stuffing against admin console',
      vulnerability: 'Legacy admin portal lacks phishing-resistant MFA',
      inherentLikelihood: 5,
      inherentImpact: 5,
      residualLikelihood: 4,
      residualImpact: 4,
      treatment: 'MITIGATE',
      treatmentDetails: 'Enforce WebAuthn hardware keys for all privileged administrators.',
      ownerName: 'Security Engineering',
      dueDate: '2027-02-15',
    });
    expect(validRisk.status).toBe('OPEN');

    const conflictingAcceptance = CreateRiskEntryInputSchema.safeParse({
      title: 'Conflicting approvers',
      threat: 'Insider misuse',
      vulnerability: 'Shared break-glass account',
      inherentLikelihood: 3,
      inherentImpact: 4,
      residualLikelihood: 2,
      residualImpact: 4,
      treatment: 'ACCEPT',
      acceptedById: 'user-lead-1',
      acceptedByExternal: 'Jane CISO',
    });
    expect(conflictingAcceptance.success).toBe(false);
    expect(UpdateRiskEntryInputSchema.safeParse({}).success).toBe(false);

    expect(AuditRiskMatrixQuerySchema.parse({ kind: 'inherent' }).kind).toBe('inherent');
    expect(AuditRiskMatrixQuerySchema.parse({ kind: 'residual' }).kind).toBe('residual');
    expect(AuditRiskMatrixQuerySchema.safeParse({ kind: 'invalid' }).success).toBe(false);
  });

  it('enriches risk entries and summarizes inherent and residual 5x5 matrices with above-appetite counts', () => {
    const entries = [
      {
        id: 'r1',
        inherentLikelihood: 5,
        inherentImpact: 5,
        residualLikelihood: 4,
        residualImpact: 4,
      },
      {
        id: 'r2',
        inherentLikelihood: 4,
        inherentImpact: 3,
        residualLikelihood: 2,
        residualImpact: 3,
      },
    ] as const;

    const enrichedHigh = enrichRiskEntryWithLevels(entries[0], 9);
    expect(enrichedHigh.inherentScore).toBe(25);
    expect(enrichedHigh.inherentLevel).toBe('CRITICAL');
    expect(enrichedHigh.residualScore).toBe(16);
    expect(enrichedHigh.residualLevel).toBe('HIGH');
    expect(enrichedHigh.aboveAppetite).toBe(true);

    const enrichedMedium = enrichRiskEntryWithLevels(entries[1], 9);
    expect(enrichedMedium.residualScore).toBe(6);
    expect(enrichedMedium.residualLevel).toBe('MEDIUM');
    expect(enrichedMedium.aboveAppetite).toBe(false);

    const inherentSummary = summarizeRiskRegisterMatrix(entries, 'inherent', 9);
    expect(inherentSummary.totalRisks).toBe(2);
    expect(inherentSummary.aboveAppetiteCount).toBe(2);
    expect(inherentSummary.matrix[4]![4]).toBe(1);
    expect(inherentSummary.matrix[3]![2]).toBe(1);
    expect(inherentSummary.byLevel).toEqual({
      CRITICAL: 1,
      HIGH: 1,
      MEDIUM: 0,
      LOW: 0,
    });

    const residualSummary = summarizeRiskRegisterMatrix(entries, 'residual', 9);
    expect(residualSummary.totalRisks).toBe(2);
    expect(residualSummary.aboveAppetiteCount).toBe(1);
    expect(residualSummary.matrix[3]![3]).toBe(1);
    expect(residualSummary.matrix[1]![2]).toBe(1);
    expect(residualSummary.byLevel).toEqual({
      CRITICAL: 0,
      HIGH: 1,
      MEDIUM: 1,
      LOW: 0,
    });
  });

  it('drafts idempotent remediation actions from MITIGATE risks without duplicating covered risks', () => {
    const now = new Date('2026-12-17T00:00:00.000Z');
    const risks = [
      {
        id: 'risk-1',
        code: 'R-001',
        title: 'Admin console lacks hardware MFA',
        threat: 'Phishing of privileged credentials',
        vulnerability: 'SMS OTP still permitted',
        inherentLikelihood: 5,
        inherentImpact: 5,
        residualLikelihood: 4,
        residualImpact: 4,
        treatment: 'MITIGATE' as const,
        treatmentDetails: 'Deploy FIDO2 keys to all admins.',
        ownerName: 'IAM Team',
        dueDate: '2027-01-31',
        status: 'OPEN' as const,
        findingIds: ['finding-1'],
      },
      {
        id: 'risk-2',
        code: 'R-002',
        title: 'Already covered mitigation',
        threat: 'Backup corruption',
        vulnerability: 'Single-region backup bucket',
        inherentLikelihood: 3,
        inherentImpact: 5,
        residualLikelihood: 2,
        residualImpact: 5,
        treatment: 'MITIGATE' as const,
        treatmentDetails: null,
        ownerName: null,
        dueDate: null,
        status: 'TREATING' as const,
        findingIds: [],
      },
      {
        id: 'risk-3',
        code: 'R-003',
        title: 'Accepted residual risk',
        threat: 'Minor UI scraping',
        vulnerability: 'Public catalog rate limit',
        inherentLikelihood: 2,
        inherentImpact: 2,
        residualLikelihood: 2,
        residualImpact: 2,
        treatment: 'ACCEPT' as const,
        status: 'OPEN' as const,
      },
    ];

    const result = draftActionsFromMitigatedRisks({
      risks,
      existingActions: [{ title: '[R-002] Already covered mitigation' }],
      now,
    });

    expect(result.skippedCoveredRiskCount).toBe(1);
    expect(result.drafts).toHaveLength(1);
    expect(result.drafts[0]?.riskCode).toBe('R-001');
    expect(result.drafts[0]?.title).toBe('[R-001] Admin console lacks hardware MFA');
    expect(result.drafts[0]?.description).toBe('Deploy FIDO2 keys to all admins.');
    expect(result.drafts[0]?.ownerExternal).toEqual({ name: 'IAM Team' });
    expect(result.drafts[0]?.linkedFindingIds).toEqual(['finding-1']);

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.RISK_ACTIONS_CREATED,
        entityType: 'Audit',
        actorName: 'Lead Ada',
        meta: { createdCount: 1 },
      }),
    ).toBe('Lead Ada created 1 remediation action from mitigated risks');
  });
});
