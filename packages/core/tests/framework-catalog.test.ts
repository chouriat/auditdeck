import { describe, expect, it } from 'vitest';

import {
  ActivityAction,
  computeAuditComplianceControls,
  describeAuditActivityEntry,
  ImportFrameworkInputSchema,
  OverrideControlStatusInputSchema,
  parseAndValidateFrameworkYaml,
} from '../src/index.js';

describe('Task 5.5: Framework YAML parser, override validation & compliance control engine (FR-97)', () => {
  it('parses both multi-framework catalog YAML and single-framework YAML (with x-* anchor helpers)', () => {
    const catalogYaml = `
x-anchors:
  std: &std STANDARD
version: 2
frameworks:
  - key: CUSTOM-ISMS
    name: Custom ISMS Baseline
    kind: *std
    controls:
      - { id: "C.1", title: Governance charter }
      - { id: "C.2", title: Access review }
  - key: CUSTOM-PRIVACY
    name: Custom Privacy Baseline
    kind: REGULATION
    version: 5
    controls:
      - { id: "P.1", title: Data inventory }
`;
    const catalogRes = parseAndValidateFrameworkYaml(catalogYaml);
    expect(catalogRes.ok).toBe(true);
    if (catalogRes.ok) {
      expect(catalogRes.frameworks).toHaveLength(2);
      expect(catalogRes.frameworks[0]).toMatchObject({
        key: 'CUSTOM-ISMS',
        version: 2,
        kind: 'STANDARD',
      });
      expect(catalogRes.frameworks[0]!.controls).toHaveLength(2);
      expect(catalogRes.frameworks[1]).toMatchObject({
        key: 'CUSTOM-PRIVACY',
        version: 5,
        kind: 'REGULATION',
      });
    }

    const singleYaml = `
key: ACME-SOC-EXT
name: Acme Extended SOC Controls
kind: CUSTOM
controls:
  - id: EXT-01
    title: Dedicated customer tenant encryption key
`;
    const singleRes = parseAndValidateFrameworkYaml(singleYaml);
    expect(singleRes.ok).toBe(true);
    if (singleRes.ok) {
      expect(singleRes.frameworks).toEqual([
        {
          key: 'ACME-SOC-EXT',
          name: 'Acme Extended SOC Controls',
          kind: 'CUSTOM',
          version: 1,
          controls: [{ id: 'EXT-01', title: 'Dedicated customer tenant encryption key' }],
        },
      ]);
    }
  });

  it('returns path-aware, line-numbered validation errors on malformed or duplicate framework YAML', () => {
    const emptyRes = parseAndValidateFrameworkYaml('   ');
    expect(emptyRes.ok).toBe(false);
    if (!emptyRes.ok) {
      expect(emptyRes.fields['_yaml']).toContain('must not be empty');
    }

    const syntaxRes = parseAndValidateFrameworkYaml('key: [unterminated');
    expect(syntaxRes.ok).toBe(false);
    if (!syntaxRes.ok) {
      expect(syntaxRes.fields['_yaml']).toMatch(/Line 1/);
    }

    const duplicateCtrlYaml = `
key: BAD-FW
name: Bad Framework
kind: CUSTOM
controls:
  - id: C-1
    title: First control
  - id: C-1
    title: Duplicate control
`;
    const dupRes = parseAndValidateFrameworkYaml(duplicateCtrlYaml);
    expect(dupRes.ok).toBe(false);
    if (!dupRes.ok) {
      expect(dupRes.fields['controls.1.id']).toContain('Duplicate control ID "C-1"');
      expect(dupRes.fields['controls.1.id']).toMatch(/Line \d+, col \d+:/);
    }

    expect(ImportFrameworkInputSchema.safeParse({ yaml: '' }).success).toBe(false);
    expect(ImportFrameworkInputSchema.safeParse({ yaml: singleValidYamlSample }).success).toBe(
      true,
    );
  });

  it('requires a non-empty written justification whenever overrideStatus is non-null (PLAN 5.5 -> 422)', () => {
    // Setting an override without justification fails validation
    const missing = OverrideControlStatusInputSchema.safeParse({
      overrideStatus: 'MET',
    });
    expect(missing.success).toBe(false);

    const blank = OverrideControlStatusInputSchema.safeParse({
      overrideStatus: 'NOT_MET',
      overrideJustification: '   ',
    });
    expect(blank.success).toBe(false);

    const explicitNull = OverrideControlStatusInputSchema.safeParse({
      overrideStatus: 'PARTIALLY_MET',
      overrideJustification: null,
    });
    expect(explicitNull.success).toBe(false);

    // Setting an override with a justification succeeds
    const validOverride = OverrideControlStatusInputSchema.safeParse({
      overrideStatus: 'MET',
      overrideJustification: '  Verified via certified ISO 27001 SoA v3.1.  ',
    });
    expect(validOverride.success).toBe(true);
    if (validOverride.success) {
      expect(validOverride.data.overrideJustification).toBe(
        'Verified via certified ISO 27001 SoA v3.1.',
      );
    }

    // Clearing an override (overrideStatus: null) succeeds without justification
    expect(OverrideControlStatusInputSchema.safeParse({ overrideStatus: null }).success).toBe(true);
    expect(
      OverrideControlStatusInputSchema.safeParse({
        overrideStatus: null,
        overrideJustification: null,
      }).success,
    ).toBe(true);
  });

  it('derives ISO27001-2022/A.5.1 and SOC2/CC5.3 statuses from GOV-01, applies overrides, and computes coverage %', () => {
    const frameworks = [
      {
        id: 'fw-iso',
        key: 'ISO27001-2022',
        name: 'ISO/IEC 27001:2022',
        kind: 'STANDARD' as const,
        version: 1,
        controls: [
          { id: 'ctrl-iso-a51', controlId: 'A.5.1', title: 'Information security policies' },
          { id: 'ctrl-iso-a52', controlId: 'A.5.2', title: 'Security roles and responsibilities' },
          { id: 'ctrl-iso-unmapped', controlId: 'A.8.99', title: 'Unmapped control' },
        ],
      },
      {
        id: 'fw-soc2',
        key: 'SOC2',
        name: 'SOC 2 Trust Services Criteria',
        kind: 'ATTESTATION' as const,
        version: 1,
        controls: [
          { id: 'ctrl-soc2-cc53', controlId: 'CC5.3', title: 'Policies and procedures deployed' },
          {
            id: 'ctrl-soc2-cc22',
            controlId: 'CC2.2',
            title: 'Internal communication of security responsibilities',
          },
        ],
      },
    ];

    // 1. Initial state: items NOT_STARTED -> mapped controls NOT_ASSESSED, unmapped NOT_COVERED, 0% coverage
    const initial = computeAuditComplianceControls(frameworks, [
      {
        id: 'item-gov-01',
        itemKey: 'GOV-01',
        areaKey: 'GOV',
        templateKey: 'security-program-compliance',
        title: 'Information security policy approved and communicated',
        result: 'NOT_STARTED',
        controls: ['ISO27001-2022/A.5.1', 'SOC2/CC5.3'],
      },
      {
        id: 'item-gov-02',
        itemKey: 'GOV-02',
        areaKey: 'GOV',
        templateKey: 'security-program-compliance',
        title: 'Security roles and responsibilities assigned',
        result: 'NOT_STARTED',
        controls: ['ISO27001-2022/A.5.2', 'SOC2/CC2.2'],
      },
    ]);

    expect(initial.frameworks[0]!.coverage.percent).toBe(0);
    expect(initial.frameworks[0]!.controls.map((c) => [c.controlRef, c.effectiveStatus])).toEqual([
      ['ISO27001-2022/A.5.1', 'NOT_ASSESSED'],
      ['ISO27001-2022/A.5.2', 'NOT_ASSESSED'],
      ['ISO27001-2022/A.8.99', 'NOT_COVERED'],
    ]);

    // 2. Failing GOV-01 sets BOTH ISO27001-2022/A.5.1 and SOC2/CC5.3 to NOT_MET (PLAN 5.5 Verify)
    const afterGov01Fail = computeAuditComplianceControls(frameworks, [
      {
        id: 'item-gov-01',
        itemKey: 'GOV-01',
        areaKey: 'GOV',
        templateKey: 'security-program-compliance',
        title: 'Information security policy approved and communicated',
        result: 'FAIL',
        controls: ['ISO27001-2022/A.5.1', 'SOC2/CC5.3'],
      },
      {
        id: 'item-gov-02',
        itemKey: 'GOV-02',
        areaKey: 'GOV',
        templateKey: 'security-program-compliance',
        title: 'Security roles and responsibilities assigned',
        result: 'PASS',
        controls: ['ISO27001-2022/A.5.2', 'SOC2/CC2.2'],
      },
    ]);

    const isoA51 = afterGov01Fail.frameworks[0]!.controls.find((c) => c.controlId === 'A.5.1')!;
    const soc2Cc53 = afterGov01Fail.frameworks[1]!.controls.find((c) => c.controlId === 'CC5.3')!;
    expect(isoA51.derivedStatus).toBe('NOT_MET');
    expect(isoA51.effectiveStatus).toBe('NOT_MET');
    expect(soc2Cc53.derivedStatus).toBe('NOT_MET');
    expect(soc2Cc53.effectiveStatus).toBe('NOT_MET');

    // ISO: 2 assessed (A.5.1 NOT_MET, A.5.2 MET) out of 3 -> 67%; SOC2: 2 assessed out of 2 -> 100%
    expect(afterGov01Fail.frameworks[0]!.coverage).toMatchObject({
      assessed: 2,
      total: 3,
      percent: 67,
    });
    expect(afterGov01Fail.frameworks[1]!.coverage).toMatchObject({
      assessed: 2,
      total: 2,
      percent: 100,
    });

    // 3. Lead overrides ISO27001-2022/A.5.1 to PARTIALLY_MET and A.8.99 to MET with justifications
    const withOverrides = computeAuditComplianceControls(
      frameworks,
      [
        {
          id: 'item-gov-01',
          itemKey: 'GOV-01',
          areaKey: 'GOV',
          templateKey: 'security-program-compliance',
          title: 'Information security policy approved and communicated',
          result: 'FAIL',
          controls: ['ISO27001-2022/A.5.1', 'SOC2/CC5.3'],
        },
        {
          id: 'item-gov-02',
          itemKey: 'GOV-02',
          areaKey: 'GOV',
          templateKey: 'security-program-compliance',
          title: 'Security roles and responsibilities assigned',
          result: 'PASS',
          controls: ['ISO27001-2022/A.5.2', 'SOC2/CC2.2'],
        },
      ],
      [
        {
          id: 'cs-1',
          frameworkControlId: 'ctrl-iso-a51',
          overrideStatus: 'PARTIALLY_MET',
          overrideJustification: 'Policy approved; annual staff acknowledgement in progress.',
          overriddenBy: { id: 'u-lead', name: 'Lead Auditor' },
        },
        {
          id: 'cs-3',
          frameworkControlId: 'ctrl-iso-unmapped',
          overrideStatus: 'MET',
          overrideJustification: 'Assessed via external physical audit attestation.',
          overriddenBy: { id: 'u-lead', name: 'Lead Auditor' },
        },
      ],
    );

    const overriddenA51 = withOverrides.frameworks[0]!.controls.find(
      (c) => c.controlId === 'A.5.1',
    )!;
    expect(overriddenA51.derivedStatus).toBe('NOT_MET');
    expect(overriddenA51.overrideStatus).toBe('PARTIALLY_MET');
    expect(overriddenA51.effectiveStatus).toBe('PARTIALLY_MET');
    expect(overriddenA51.overriddenBy?.name).toBe('Lead Auditor');
    expect(withOverrides.frameworks[0]!.coverage.percent).toBe(100);
    expect(withOverrides.overallCoverage.percent).toBe(100);
  });

  it('formats framework import and control override activity feed entries cleanly', () => {
    expect(
      describeAuditActivityEntry({
        action: ActivityAction.FRAMEWORK_IMPORTED,
        entityType: 'Framework',
        actorName: 'Lead Ada',
        meta: { key: 'CUSTOM-2026' },
      }),
    ).toBe('Lead Ada imported compliance framework CUSTOM-2026');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.CONTROL_STATUS_OVERRIDDEN,
        entityType: 'AuditControlStatus',
        actorName: 'Lead Ada',
        meta: {
          controlRef: 'ISO27001-2022/A.5.1',
          derivedStatus: 'NOT_MET',
          overrideStatus: 'PARTIALLY_MET',
          overrideCleared: false,
        },
      }),
    ).toBe('Lead Ada overrode control ISO27001-2022/A.5.1 status to PARTIALLY_MET');

    expect(
      describeAuditActivityEntry({
        action: ActivityAction.CONTROL_STATUS_OVERRIDDEN,
        entityType: 'AuditControlStatus',
        actorName: 'Lead Ada',
        meta: {
          controlRef: 'ISO27001-2022/A.5.1',
          derivedStatus: 'NOT_MET',
          overrideCleared: true,
        },
      }),
    ).toBe('Lead Ada cleared manual override on control ISO27001-2022/A.5.1 (reverted to NOT_MET)');
  });
});

const singleValidYamlSample = `
key: SAMPLE-1
name: Sample Framework
kind: CUSTOM
controls:
  - id: S-1
    title: Sample control
`;
