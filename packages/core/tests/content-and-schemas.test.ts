import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  AcceptInvitationInputSchema,
  ActionInput,
  AuditeeInput,
  AuditeeUpdateInputSchema,
  AuditObjectiveValues,
  AuditPartyValues,
  AuthorizationInput,
  ContentValidationError,
  FindingInput,
  getIdentifierFieldsForTargetType,
  InviteMemberInputSchema,
  loadContent,
  normalizeTargetIdentifiersForType,
  OrgSettings,
  OrgSettingsUpdateInputSchema,
  Role,
  ScopeInput,
  TargetInput,
  TargetListQuerySchema,
  TargetType,
  TargetUpdateInputSchema,
  TemplateContentSchema,
  UpdateMemberRoleInputSchema,
  type RawContentFiles,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const contentDir = path.join(repoRoot, 'content');

function readRealContentFiles(): RawContentFiles {
  const auditProfiles = parse(readFileSync(path.join(contentDir, 'audit-profiles.yaml'), 'utf8'));
  const frameworks = parse(readFileSync(path.join(contentDir, 'frameworks.yaml'), 'utf8'));

  const templatesDir = path.join(contentDir, 'templates');
  const templateFileNames = readdirSync(templatesDir)
    .filter((file) => file.endsWith('.yaml') || file.endsWith('.yml'))
    .sort();

  const templates = templateFileNames.map((file) =>
    parse(readFileSync(path.join(templatesDir, file), 'utf8')),
  );

  return { auditProfiles, frameworks, templates };
}

function cloneJson<T>(value: T): T {
  return JSON.parse(JSON.stringify(value)) as T;
}

describe('Task 1.1: seed content validation via loadContent', () => {
  const rawContent = readRealContentFiles();

  it('loads the real content/ set: 12 templates, 863 items, 7 frameworks, 3 parties, 5 objectives', () => {
    const loaded = loadContent(rawContent);

    expect(loaded.templates).toHaveLength(12);
    expect(loaded.frameworks.frameworks).toHaveLength(7);
    expect(loaded.auditProfiles.parties).toHaveLength(3);
    expect(loaded.auditProfiles.objectives).toHaveLength(5);

    expect(loaded.auditProfiles.parties.map((p) => p.key)).toEqual([...AuditPartyValues]);
    expect(loaded.auditProfiles.objectives.map((o) => o.key)).toEqual([...AuditObjectiveValues]);

    const allItems = loaded.templates.flatMap((tpl) => tpl.areas.flatMap((area) => area.items));
    expect(allItems).toHaveLength(863);

    const uniqueItemKeys = new Set(allItems.map((item) => item.key));
    expect(uniqueItemKeys.size).toBe(863);

    const webAppTemplate = loaded.templates.find((tpl) => tpl.key === 'web-app-security-audit');
    expect(webAppTemplate?.areas).toHaveLength(10);
    expect(webAppTemplate && 'x-targets' in webAppTemplate).toBe(false);
  });

  it('ignores top-level keys starting with x- while rejecting unknown non-x- top-level keys', () => {
    const firstTemplate = cloneJson(rawContent.templates[0]) as Record<string, unknown>;
    firstTemplate['x-custom-helper'] = { sample: true };

    const parsed = TemplateContentSchema.parse(firstTemplate) as Record<string, unknown>;
    expect('x-targets' in parsed).toBe(false);
    expect('x-custom-helper' in parsed).toBe(false);

    const withTypo = { ...firstTemplate, unexpectedTopLevelKey: 'oops' };
    expect(() => TemplateContentSchema.parse(withTypo)).toThrow();
  });

  it('rejects duplicate item keys within a template and across two templates', () => {
    const withinDup = cloneJson(rawContent);
    const tpl0 = (
      withinDup.templates as Array<{ areas: Array<{ items: Array<{ key: string }> }> }>
    )[0]!;
    tpl0.areas[0]!.items[1]!.key = tpl0.areas[0]!.items[0]!.key;

    expect(() => loadContent(withinDup)).toThrowError(ContentValidationError);

    const crossDup = cloneJson(rawContent);
    const templates = crossDup.templates as Array<{
      key: string;
      areas: Array<{ items: Array<{ key: string }> }>;
    }>;
    const keyFromFirst = templates[0]!.areas[0]!.items[0]!.key;
    templates[1]!.areas[0]!.items[0]!.key = keyFromFirst;

    try {
      loadContent(crossDup);
      expect.unreachable('Expected cross-template duplicate item key to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ContentValidationError);
      expect((err as Error).message).toContain(`Duplicate item key "${keyFromFirst}"`);
    }
  });

  it('rejects non-contiguous area numbers and duplicate area keys', () => {
    const badAreaNum = cloneJson(rawContent.templates[0]) as {
      areas: Array<{ key: string; number: number }>;
    };
    badAreaNum.areas[1]!.number = 5;
    expect(() => TemplateContentSchema.parse(badAreaNum)).toThrow();

    const dupAreaKey = cloneJson(rawContent.templates[0]) as {
      areas: Array<{ key: string; number: number }>;
    };
    dupAreaKey.areas[1]!.key = dupAreaKey.areas[0]!.key;
    expect(() => TemplateContentSchema.parse(dupAreaKey)).toThrow();
  });

  it('rejects unknown defaultSeverity and empty appliesTo on checklist items', () => {
    const badSeverity = cloneJson(rawContent);
    const tplA = (
      badSeverity.templates as Array<{
        areas: Array<{ items: Array<{ defaultSeverity: string }> }>;
      }>
    )[0]!;
    tplA.areas[0]!.items[0]!.defaultSeverity = 'EXTREME';
    expect(() => loadContent(badSeverity)).toThrowError(ContentValidationError);

    const emptyAppliesTo = cloneJson(rawContent);
    const tplB = (
      emptyAppliesTo.templates as Array<{ areas: Array<{ items: Array<{ appliesTo: string[] }> }> }>
    )[0]!;
    tplB.areas[0]!.items[0]!.appliesTo = [];
    expect(() => loadContent(emptyAppliesTo)).toThrowError(ContentValidationError);
  });

  it('rejects unknown control references and unknown trigger values', () => {
    const badControl = cloneJson(rawContent);
    const tplA = (
      badControl.templates as Array<{ areas: Array<{ items: Array<{ controls?: string[] }> }> }>
    )[0]!;
    tplA.areas[0]!.items[0]!.controls = ['ISO27001-2022/A.99.99'];

    try {
      loadContent(badControl);
      expect.unreachable('Expected unknown control ref to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ContentValidationError);
      expect((err as Error).message).toContain('Unknown control reference "ISO27001-2022/A.99.99"');
    }

    const badTrigger = cloneJson(rawContent);
    const tplB = (
      badTrigger.templates as Array<{ areas: Array<{ items: Array<{ triggers?: string[] }> }> }>
    )[0]!;
    tplB.areas[0]!.items[0]!.triggers = ['SOLAR_FLARE'];
    expect(() => loadContent(badTrigger)).toThrowError(ContentValidationError);
  });

  it('rejects unknown module keys, gate keys, report sections, and suggestedTemplates in profiles', () => {
    const badModule = cloneJson(rawContent);
    const profilesA = badModule.auditProfiles as { objectives: Array<{ modules: string[] }> };
    profilesA.objectives[0]!.modules.push('quantum_telemetry');
    expect(() => loadContent(badModule)).toThrowError(ContentValidationError);

    const badGate = cloneJson(rawContent);
    const profilesB = badGate.auditProfiles as { parties: Array<{ publishGates: string[] }> };
    profilesB.parties[0]!.publishGates.push('nonexistent_gate');
    expect(() => loadContent(badGate)).toThrowError(ContentValidationError);

    const badSuggested = cloneJson(rawContent);
    const profilesC = badSuggested.auditProfiles as {
      objectives: Array<{ suggestedTemplates: string[] }>;
    };
    profilesC.objectives[0]!.suggestedTemplates.push('missing-template-key');

    try {
      loadContent(badSuggested);
      expect.unreachable('Expected unknown suggestedTemplates key to throw');
    } catch (err) {
      expect(err).toBeInstanceOf(ContentValidationError);
      expect((err as Error).message).toContain('Unknown suggestedTemplate "missing-template-key"');
    }
  });
});

describe('Task 1.1: domain enums, input schemas, and OrgSettings', () => {
  it('includes v1.1 enum values such as INFRASTRUCTURE, ORGANIZATION, and AUDITEE_RESPONDER', () => {
    expect(TargetType.INFRASTRUCTURE).toBe('INFRASTRUCTURE');
    expect(TargetType.ORGANIZATION).toBe('ORGANIZATION');
    expect(Role.AUDITEE_RESPONDER).toBe('AUDITEE_RESPONDER');
  });

  it('applies full defaults on OrgSettings and validates SLA overrides', () => {
    const defaults = OrgSettings.parse({});
    expect(defaults).toEqual({
      slaDays: { CRITICAL: 7, HIGH: 30, MEDIUM: 90, LOW: 180 },
      reauditMonths: 12,
      evidenceRetentionDays: null,
      requireMfaForAllMembers: false,
      aiAssistEnabled: false,
      allowIndividualSeMetrics: false,
    });

    const partialSla = OrgSettings.parse({
      slaDays: { CRITICAL: 3 },
      reauditMonths: 6,
      evidenceRetentionDays: 365,
      requireMfaForAllMembers: true,
    });
    expect(partialSla.slaDays).toEqual({ CRITICAL: 3, HIGH: 30, MEDIUM: 90, LOW: 180 });
    expect(partialSla.reauditMonths).toBe(6);
    expect(partialSla.evidenceRetentionDays).toBe(365);

    expect(() => OrgSettings.parse({ slaDays: { CRITICAL: 0 } })).toThrow();
    expect(() => OrgSettings.parse({ reauditMonths: 0 })).toThrow();
  });

  it('validates AuditeeInput, TargetInput, ScopeInput, AuthorizationInput, FindingInput, and ActionInput', () => {
    const auditee = AuditeeInput.parse({
      name: 'Acme Cloud Corp',
      contacts: [{ name: 'Security Contact', email: 'sec@acme.test', role: 'CISO' }],
    });
    expect(auditee.isSelf).toBe(false);

    const target = TargetInput.parse({
      auditeeId: 'aud_123',
      name: 'Customer Portal',
      type: 'WEBSITE',
      identifiers: { urls: ['https://portal.acme.test'], domains: ['portal.acme.test'] },
      environment: 'production',
    });
    expect(target.identifiers.ipRanges).toEqual([]);

    const scope = ScopeInput.parse({
      inScope: ['https://portal.acme.test'],
      windowStart: '2026-12-10',
      windowEnd: '2026-12-15',
    });
    expect(scope.outOfScope).toEqual([]);
    expect(() =>
      ScopeInput.parse({
        inScope: ['https://portal.acme.test'],
        windowStart: '2026-12-15',
        windowEnd: '2026-12-10',
      }),
    ).toThrow();

    const authorization = AuthorizationInput.parse({
      name: 'Jane Doe',
      role: 'VP Engineering',
      date: '2026-12-08',
      documentEvidenceId: 'ev_001',
    });
    expect(authorization.documentEvidenceId).toBe('ev_001');

    const finding = FindingInput.parse({
      title: 'Missing rate limiting on login endpoint',
      description: 'Unlimited password attempts accepted on POST /login.',
      areaKey: 'AC',
      likelihood: 4,
      impact: 4,
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N',
    });
    expect('status' in finding).toBe(false);
    expect(finding.sharedWithAuditee).toBe(false);
    expect(() =>
      FindingInput.parse({
        title: 'Client-supplied status rejected',
        description: 'New findings must not set initial status.',
        areaKey: 'AC',
        likelihood: 4,
        impact: 4,
        status: 'VERIFIED',
      }),
    ).toThrow();
    expect(() =>
      FindingInput.parse({
        title: 'Bad likelihood',
        description: 'Out of 1..5 bounds',
        areaKey: 'AC',
        likelihood: 6,
        impact: 3,
      }),
    ).toThrow();
    expect(() =>
      FindingInput.parse({
        title: 'Bad CVSS',
        description: 'CVSS 3.1 instead of 4.0',
        areaKey: 'AC',
        likelihood: 3,
        impact: 3,
        cvssVector: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H',
      }),
    ).toThrow();
    expect(() =>
      FindingInput.parse({
        title: 'Client-supplied cvssScore rejected',
        description: 'cvssScore is computed exclusively by the server',
        areaKey: 'AC',
        likelihood: 3,
        impact: 3,
        cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N',
        cvssScore: 7.5,
      }),
    ).toThrow(/cvssScore/);

    const action = ActionInput.parse({
      title: 'Add IP and account token-bucket rate limiter',
      dueDate: '2027-01-07',
      ownerExternal: { name: 'Platform Team', email: 'platform@acme.test' },
    });
    expect('status' in action).toBe(false);
    expect(() =>
      ActionInput.parse({
        title: 'Client-supplied action status rejected',
        dueDate: '2027-01-07',
        status: 'DONE',
      }),
    ).toThrow();
  });

  it('enforces upper bounds on long text (20000), single-line text, and arrays (200)', () => {
    const okFinding = FindingInput.parse({
      title: 'Max length description accepted',
      description: 'a'.repeat(20_000),
      areaKey: 'AC',
      likelihood: 2,
      impact: 2,
    });
    expect(okFinding.description).toHaveLength(20_000);

    expect(() =>
      FindingInput.parse({
        title: 'Over-long description rejected',
        description: 'a'.repeat(20_001),
        areaKey: 'AC',
        likelihood: 2,
        impact: 2,
      }),
    ).toThrow();

    expect(() =>
      FindingInput.parse({
        title: 'Over-long references array rejected',
        description: 'Valid description',
        areaKey: 'AC',
        likelihood: 2,
        impact: 2,
        references: Array.from({ length: 201 }, (_, i) => `REF-${i}`),
      }),
    ).toThrow();
  });

  it('rejects ActionInput when both ownerUserId and ownerExternal are set', () => {
    expect(() =>
      ActionInput.parse({
        title: 'Conflicting owners',
        dueDate: '2027-01-07',
        ownerUserId: 'usr_123',
        ownerExternal: { name: 'External Owner', email: 'ext@acme.test' },
      }),
    ).toThrow(/Specify at most one of ownerUserId or ownerExternal/);
  });

  it('validates OrgSettingsUpdateInputSchema, InviteMemberInputSchema, UpdateMemberRoleInputSchema, and AcceptInvitationInputSchema (PLAN 2.5)', () => {
    expect(
      OrgSettingsUpdateInputSchema.parse({
        slaDays: { CRITICAL: 5 },
        reauditMonths: 3,
        evidenceRetentionDays: 365,
        requireMfaForAllMembers: true,
      }),
    ).toEqual({
      slaDays: { CRITICAL: 5 },
      reauditMonths: 3,
      evidenceRetentionDays: 365,
      requireMfaForAllMembers: true,
    });

    expect(OrgSettingsUpdateInputSchema.parse({ evidenceRetentionDays: null })).toEqual({
      evidenceRetentionDays: null,
    });

    expect(() => OrgSettingsUpdateInputSchema.parse({})).toThrow(
      /At least one organization setting must be provided/,
    );
    expect(() => OrgSettingsUpdateInputSchema.parse({ slaDays: {} })).toThrow(
      /At least one organization setting must be provided/,
    );
    expect(() => OrgSettingsUpdateInputSchema.parse({ reauditMonths: 61 })).toThrow();

    const invited = InviteMemberInputSchema.parse({
      email: '  Auditor.Bob@Example.TEST  ',
      role: 'AUDITOR',
    });
    expect(invited).toEqual({ email: 'auditor.bob@example.test', role: 'AUDITOR' });

    // AUDITEE_RESPONDER is audit-scoped (FR-94) and rejected on org-wide member endpoints
    expect(() =>
      InviteMemberInputSchema.parse({
        email: 'responder@example.test',
        role: 'AUDITEE_RESPONDER',
      }),
    ).toThrow();
    expect(() => UpdateMemberRoleInputSchema.parse({ role: 'AUDITEE_RESPONDER' })).toThrow();
    expect(UpdateMemberRoleInputSchema.parse({ role: 'LEAD_AUDITOR' })).toEqual({
      role: 'LEAD_AUDITOR',
    });

    expect(AcceptInvitationInputSchema.parse({ token: ' org1.inv1.sig ' })).toEqual({
      token: 'org1.inv1.sig',
    });
    expect(() => AcceptInvitationInputSchema.parse({ token: '   ' })).toThrow();
  });

  it('validates Task 3.1 auditee/target update schemas, per-type identifier rules, and http/https URL enforcement', () => {
    expect(getIdentifierFieldsForTargetType('WEBSITE')).toEqual(['urls', 'domains']);
    expect(getIdentifierFieldsForTargetType('WEB_API')).toEqual(['apiBaseUrls', 'domains']);
    expect(getIdentifierFieldsForTargetType('MOBILE_IOS')).toEqual(['bundleIds', 'urls']);
    expect(getIdentifierFieldsForTargetType('MOBILE_ANDROID')).toEqual(['bundleIds', 'urls']);
    expect(getIdentifierFieldsForTargetType('INFRASTRUCTURE')).toEqual([
      'ipRanges',
      'cloudAccounts',
    ]);
    expect(getIdentifierFieldsForTargetType('ORGANIZATION')).toEqual([]);

    // ORGANIZATION strips technical identifiers; MOBILE keeps bundleIds + store links (urls)
    expect(
      normalizeTargetIdentifiersForType('ORGANIZATION', {
        urls: ['https://acme.test'],
        ipRanges: ['10.0.0.0/16'],
      }),
    ).toEqual({
      urls: [],
      domains: [],
      bundleIds: [],
      apiBaseUrls: [],
      ipRanges: [],
      cloudAccounts: [],
    });

    expect(
      normalizeTargetIdentifiersForType('MOBILE_IOS', {
        bundleIds: ['com.acme.app'],
        urls: ['https://apps.apple.com/app/id123456'],
        ipRanges: ['10.0.0.0/16'],
      }),
    ).toEqual({
      urls: ['https://apps.apple.com/app/id123456'],
      domains: [],
      bundleIds: ['com.acme.app'],
      apiBaseUrls: [],
      ipRanges: [],
      cloudAccounts: [],
    });

    // Reject dangerous non-HTTP(S) URL schemes (e.g. javascript:, data:, file:)
    expect(() =>
      TargetInput.parse({
        auditeeId: 'aud_1',
        name: 'XSS URL target',
        type: 'WEBSITE',
        environment: 'production',
        identifiers: { urls: ['javascript:alert(1)'] },
      }),
    ).toThrow();
    expect(() =>
      TargetInput.parse({
        auditeeId: 'aud_1',
        name: 'File URL target',
        type: 'WEB_API',
        environment: 'staging',
        identifiers: { apiBaseUrls: ['file:///etc/passwd'] },
      }),
    ).toThrow();

    expect(() => AuditeeUpdateInputSchema.parse({})).toThrow(
      /At least one auditee field must be provided/,
    );
    expect(() => AuditeeUpdateInputSchema.parse({ name: 'Renamed', isSelf: true })).toThrow();
    expect(AuditeeUpdateInputSchema.parse({ name: 'Renamed Supplier', contacts: null })).toEqual({
      name: 'Renamed Supplier',
      contacts: null,
    });

    expect(() => TargetUpdateInputSchema.parse({})).toThrow(
      /At least one target field must be provided/,
    );
    expect(
      TargetUpdateInputSchema.parse({
        environment: 'staging',
        ownerContact: null,
        techStack: null,
      }),
    ).toEqual({
      environment: 'staging',
      ownerContact: null,
      techStack: null,
    });

    expect(TargetListQuerySchema.parse({ auditeeId: 'aud_123', type: 'WEBSITE' })).toEqual({
      auditeeId: 'aud_123',
      type: 'WEBSITE',
    });
    expect(() => TargetListQuerySchema.parse({ type: 'INVALID' })).toThrow();
  });
});
