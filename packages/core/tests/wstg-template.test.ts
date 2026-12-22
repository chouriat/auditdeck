import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  AuditPartyValues,
  exportTemplateToYaml,
  generateAuditItems,
  loadContent,
  parseAndValidateTemplateYaml,
  resolveProfile,
} from '../src/index.js';

const contentDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../content');
const wstgYamlRaw = readFileSync(path.join(contentDir, 'templates', 'owasp-wstg-4-2.yaml'), 'utf8');
const readYaml = (...segments: string[]): unknown =>
  parse(readFileSync(path.join(contentDir, ...segments), 'utf8'));

const loaded = loadContent({
  auditProfiles: readYaml('audit-profiles.yaml'),
  frameworks: readYaml('frameworks.yaml'),
  templates: readdirSync(path.join(contentDir, 'templates'))
    .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
    .sort()
    .map((f) => readYaml('templates', f)),
});

const EXPECTED_AREAS: ReadonlyArray<readonly [string, number]> = [
  ['WSTG-INFO', 10],
  ['WSTG-CONF', 11],
  ['WSTG-IDNT', 5],
  ['WSTG-ATHN', 10],
  ['WSTG-ATHZ', 4],
  ['WSTG-SESS', 9],
  ['WSTG-INPV', 20],
  ['WSTG-ERRH', 2],
  ['WSTG-CRYP', 4],
  ['WSTG-BUSL', 9],
  ['WSTG-CLNT', 13],
  ['WSTG-APIT', 1],
];

const EXPECTED_WSTG_V42_REFERENCES = [
  'WSTG-v42-INFO-01',
  'WSTG-v42-INFO-02',
  'WSTG-v42-INFO-03',
  'WSTG-v42-INFO-04',
  'WSTG-v42-INFO-05',
  'WSTG-v42-INFO-06',
  'WSTG-v42-INFO-07',
  'WSTG-v42-INFO-08',
  'WSTG-v42-INFO-09',
  'WSTG-v42-INFO-10',
  'WSTG-v42-CONF-01',
  'WSTG-v42-CONF-02',
  'WSTG-v42-CONF-03',
  'WSTG-v42-CONF-04',
  'WSTG-v42-CONF-05',
  'WSTG-v42-CONF-06',
  'WSTG-v42-CONF-07',
  'WSTG-v42-CONF-08',
  'WSTG-v42-CONF-09',
  'WSTG-v42-CONF-10',
  'WSTG-v42-CONF-11',
  'WSTG-v42-IDNT-01',
  'WSTG-v42-IDNT-02',
  'WSTG-v42-IDNT-03',
  'WSTG-v42-IDNT-04',
  'WSTG-v42-IDNT-05',
  'WSTG-v42-ATHN-01',
  'WSTG-v42-ATHN-02',
  'WSTG-v42-ATHN-03',
  'WSTG-v42-ATHN-04',
  'WSTG-v42-ATHN-05',
  'WSTG-v42-ATHN-06',
  'WSTG-v42-ATHN-07',
  'WSTG-v42-ATHN-08',
  'WSTG-v42-ATHN-09',
  'WSTG-v42-ATHN-10',
  'WSTG-v42-ATHZ-01',
  'WSTG-v42-ATHZ-02',
  'WSTG-v42-ATHZ-03',
  'WSTG-v42-ATHZ-04',
  'WSTG-v42-SESS-01',
  'WSTG-v42-SESS-02',
  'WSTG-v42-SESS-03',
  'WSTG-v42-SESS-04',
  'WSTG-v42-SESS-05',
  'WSTG-v42-SESS-06',
  'WSTG-v42-SESS-07',
  'WSTG-v42-SESS-08',
  'WSTG-v42-SESS-09',
  'WSTG-v42-INPV-01',
  'WSTG-v42-INPV-02',
  'WSTG-v42-INPV-03',
  'WSTG-v42-INPV-04',
  'WSTG-v42-INPV-05',
  'WSTG-v42-INPV-06',
  'WSTG-v42-INPV-07',
  'WSTG-v42-INPV-08',
  'WSTG-v42-INPV-09',
  'WSTG-v42-INPV-10',
  'WSTG-v42-INPV-11',
  'WSTG-v42-INPV-12',
  'WSTG-v42-INPV-13',
  'WSTG-v42-INPV-14',
  'WSTG-v42-INPV-15',
  'WSTG-v42-INPV-16',
  'WSTG-v42-INPV-17',
  'WSTG-v42-INPV-18',
  'WSTG-v42-INPV-19',
  'WSTG-v42-ERRH-01',
  'WSTG-v42-ERRH-02',
  'WSTG-v42-CRYP-01',
  'WSTG-v42-CRYP-02',
  'WSTG-v42-CRYP-03',
  'WSTG-v42-CRYP-04',
  'WSTG-v42-BUSL-01',
  'WSTG-v42-BUSL-02',
  'WSTG-v42-BUSL-03',
  'WSTG-v42-BUSL-04',
  'WSTG-v42-BUSL-05',
  'WSTG-v42-BUSL-06',
  'WSTG-v42-BUSL-07',
  'WSTG-v42-BUSL-08',
  'WSTG-v42-BUSL-09',
  'WSTG-v42-CLNT-01',
  'WSTG-v42-CLNT-02',
  'WSTG-v42-CLNT-03',
  'WSTG-v42-CLNT-04',
  'WSTG-v42-CLNT-05',
  'WSTG-v42-CLNT-06',
  'WSTG-v42-CLNT-07',
  'WSTG-v42-CLNT-08',
  'WSTG-v42-CLNT-09',
  'WSTG-v42-CLNT-10',
  'WSTG-v42-CLNT-11',
  'WSTG-v42-CLNT-12',
  'WSTG-v42-CLNT-13',
  'WSTG-v42-APIT-01',
] as const;

describe('Task 10.1: OWASP WSTG 4.2 system template (FR-110)', () => {
  const wstg = loaded.templates.find((t) => t.key === 'owasp-wstg-4-2')!;
  const allItems = wstg.areas.flatMap((a) => a.items);

  it('has the expected metadata, OWASP CC BY-SA 4.0 attribution, 12 areas in guide order, and 98 items', () => {
    expect(wstg).toBeDefined();
    expect(wstg.name).toBe('OWASP WSTG 4.2 Web Penetration Test');
    expect(wstg.version).toBe(1);
    expect(wstg.objectives).toEqual([
      'PENETRATION_SOCIAL_ENGINEERING',
      'VULNERABILITY_CONFIGURATION',
    ]);
    expect(wstg.recommendedParties).toEqual(['INTERNAL', 'SECOND_PARTY', 'EXTERNAL']);
    expect(wstg.reportTitle).toBe('Penetration Test Report for {target}');
    expect(wstg.description).toContain('(c) OWASP Foundation, CC BY-SA 4.0');
    expect(wstgYamlRaw.startsWith('# AuditDeck system template:')).toBe(true);
    expect(wstgYamlRaw).toContain('(c) OWASP Foundation');
    expect(wstgYamlRaw).toContain('CC BY-SA 4.0');

    expect(wstg.areas.map((a) => [a.key, a.items.length])).toEqual(EXPECTED_AREAS);
    expect(allItems).toHaveLength(98);
  });

  it('covers all 97 distinct WSTG-v42-* reference IDs and splits duplicate WSTG-INPV-13 into 13A and 13B', () => {
    expect(EXPECTED_WSTG_V42_REFERENCES).toHaveLength(97);
    expect(new Set(EXPECTED_WSTG_V42_REFERENCES).size).toBe(97);

    for (const item of allItems) {
      expect(item.references[0]).toMatch(/^WSTG-v42-/);
    }

    const v42Refs = new Set(
      allItems.flatMap((item) => item.references.filter((ref) => ref.startsWith('WSTG-v42-'))),
    );
    expect(v42Refs).toEqual(new Set(EXPECTED_WSTG_V42_REFERENCES));

    const inpv13a = allItems.find((i) => i.key === 'WSTG-INPV-13A');
    const inpv13b = allItems.find((i) => i.key === 'WSTG-INPV-13B');
    expect(inpv13a?.title).toContain('Buffer Overflow');
    expect(inpv13b?.title).toContain('Format String');
    expect(inpv13a?.references[0]).toBe('WSTG-v42-INPV-13');
    expect(inpv13b?.references[0]).toBe('WSTG-v42-INPV-13');
  });

  it('gives every item a unique why and passCriteria, 2-5 concrete howToTest steps, and expected severities/safeguards', () => {
    expect(new Set(allItems.map((i) => i.why)).size).toBe(98);
    expect(new Set(allItems.map((i) => i.passCriteria)).size).toBe(98);
    expect(new Set(allItems.map((i) => i.remediationHint)).size).toBe(98);

    for (const item of allItems) {
      expect(item.howToTest.length).toBeGreaterThanOrEqual(2);
      expect(item.howToTest.length).toBeLessThanOrEqual(5);
      expect(item.remediationHint?.trim().length).toBeGreaterThan(10);
    }

    const byKey = new Map(allItems.map((i) => [i.key, i]));

    // Critical-impact tests
    for (const key of [
      'WSTG-ATHN-02',
      'WSTG-ATHN-04',
      'WSTG-INPV-05',
      'WSTG-INPV-11',
      'WSTG-INPV-12',
      'WSTG-INPV-18',
    ]) {
      expect(byKey.get(key)?.defaultSeverity).toBe('CRITICAL');
    }

    // Fingerprinting tests
    for (const key of ['WSTG-INFO-02', 'WSTG-INFO-08', 'WSTG-INFO-09']) {
      expect(byKey.get(key)?.defaultSeverity).toBe('LOW');
    }

    // Retired Flash / Silverlight tests
    for (const key of ['WSTG-CONF-08', 'WSTG-CLNT-08']) {
      const item = byKey.get(key)!;
      expect(item.defaultSeverity).toBe('LOW');
      expect(
        item.howToTest[0]?.startsWith(
          'Mark N/A unless Flash or Silverlight content is still served',
        ),
      ).toBe(true);
    }

    // Potentially harmful techniques guard on RoE first
    for (const key of [
      'WSTG-CONF-06',
      'WSTG-CONF-11',
      'WSTG-ATHN-03',
      'WSTG-INPV-07',
      'WSTG-INPV-13A',
      'WSTG-INPV-13B',
      'WSTG-INPV-15',
      'WSTG-BUSL-04',
      'WSTG-BUSL-05',
      'WSTG-BUSL-08',
      'WSTG-BUSL-09',
      'WSTG-APIT-01',
    ]) {
      expect(
        byKey.get(key)?.howToTest[0]?.startsWith('Confirm the rules of engagement allow this test'),
      ).toBe(true);
    }
  });

  it('contains no AuditDeck-internal or single-stack terms across any item text', () => {
    const auditDeckTerms =
      /z\.strictObject|\bZod\b|\bAPP_URL\b|\bPrisma\b|\$queryRaw|verifiedById|actorUserId|\borgId\b|[Pp]ublish[- ]gate|\bCAPs?\b|SE metrics|[Pp]assive (checks?|probes?)|AI draft|IN_REVIEW|[Rr]esponder/;

    for (const item of allItems) {
      const texts = [
        item.title,
        item.why,
        ...item.howToTest,
        item.passCriteria,
        item.remediationHint ?? '',
        ...item.tools,
        ...item.references,
      ];
      for (const text of texts) {
        expect(text, `${item.key}: ${text}`).not.toMatch(auditDeckTerms);
      }
    }
  });

  it('generates 98 items for a WEBSITE target and 84 items for a WEB_API target', () => {
    const websiteItems = generateAuditItems([wstg], ['WEBSITE']);
    const webApiItems = generateAuditItems([wstg], ['WEB_API']);

    expect(websiteItems).toHaveLength(98);
    expect(webApiItems).toHaveLength(84);

    const websiteOnlyKeys = allItems
      .filter((i) => i.appliesTo.length === 1 && i.appliesTo[0] === 'WEBSITE')
      .map((i) => i.key);
    expect(websiteOnlyKeys).toEqual([
      'WSTG-ATHN-05',
      'WSTG-ATHN-06',
      'WSTG-SESS-05',
      'WSTG-CLNT-01',
      'WSTG-CLNT-02',
      'WSTG-CLNT-03',
      'WSTG-CLNT-04',
      'WSTG-CLNT-05',
      'WSTG-CLNT-06',
      'WSTG-CLNT-08',
      'WSTG-CLNT-09',
      'WSTG-CLNT-11',
      'WSTG-CLNT-12',
      'WSTG-CLNT-13',
    ]);
  });

  it('suggests [owasp-wstg-4-2, social-engineering] for penetration tests while keeping web-app-security-audit selectable and round-trippable', () => {
    for (const party of AuditPartyValues) {
      const profile = resolveProfile(loaded.auditProfiles, party, [
        'PENETRATION_SOCIAL_ENGINEERING',
      ]);
      expect(profile.suggestedTemplates).toEqual(['owasp-wstg-4-2', 'social-engineering']);
    }

    const webTemplate = loaded.templates.find((t) => t.key === 'web-app-security-audit')!;
    expect(webTemplate.objectives).toContain('PENETRATION_SOCIAL_ENGINEERING');

    const exported = exportTemplateToYaml(wstg);
    const reimported = parseAndValidateTemplateYaml(exported);
    expect(reimported.ok).toBe(true);
    if (reimported.ok) {
      expect(reimported.content.key).toBe('owasp-wstg-4-2');
      expect(reimported.content.areas.flatMap((a) => a.items)).toHaveLength(98);
    }
  });
});
