import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  buildScannerFindingDraft,
  decodeXmlEntities,
  detectScannerFormat,
  htmlToPlainText,
  mergeScannerIssues,
  parseScannerOutput,
  planScannerImport,
  ScannerImportInputSchema,
  ScannerParseError,
  suggestAreaForScannerIssue,
  type ScannerIssue,
} from '../src/index.js';

const dir = path.join(path.dirname(fileURLToPath(import.meta.url)), 'fixtures', 'scanners');
const fixture = (name: string) => readFileSync(path.join(dir, name), 'utf8');
const WEB_AREAS = ['IG', 'VS', 'AC', 'SM', 'IV', 'SC', 'EH', 'TP', 'BR', 'CM'];

describe('scanner format detection', () => {
  it('recognises each supported format', () => {
    expect(detectScannerFormat('zap.json', fixture('zap.json'))).toBe('zap_json');
    expect(detectScannerFormat('report.xml', fixture('zap.xml'))).toBe('zap_xml');
    expect(detectScannerFormat('out.jsonl', fixture('nuclei.jsonl'))).toBe('nuclei_jsonl');
    expect(detectScannerFormat('results.json', fixture('nuclei.jsonl'))).toBe('nuclei_jsonl');
    expect(detectScannerFormat('trivy.json', fixture('trivy.json'))).toBe('trivy_json');
    expect(detectScannerFormat('x.xml', '<html></html>')).toBeNull();
    expect(detectScannerFormat('x.txt', 'hello')).toBeNull();
  });
});

describe('ZAP parsing', () => {
  it('reads the JSON report, merges repeated alerts and drops false positives', () => {
    const issues = parseScannerOutput('zap_json', fixture('zap.json'));
    expect(issues.map((i) => [i.fingerprint, i.severity])).toEqual([
      ['zap:40012', 'high'],
      ['zap:10038', 'medium'],
      ['zap:10096', 'info'],
    ]);
    const xss = issues[0]!;
    expect(xss.description).toBe('Cross-site Scripting (XSS) is an attack technique & more.');
    expect(xss.remediation).toBe('Encode output.\n\nValidate input.');
    expect(xss.references).toEqual([
      'https://owasp.org/www-community/attacks/xss/',
      'https://cwe.mitre.org/data/definitions/79.html',
    ]);
    expect(xss.instances).toHaveLength(2);
    expect(xss.cwe).toEqual(['CWE-79']);
    const csp = issues[1]!;
    expect(csp.instances).toEqual(['https://portal.example.com/', 'https://api.example.com/']);
  });

  it('reads the XML report and refuses DOCTYPE declarations', () => {
    const [csrf] = parseScannerOutput('zap_xml', fixture('zap.xml'));
    expect(csrf).toMatchObject({
      fingerprint: 'zap:10202',
      severity: 'medium',
      title: 'Absence of Anti-CSRF Tokens',
      instances: ['https://portal.example.com/login'],
      cwe: ['CWE-352'],
    });
    expect(csrf!.description).toContain('No Anti-CSRF tokens');
    expect(() =>
      parseScannerOutput('zap_xml', '<!DOCTYPE x [<!ENTITY a "b">]><OWASPZAPReport/>'),
    ).toThrow(ScannerParseError);
    expect(() => parseScannerOutput('zap_xml', '<report/>')).toThrow('not an OWASP ZAP report');
  });

  it('rejects broken JSON', () => {
    expect(() => parseScannerOutput('zap_json', '{')).toThrow('not valid JSON');
    expect(() => parseScannerOutput('zap_json', '{}')).toThrow('no "site" list');
  });
});

describe('nuclei and Trivy parsing', () => {
  it('reads nuclei JSON lines and JSON arrays', () => {
    const issues = parseScannerOutput('nuclei_jsonl', fixture('nuclei.jsonl'));
    expect(issues.map((i) => i.fingerprint)).toEqual([
      'nuclei:CVE-2021-44228',
      'nuclei:git-config',
      'nuclei:tech-detect',
    ]);
    expect(issues[0]).toMatchObject({
      severity: 'critical',
      cve: ['CVE-2021-44228'],
      cwe: ['CWE-502'],
      remediation: 'Upgrade to Log4j 2.17.1 or later.',
      instances: ['https://api.example.com/login'],
    });
    const asArray = `[${fixture('nuclei.jsonl').trim().split('\n').join(',')}]`;
    expect(parseScannerOutput('nuclei_jsonl', asArray)).toHaveLength(3);
    expect(() => parseScannerOutput('nuclei_jsonl', '{"a":1}\nnope')).toThrow('Line 2');
    expect(() => parseScannerOutput('nuclei_jsonl', '{"a":1}')).toThrow('No nuclei results');
    expect(() => parseScannerOutput('nuclei_jsonl', '[nope')).toThrow('not valid JSON');
  });

  it('reads Trivy vulnerabilities per package', () => {
    const issues = parseScannerOutput('trivy_json', fixture('trivy.json'));
    expect(issues.map((i) => [i.fingerprint, i.severity])).toEqual([
      ['trivy:CVE-2024-4068:braces', 'high'],
      ['trivy:CVE-2023-0001:left-pad', 'info'],
    ]);
    expect(issues[0]!.remediation).toBe('Upgrade braces from 3.0.2 to 3.0.3 or later.');
    expect(issues[0]!.references).toEqual([
      'https://avd.aquasec.com/nvd/cve-2024-4068',
      'https://github.com/advisories/GHSA-grv7-fg5c-xmjg',
    ]);
    expect(issues[1]!.remediation).toContain('No fixed version');
    expect(() => parseScannerOutput('trivy_json', '{}')).toThrow('no "Results"');
    expect(() => parseScannerOutput('trivy_json', 'x')).toThrow('not valid JSON');
  });

  it('refuses files over the size limit', () => {
    expect(() => parseScannerOutput('zap_json', ' '.repeat(5_000_001))).toThrow('5 MB');
  });
});

describe('draft findings and de-duplication', () => {
  const issue = (overrides: Partial<ScannerIssue>): ScannerIssue => ({
    fingerprint: 'zap:1',
    scanner: 'zap',
    ruleId: '1',
    title: 'Something',
    severity: 'medium',
    description: '',
    remediation: null,
    references: [],
    instances: [],
    cwe: [],
    cve: [],
    ...overrides,
  });

  it('suggests areas by scanner, CWE and keywords', () => {
    expect(suggestAreaForScannerIssue(issue({ scanner: 'trivy' }), WEB_AREAS)).toBe('TP');
    expect(suggestAreaForScannerIssue(issue({ cwe: ['CWE-79'] }), WEB_AREAS)).toBe('IV');
    expect(suggestAreaForScannerIssue(issue({ title: 'Cookie without HttpOnly' }), WEB_AREAS)).toBe(
      'SM',
    );
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Strict-Transport-Security header' }), WEB_AREAS),
    ).toBe('SC');
    expect(suggestAreaForScannerIssue(issue({ title: 'Stack trace disclosure' }), WEB_AREAS)).toBe(
      'EH',
    );
    expect(suggestAreaForScannerIssue(issue({ title: 'SQL injection' }), WEB_AREAS)).toBe('IV');
    expect(suggestAreaForScannerIssue(issue({ title: 'Outdated library' }), WEB_AREAS)).toBe('TP');
    expect(suggestAreaForScannerIssue(issue({}), WEB_AREAS)).toBe('VS');
    expect(suggestAreaForScannerIssue(issue({}), ['ORG'])).toBe('ORG');
    expect(suggestAreaForScannerIssue(issue({}), [])).toBeNull();
  });

  it('builds a draft with risk from severity and a capped location list', () => {
    const draft = buildScannerFindingDraft(
      issue({
        severity: 'critical',
        cve: ['CVE-1'],
        instances: Array.from({ length: 30 }, (_, i) => `https://a.example.com/${i}`),
      }),
      'VS',
    )!;
    expect(draft).toMatchObject({ likelihood: 5, impact: 5, riskLevel: 'CRITICAL', areaKey: 'VS' });
    expect(draft.description).toContain('Seen on 30 locations');
    expect(draft.description).toContain('and 5 more');
    expect(draft.description).toContain('Imported from OWASP ZAP (1, CVE-1)');
    expect(draft.affectedAsset).toBe('https://a.example.com/0');
    expect(buildScannerFindingDraft(issue({ severity: 'info' }), 'VS')).toBeNull();
    expect(buildScannerFindingDraft(issue({ severity: 'low' }), 'VS')!.riskLevel).toBe('LOW');
  });

  it('skips informational issues and duplicates of existing findings', () => {
    const issues = parseScannerOutput('zap_json', fixture('zap.json'));
    const plan = planScannerImport({
      issues,
      availableAreaKeys: WEB_AREAS,
      existingFindings: [
        { code: 'F-001', title: 'Old', scannerFingerprint: 'zap:40012' },
        {
          code: 'F-002',
          title: 'content security policy (csp) header not set',
          scannerFingerprint: null,
        },
      ],
    });
    expect(plan.map((p) => [p.issue.fingerprint, p.skip, p.duplicateOf])).toEqual([
      ['zap:40012', 'already_imported', 'F-001'],
      ['zap:10038', 'same_title', 'F-002'],
      ['zap:10096', 'informational', null],
    ]);
    const withInfo = planScannerImport({
      issues,
      availableAreaKeys: WEB_AREAS,
      existingFindings: [],
      includeInformational: true,
    });
    expect(withInfo.every((p) => p.draft !== null)).toBe(true);
    expect(withInfo[0]!.draft!.areaKey).toBe('IV');
    expect(withInfo[2]!.draft!.riskLevel).toBe('LOW');
  });

  it('caps the number of drafts per file', () => {
    const many = Array.from({ length: 305 }, (_, i) =>
      issue({ fingerprint: `zap:${i}`, ruleId: String(i), title: `Issue ${i}` }),
    );
    const plan = planScannerImport({
      issues: many,
      availableAreaKeys: WEB_AREAS,
      existingFindings: [],
    });
    expect(plan.filter((p) => p.skip === 'limit')).toHaveLength(5);
  });

  it('merges by fingerprint and keeps the highest severity', () => {
    const merged = mergeScannerIssues([
      issue({
        severity: 'low',
        instances: ['a'],
        references: ['r1'],
        cwe: ['CWE-1'],
        cve: ['CVE-1'],
      }),
      issue({ severity: 'high', instances: ['b', 'a'], references: ['r2'] }),
    ]);
    expect(merged).toHaveLength(1);
    expect(merged[0]).toMatchObject({
      severity: 'high',
      instances: ['a', 'b'],
      references: ['r1', 'r2'],
    });
  });

  it('decodes entities and strips HTML', () => {
    expect(decodeXmlEntities('&lt;a&gt; &#65;&#x42; &unknown; &#x110000;')).toBe(
      '<a> AB &unknown; &#x110000;',
    );
    expect(htmlToPlainText('<ul><li>One</li><li>Two</li></ul>line<br/>break')).toBe(
      '- One\n\n- Two\n\nline\nbreak',
    );
  });

  it('validates the import input', () => {
    expect(ScannerImportInputSchema.parse({ fileName: 'a.json', content: '{}' })).toMatchObject({
      dryRun: false,
      includeInformational: false,
    });
    expect(ScannerImportInputSchema.safeParse({ fileName: 'a.json', content: '' }).success).toBe(
      false,
    );
    expect(
      ScannerImportInputSchema.safeParse({ fileName: 'a.json', content: '{}', format: 'burp' })
        .success,
    ).toBe(false);
  });
});
