import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  buildScannerFindingDraft,
  decodeXmlEntities,
  detectScannerFormat,
  htmlToPlainText,
  MAX_FINDING_LOCATIONS,
  mergeScannerIssues,
  parseAndValidateTemplateYaml,
  parseScannerOutput,
  planScannerImport,
  ScannerImportInputSchema,
  ScannerParseError,
  suggestAreaForScannerIssue,
  WSTG_SCANNER_AREA_KEYS,
  type ScannerIssue,
} from '../src/index.js';

const testDir = path.dirname(fileURLToPath(import.meta.url));
const dir = path.join(testDir, 'fixtures', 'scanners');
const fixture = (name: string) => readFileSync(path.join(dir, name), 'utf8');
const WEB_AREAS = ['IG', 'VS', 'AC', 'SM', 'IV', 'SC', 'EH', 'TP', 'BR', 'CM'];
const WSTG_AREAS = [
  'WSTG-INFO',
  'WSTG-CONF',
  'WSTG-IDNT',
  'WSTG-ATHN',
  'WSTG-ATHZ',
  'WSTG-SESS',
  'WSTG-INPV',
  'WSTG-ERRH',
  'WSTG-CRYP',
  'WSTG-BUSL',
  'WSTG-CLNT',
  'WSTG-APIT',
];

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
  it('reads a report that ZAP 2.17.1 wrote about the private test site', () => {
    const issues = parseScannerOutput('zap_json', fixture('zap-2.17.1.json'));
    expect(issues.map((i) => [i.fingerprint, i.severity])).toEqual([
      ['zap:40012', 'high'],
      ['zap:10038', 'medium'],
      ['zap:40035', 'medium'],
      ['zap:10106', 'medium'],
      ['zap:10020', 'medium'],
      ['zap:2', 'low'],
      ['zap:10021', 'low'],
      ['zap:10058', 'info'],
    ]);
    expect(issues[0]!.cwe).toEqual(['CWE-79']);
    expect(issues[0]!.instances).toHaveLength(1);
  });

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

  it('suggests OWASP WSTG 4.2 areas across every rule row and CWE group when web areas are absent', () => {
    // Row 1: Scanner is Trivy -> WSTG-CONF (even with an injection CWE or title)
    expect(
      suggestAreaForScannerIssue(
        issue({ scanner: 'trivy', title: 'SQL injection in pkg', cwe: ['CWE-89'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');

    // Row 2: Title or ruleId config/exposure keywords override CWE (e.g. HSTS CWE-319, Git CWE-200)
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Strict-Transport-Security Header Not Set', cwe: ['CWE-319'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Missing HSTS policy', cwe: ['CWE-319'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Exposed .git directory', cwe: ['CWE-200'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Git Configuration - Detect', cwe: ['CWE-200'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');
    expect(
      suggestAreaForScannerIssue(
        issue({ ruleId: 'dotenv-exposure', title: 'Public .env file', cwe: ['CWE-200'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Backup File Disclosure', cwe: ['CWE-200'] }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');

    // Row 3: CWE table — verify every CWE ID in all 9 WSTG CWE rows
    const cweExpectations: readonly (readonly [readonly number[], string])[] = [
      [[20, 77, 78, 79, 80, 89, 91, 94, 113, 116, 611, 643, 917, 918, 943, 1336], 'WSTG-INPV'],
      [[352, 384, 613, 614, 1004, 1275], 'WSTG-SESS'],
      [[287, 306, 307, 521, 522, 640, 798], 'WSTG-ATHN'],
      [[22, 284, 285, 639, 862, 863], 'WSTG-ATHZ'],
      [[295, 311, 319, 326, 327, 523], 'WSTG-CRYP'],
      [[601, 942, 1021], 'WSTG-CLNT'],
      [[209, 215], 'WSTG-ERRH'],
      [[200, 497, 540], 'WSTG-INFO'],
      [[16, 532, 538, 548, 693, 829, 937, 1035, 1104, 1395], 'WSTG-CONF'],
    ];
    for (const [ids, expectedArea] of cweExpectations) {
      for (const id of ids) {
        expect(
          suggestAreaForScannerIssue(
            issue({ title: 'Generic alert', cwe: [`CWE-${id}`] }),
            WSTG_AREAS,
          ),
        ).toBe(expectedArea);
      }
    }

    // Row 4: clickjack, redirect, cors -> WSTG-CLNT
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Clickjacking frameable page' }), WSTG_AREAS),
    ).toBe('WSTG-CLNT');
    expect(suggestAreaForScannerIssue(issue({ title: 'Open Redirect' }), WSTG_AREAS)).toBe(
      'WSTG-CLNT',
    );
    expect(
      suggestAreaForScannerIssue(
        issue({ ruleId: 'cors-wildcard', title: 'Wildcard origin' }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CLNT');

    // Row 5: cookie, session, csrf -> WSTG-SESS
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Cookie No HttpOnly Flag' }), WSTG_AREAS),
    ).toBe('WSTG-SESS');
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Session ID in URL Rewrite' }), WSTG_AREAS),
    ).toBe('WSTG-SESS');
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Absence of Anti-CSRF Tokens' }), WSTG_AREAS),
    ).toBe('WSTG-SESS');

    // Row 6: tls, ssl, certificate, cipher -> WSTG-CRYP
    expect(suggestAreaForScannerIssue(issue({ title: 'Deprecated TLS version' }), WSTG_AREAS)).toBe(
      'WSTG-CRYP',
    );
    expect(suggestAreaForScannerIssue(issue({ title: 'Weak SSL configuration' }), WSTG_AREAS)).toBe(
      'WSTG-CRYP',
    );
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Expired server certificate' }), WSTG_AREAS),
    ).toBe('WSTG-CRYP');
    expect(suggestAreaForScannerIssue(issue({ title: 'Weak CBC cipher suite' }), WSTG_AREAS)).toBe(
      'WSTG-CRYP',
    );

    // Row 7: xss, cross site scripting, inject, sqli, ssrf, xxe, rce -> WSTG-INPV
    expect(suggestAreaForScannerIssue(issue({ title: 'Reflected XSS' }), WSTG_AREAS)).toBe(
      'WSTG-INPV',
    );
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Cross Site Scripting (DOM)' }), WSTG_AREAS),
    ).toBe('WSTG-INPV');
    expect(suggestAreaForScannerIssue(issue({ title: 'LDAP Injection' }), WSTG_AREAS)).toBe(
      'WSTG-INPV',
    );
    expect(suggestAreaForScannerIssue(issue({ ruleId: 'blind-sqli' }), WSTG_AREAS)).toBe(
      'WSTG-INPV',
    );
    expect(suggestAreaForScannerIssue(issue({ title: 'Metadata SSRF' }), WSTG_AREAS)).toBe(
      'WSTG-INPV',
    );
    expect(suggestAreaForScannerIssue(issue({ title: 'External entity XXE' }), WSTG_AREAS)).toBe(
      'WSTG-INPV',
    );
    expect(suggestAreaForScannerIssue(issue({ ruleId: 'spring-rce' }), WSTG_AREAS)).toBe(
      'WSTG-INPV',
    );

    // Row 8: traversal -> WSTG-ATHZ
    expect(suggestAreaForScannerIssue(issue({ title: 'Path Traversal' }), WSTG_AREAS)).toBe(
      'WSTG-ATHZ',
    );

    // Row 9: stack trace, error message, debug -> WSTG-ERRH
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Application stack trace' }), WSTG_AREAS),
    ).toBe('WSTG-ERRH');
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Verbose SQL error message' }), WSTG_AREAS),
    ).toBe('WSTG-ERRH');
    expect(suggestAreaForScannerIssue(issue({ title: 'Werkzeug debug console' }), WSTG_AREAS)).toBe(
      'WSTG-ERRH',
    );

    // Row 10 & whole-word guard: "resource" / "source" / other embedded short tokens do not false-match
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Subresource Integrity Attribute Missing', ruleId: 'sri-resource-source' }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');
    expect(
      suggestAreaForScannerIssue(
        issue({ title: 'Database cursors hassle atlas', ruleId: 'generic-check' }),
        WSTG_AREAS,
      ),
    ).toBe('WSTG-CONF');

    // Web + WSTG together: web rules (including VS fallback) stay ahead regardless of template order
    expect(
      suggestAreaForScannerIssue(issue({ cwe: ['CWE-79'] }), [...WEB_AREAS, ...WSTG_AREAS]),
    ).toBe('IV');
    expect(
      suggestAreaForScannerIssue(issue({ cwe: ['CWE-79'] }), [...WSTG_AREAS, ...WEB_AREAS]),
    ).toBe('IV');
    expect(
      suggestAreaForScannerIssue(issue({ title: 'Unclassified scanner note' }), [
        ...WSTG_AREAS,
        ...WEB_AREAS,
      ]),
    ).toBe('VS');

    // Non-web, non-WSTG template still falls back to first available area
    expect(suggestAreaForScannerIssue(issue({ cwe: ['CWE-79'] }), ['ORG'])).toBe('ORG');
  });

  it('references only WSTG area keys that exist in content/templates/owasp-wstg-4-2.yaml', () => {
    const rawWstgYaml = readFileSync(
      path.resolve(testDir, '../../../content/templates/owasp-wstg-4-2.yaml'),
      'utf8',
    );
    const parsed = parseAndValidateTemplateYaml(rawWstgYaml);
    expect(parsed.ok).toBe(true);
    if (!parsed.ok) {
      return;
    }
    const templateAreaKeys = new Set(parsed.content.areas.map((a) => a.key));
    expect(WSTG_SCANNER_AREA_KEYS.length).toBeGreaterThan(0);
    for (const areaKey of WSTG_SCANNER_AREA_KEYS) {
      expect(templateAreaKeys.has(areaKey)).toBe(true);
    }
  });

  it('populates cweId and affectedLocations while skipping invalid, duplicate, non-HTTP, and excess locations', () => {
    // ZAP JSON carries CWE, URL, method, and parameter (param -> parameter)
    const zapIssues = parseScannerOutput('zap_json', fixture('zap.json'));
    const xssDraft = buildScannerFindingDraft(zapIssues[0]!, 'WSTG-INPV')!;
    expect(xssDraft.cweId).toBe('CWE-79');
    expect(xssDraft.affectedLocations).toEqual([
      { url: 'https://portal.example.com/search?q=x', method: 'GET', parameter: 'q' },
      { url: 'https://portal.example.com/search?q=y', method: 'GET', parameter: 'q' },
    ]);
    // Description text remains unchanged
    expect(xssDraft.description).toContain('Seen on 2 locations:');
    expect(xssDraft.description).toContain('Imported from OWASP ZAP (40012, CWE-79)');

    // ZAP XML carries method when present and omits absent parameter
    const [csrfIssue] = parseScannerOutput('zap_xml', fixture('zap.xml'));
    const csrfDraft = buildScannerFindingDraft(csrfIssue!, 'WSTG-SESS')!;
    expect(csrfDraft.cweId).toBe('CWE-352');
    expect(csrfDraft.affectedLocations).toEqual([
      { url: 'https://portal.example.com/login', method: 'GET' },
    ]);

    // Trivy package instances are skipped without failing; valid CWE is kept
    const trivyIssues = parseScannerOutput('trivy_json', fixture('trivy.json'));
    const trivyDraft = buildScannerFindingDraft(trivyIssues[0]!, 'WSTG-CONF')!;
    expect(trivyDraft.cweId).toBe('CWE-1050');
    expect(trivyDraft.affectedLocations).toEqual([]);

    // Mixed invalid CWEs, duplicates, > 50 URLs, over-long URL, unknown method, empty param, host:port, Trivy package
    const overLongUrl = `https://portal.example.com/${'a'.repeat(2000)}`;
    const manyValidInstances = Array.from({ length: 55 }, (_, idx) => ({
      uri: `https://portal.example.com/items/${idx}`,
      method: 'POST',
      param: 'id',
    }));
    const mixedDraft = buildScannerFindingDraft(
      issue({
        cwe: ['CWE-0', 'not-a-cwe', 'cwe-89', 'CWE-79'],
        instances: [
          'https://portal.example.com/dup',
          'portal.example.com:443',
          'braces@3.0.2 (package-lock.json)',
        ],
        instanceDetails: [
          { uri: 'https://portal.example.com/dup', method: 'GET', param: 'token' },
          { uri: 'https://portal.example.com/dup', method: 'get', param: ' token ' },
          { uri: 'https://portal.example.com/trace-endpoint', method: 'TRACE', param: '   ' },
          { uri: overLongUrl, method: 'GET', param: 'q' },
          { uri: 'portal.example.com:443' },
          { uri: '192.0.2.15:8443' },
          { uri: 'braces@3.0.2 (package-lock.json)' },
          ...manyValidInstances,
        ],
      }),
      'WSTG-INPV',
    )!;
    expect(mixedDraft.cweId).toBe('CWE-89');
    expect(mixedDraft.affectedLocations).toHaveLength(MAX_FINDING_LOCATIONS);
    expect(mixedDraft.affectedLocations[0]).toEqual({
      url: 'https://portal.example.com/dup',
      method: 'GET',
      parameter: 'token',
    });
    // Unknown method 'TRACE' and whitespace-only param are omitted while keeping the valid URL
    expect(mixedDraft.affectedLocations[1]).toEqual({
      url: 'https://portal.example.com/trace-endpoint',
    });
    // Remaining 48 slots are filled by distinct valid URLs 0..47 (items 48..54 capped by MAX_FINDING_LOCATIONS)
    expect(mixedDraft.affectedLocations[2]).toEqual({
      url: 'https://portal.example.com/items/0',
      method: 'POST',
      parameter: 'id',
    });
    expect(mixedDraft.affectedLocations[49]).toEqual({
      url: 'https://portal.example.com/items/47',
      method: 'POST',
      parameter: 'id',
    });

    // When no CWE passes CweIdSchema, cweId is omitted
    const noValidCweDraft = buildScannerFindingDraft(
      issue({ cwe: ['CWE-0', 'INVALID'] }),
      'WSTG-CONF',
    )!;
    expect('cweId' in noValidCweDraft).toBe(false);
    expect(noValidCweDraft.cweId).toBeUndefined();

    // Parameters with NUL or unpaired surrogates are left out while keeping URL + method; URLs with unpaired surrogates are skipped
    const badCharsDraft = buildScannerFindingDraft(
      issue({
        instances: [
          'https://portal.example.com/nul-param',
          'https://portal.example.com/surrogate-param',
          'https://portal.example.com/bad-\ud800-url',
        ],
        instanceDetails: [
          { uri: 'https://portal.example.com/nul-param', method: 'GET', param: 'q\u0000x' },
          { uri: 'https://portal.example.com/surrogate-param', method: 'POST', param: 'p\ud800y' },
          { uri: 'https://portal.example.com/bad-\ud800-url', method: 'GET', param: 'ok' },
        ],
      }),
      'WSTG-INPV',
    )!;
    expect(badCharsDraft.affectedLocations).toEqual([
      { url: 'https://portal.example.com/nul-param', method: 'GET' },
      { url: 'https://portal.example.com/surrogate-param', method: 'POST' },
    ]);
  });

  it('keeps characters Postgres cannot store out of every saved text field', () => {
    const uri = 'https://portal.example.com/two\u0000x';
    const badUrlDraft = buildScannerFindingDraft(issue({ instances: [uri] }), 'WSTG-INPV')!;
    expect(badUrlDraft.affectedAsset).toBe('https://portal.example.com/two\uFFFDx');
    expect(badUrlDraft.description).toContain('- https://portal.example.com/two\uFFFDx');
    expect(badUrlDraft.affectedLocations).toEqual([]);

    const nucleiLine = JSON.stringify({
      'template-id': 'bad\u0000id',
      info: {
        name: 'Bad\u0000name 😀',
        severity: 'high',
        description: 'Text\ud800here',
        remediation: 'Fix\u0000it',
        reference: ['https://ref.example.com/a\u0000b'],
        classification: { 'cve-id': ['CVE-\u0000'], 'cwe-id': ['CWE-79'] },
      },
      'matched-at': uri,
    });
    const issues = parseScannerOutput('nuclei_jsonl', nucleiLine);
    const [entry] = planScannerImport({
      issues,
      availableAreaKeys: WEB_AREAS,
      existingFindings: [],
    });
    const draft = entry!.draft!;
    expect(draft.title).toBe('Bad\uFFFDname 😀');
    expect(draft.remediation).toBe('Fix\uFFFDit');
    for (const text of [
      draft.fingerprint,
      draft.title,
      draft.description,
      draft.remediation!,
      draft.affectedAsset!,
      ...draft.references,
    ]) {
      expect(text).not.toMatch(/\0|\p{Surrogate}/u);
    }

    // Importing the same file again recognises the saved finding.
    const [again] = planScannerImport({
      issues,
      availableAreaKeys: WEB_AREAS,
      existingFindings: [
        { code: 'F-001', title: 'Renamed', scannerFingerprint: draft.fingerprint },
      ],
    });
    expect(again).toMatchObject({ skip: 'already_imported', duplicateOf: 'F-001' });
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
