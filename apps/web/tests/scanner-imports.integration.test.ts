import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { afterAll, beforeAll, describe, expect, it } from 'vitest';

import { ActivityAction } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as scannerImportRoute } from '../src/app/api/v1/audits/[id]/scanner-imports/route';
import {
  buildRequest,
  canRunIntegration,
  createHarness,
  createOwnerWithMfa,
  createWebsiteAudit,
  errorCode,
  inviteMember,
  params,
  type TestCookieJar,
} from './helpers/integration-harness';

const fixturesDir = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../packages/core/tests/fixtures/scanners',
);
const fixture = (name: string) => readFileSync(path.join(fixturesDir, name), 'utf8');

interface ImportResponse {
  import: {
    format: string;
    dryRun: boolean;
    createdCount: number;
    skippedCount: number;
    evidenceId: string | null;
    entries: {
      fingerprint: string;
      skip: string | null;
      duplicateOf: string | null;
      createdFindingCode: string | null;
      areaKey: string | null;
    }[];
  };
}

describe.skipIf(!canRunIntegration)('PLAN 8.2 scanner import API (FR-81)', () => {
  const harness = createHarness({ withS3: true });

  beforeAll(async () => {
    await harness.setUp();
  });

  afterAll(async () => {
    await harness.tearDown();
    await disconnectDatabase();
  });

  const post = (auditId: string, jar: TestCookieJar | undefined, body: unknown) =>
    scannerImportRoute(
      buildRequest(`/api/v1/audits/${auditId}/scanner-imports`, { method: 'POST', jar, body }),
      params({ id: auditId }),
    );

  it('previews, imports internal draft findings and skips them on re-import', async () => {
    const owner = await createOwnerWithMfa('si-happy');
    const audit = await createWebsiteAudit(owner);
    const body = { fileName: 'zap.json', content: fixture('zap.json') };

    const preview = await post(audit.auditId, owner.jar, { ...body, dryRun: true });
    expect(preview.status).toBe(200);
    const previewJson = (await preview.json()) as ImportResponse;
    expect(previewJson.import).toMatchObject({ format: 'zap_json', dryRun: true, createdCount: 0 });
    expect(previewJson.import.entries.map((e) => [e.fingerprint, e.skip, e.areaKey])).toEqual([
      ['zap:40012', null, 'IV'],
      ['zap:10038', null, 'SC'],
      ['zap:10096', 'informational', null],
    ]);
    expect(
      await getRepositories().findings.listDedupKeysByAudit(owner.orgId, audit.auditId),
    ).toEqual([]);

    const imported = await post(audit.auditId, owner.jar, body);
    expect(imported.status).toBe(200);
    const importJson = (await imported.json()) as ImportResponse;
    expect(importJson.import.createdCount).toBe(2);
    expect(importJson.import.evidenceId).not.toBeNull();

    const findings = await getRepositories().findings.listByAudit(owner.orgId, audit.auditId);
    expect(findings).toHaveLength(2);
    const xss = findings.find((f) => f.title.startsWith('Cross Site Scripting'))!;
    expect(xss).toMatchObject({
      riskLevel: 'HIGH',
      status: 'OPEN',
      internalOnly: true,
      manuallyVerified: false,
      areaKey: 'IV',
    });
    expect(xss.description).toContain('Imported from OWASP ZAP (40012, CWE-79)');

    const again = (await (await post(audit.auditId, owner.jar, body)).json()) as ImportResponse;
    expect(again.import.createdCount).toBe(0);
    expect(again.import.entries.slice(0, 2).map((e) => e.skip)).toEqual([
      'already_imported',
      'already_imported',
    ]);
    expect(again.import.evidenceId).toBeNull();

    const activity = await getRepositories().activity.list(owner.orgId, { limit: 50 });
    expect(activity.filter((a) => a.action === ActivityAction.SCANNER_IMPORTED)).toHaveLength(2);
  });

  it('imports only the selected fingerprints and detects nuclei and Trivy files', async () => {
    const owner = await createOwnerWithMfa('si-select');
    const audit = await createWebsiteAudit(owner);
    const nuclei = (await (
      await post(audit.auditId, owner.jar, {
        fileName: 'nuclei.jsonl',
        content: fixture('nuclei.jsonl'),
        fingerprints: ['nuclei:CVE-2021-44228'],
      })
    ).json()) as ImportResponse;
    expect(nuclei.import.format).toBe('nuclei_jsonl');
    expect(nuclei.import.createdCount).toBe(1);
    expect(nuclei.import.entries.find((e) => e.fingerprint === 'nuclei:git-config')!.skip).toBe(
      'not_selected',
    );

    const trivy = (await (
      await post(audit.auditId, owner.jar, {
        fileName: 'trivy.json',
        content: fixture('trivy.json'),
      })
    ).json()) as ImportResponse;
    expect(trivy.import.format).toBe('trivy_json');
    expect(trivy.import.entries[0]).toMatchObject({ areaKey: 'TP', createdFindingCode: 'F-002' });
  });

  it('maps ZAP findings to OWASP WSTG 4.2 areas and populates cweId and affectedLocations on a WSTG-only audit', async () => {
    const owner = await createOwnerWithMfa('si-wstg');
    const audit = await createWebsiteAudit(owner, { templateKey: 'owasp-wstg-4-2' });
    const body = { fileName: 'zap.json', content: fixture('zap.json') };

    const previewRes = await post(audit.auditId, owner.jar, { ...body, dryRun: true });
    expect(previewRes.status).toBe(200);
    const previewJson = (await previewRes.json()) as ImportResponse;
    expect(previewJson.import.entries.map((e) => [e.fingerprint, e.skip, e.areaKey])).toEqual([
      ['zap:40012', null, 'WSTG-INPV'],
      ['zap:10038', null, 'WSTG-CONF'],
      ['zap:10096', 'informational', null],
    ]);

    const importRes = await post(audit.auditId, owner.jar, body);
    expect(importRes.status).toBe(200);
    const importJson = (await importRes.json()) as ImportResponse;
    expect(importJson.import.createdCount).toBe(2);

    const findings = await getRepositories().findings.listByAudit(owner.orgId, audit.auditId);
    expect(findings).toHaveLength(2);

    const xss = findings.find((f) => f.title.startsWith('Cross Site Scripting'))!;
    expect(xss).toMatchObject({
      areaKey: 'WSTG-INPV',
      cweId: 'CWE-79',
      affectedLocations: [
        { url: 'https://portal.example.com/search?q=x', method: 'GET', parameter: 'q' },
        { url: 'https://portal.example.com/search?q=y', method: 'GET', parameter: 'q' },
      ],
    });

    const csp = findings.find((f) => f.title.startsWith('Content Security Policy'))!;
    expect(csp).toMatchObject({
      areaKey: 'WSTG-CONF',
      cweId: 'CWE-693',
      affectedLocations: [
        { url: 'https://portal.example.com/' },
        { url: 'https://api.example.com/' },
      ],
    });

    // Preview areas match the saved findings
    const previewAreasByCode = new Map(
      importJson.import.entries
        .filter((e) => e.createdFindingCode !== null)
        .map((e) => [
          e.createdFindingCode!,
          previewJson.import.entries.find((p) => p.fingerprint === e.fingerprint)?.areaKey ?? null,
        ]),
    );
    for (const saved of findings) {
      expect(previewAreasByCode.get(saved.code)).toBe(saved.areaKey);
    }
  });

  it.each([
    {
      where: 'parameter',
      slug: 'si-nul-param',
      uri: 'https://portal.example.com/two',
      name: 'Alert 2 - NUL Parameter',
      savedTitle: 'Alert 2 - NUL Parameter',
      locations: [{ url: 'https://portal.example.com/two', method: 'GET' }],
    },
    {
      where: 'URL and name',
      slug: 'si-nul-url',
      uri: 'https://portal.example.com/two\\u0000x',
      name: 'Alert 2 - NUL\\u0000URL',
      savedTitle: 'Alert 2 - NUL\uFFFDURL',
      locations: [],
    },
  ])('imports all three ZAP alerts when an instance $where contains a NUL character', async (c) => {
    const owner = await createOwnerWithMfa(c.slug);
    const audit = await createWebsiteAudit(owner, { templateKey: 'owasp-wstg-4-2' });
    const threeAlertZapJson = [
      '{',
      '  "@programName": "ZAP",',
      '  "@version": "2.16.0",',
      '  "site": [',
      '    {',
      '      "@name": "https://portal.example.com",',
      '      "alerts": [',
      '        {',
      '          "pluginid": "40001",',
      '          "name": "Alert 1 - First Issue",',
      '          "riskcode": "2",',
      '          "confidence": "2",',
      '          "desc": "<p>First alert.</p>",',
      '          "instances": [{ "uri": "https://portal.example.com/one", "method": "GET", "param": "a" }],',
      '          "solution": "<p>Fix 1.</p>",',
      '          "reference": "",',
      '          "cweid": "79"',
      '        },',
      '        {',
      '          "pluginid": "40002",',
      `          "name": "${c.name}",`,
      '          "riskcode": "2",',
      '          "confidence": "2",',
      '          "desc": "<p>Second alert with NUL in param.</p>",',
      `          "instances": [{ "uri": "${c.uri}", "method": "GET", "param": "q\\u0000x" }],`,
      '          "solution": "<p>Fix 2.</p>",',
      '          "reference": "",',
      '          "cweid": "79"',
      '        },',
      '        {',
      '          "pluginid": "40003",',
      '          "name": "Alert 3 - Third Issue",',
      '          "riskcode": "2",',
      '          "confidence": "2",',
      '          "desc": "<p>Third alert.</p>",',
      '          "instances": [{ "uri": "https://portal.example.com/three", "method": "POST", "param": "c" }],',
      '          "solution": "<p>Fix 3.</p>",',
      '          "reference": "",',
      '          "cweid": "693"',
      '        }',
      '      ]',
      '    }',
      '  ]',
      '}',
    ].join('\n');

    const res = await post(audit.auditId, owner.jar, {
      fileName: 'zap-three-nul.json',
      content: threeAlertZapJson,
    });
    expect(res.status).toBe(200);
    const body = (await res.json()) as ImportResponse;
    expect(body.import.createdCount).toBe(3);
    expect(body.import.evidenceId).not.toBeNull();

    const findings = await getRepositories().findings.listByAudit(owner.orgId, audit.auditId);
    expect(findings).toHaveLength(3);
    const second = findings.find((f) => f.title === c.savedTitle)!;
    expect(second.affectedLocations).toEqual(c.locations);
  });

  it('returns 401, 403, 404 and 422 per the API contract', async () => {
    const owner = await createOwnerWithMfa('si-authz');
    const other = await createOwnerWithMfa('si-other');
    const audit = await createWebsiteAudit(owner);
    const viewer = await inviteMember(harness, owner, 'VIEWER', 'si-viewer');
    const auditor = await inviteMember(harness, owner, 'AUDITOR', 'si-auditor');
    const body = { fileName: 'zap.json', content: fixture('zap.json'), dryRun: true };

    expect((await post(audit.auditId, undefined, body)).status).toBe(401);
    expect((await post(audit.auditId, viewer.jar, body)).status).toBe(403);
    expect((await post(audit.auditId, auditor.jar, body)).status).toBe(403);
    expect((await post(audit.auditId, other.jar, body)).status).toBe(404);

    const unknown = await post(audit.auditId, owner.jar, { fileName: 'a.txt', content: 'hello' });
    expect(unknown.status).toBe(422);
    expect(await errorCode(unknown)).toBe('VALIDATION_ERROR');
    const broken = await post(audit.auditId, owner.jar, {
      fileName: 'a.json',
      content: '{',
      format: 'zap_json',
    });
    expect(broken.status).toBe(422);
    expect((await post(audit.auditId, owner.jar, { fileName: 'a.json' })).status).toBe(422);
  });
});
