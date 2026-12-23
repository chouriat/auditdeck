import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  AuditProfilesConfigSchema,
  buildCvss4Vector,
  CVSS4_BASE_METRIC_DEFS,
  cvss4Severity,
  doesFindingEditInvalidateVerification,
  evaluatePublishGate,
  FindingInputSchema,
  isValidCvss4Vector,
  parseCvss4Vector,
  redactHttpProof,
  resolveProfile,
  scoreCvss4,
  UpdateFindingInputSchema,
  type Cvss4Metrics,
  type Cvss4Severity,
  type FindingVerificationClaimSnapshot,
} from '../src/index.js';

interface FixtureVectorEntry {
  readonly vector: string;
  readonly score: number;
  readonly severity: Cvss4Severity;
  readonly note: string;
}

interface Cvss4FixtureFile {
  readonly source: string;
  readonly referenceCommit: string;
  readonly license: string;
  readonly recordedDate: string;
  readonly vectors: readonly FixtureVectorEntry[];
}

const here = path.dirname(fileURLToPath(import.meta.url));
const fixturePath = path.join(here, 'fixtures', 'cvss4-vectors.json');
const profilesPath = path.resolve(here, '../../../content/audit-profiles.yaml');

const fixture: Cvss4FixtureFile = JSON.parse(readFileSync(fixturePath, 'utf8')) as Cvss4FixtureFile;

describe('Task 10.3: CVSS 4.0 parser, scorer, builder, severity bands & HTTP proof redaction (FR-112)', () => {
  it('scores the entire FIRST CVSS 4.0 fixture (>= 25 vectors) covering every base value, E:P, E:U, MSI:S, and the 3 published table anchors', () => {
    expect(fixture.source).toContain('FIRST');
    expect(fixture.recordedDate).toMatch(/^\d{4}-\d{2}-\d{2}$/);
    expect(fixture.vectors.length).toBeGreaterThanOrEqual(25);

    // Check mandatory published scoring table anchors
    const byVector = new Map(fixture.vectors.map((entry) => [entry.vector, entry]));
    expect(
      byVector.get('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:H/SI:H/SA:H')?.score,
    ).toBe(10.0);
    expect(
      byVector.get('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N')?.score,
    ).toBe(9.3);
    expect(
      byVector.get('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:N/SA:N')?.score,
    ).toBe(0.0);

    // Verify coverage of every value of every base metric plus E:P, E:U, MSI:S
    for (const def of CVSS4_BASE_METRIC_DEFS) {
      for (const opt of def.options) {
        const token = `${def.key}:${opt.value}`;
        expect(
          fixture.vectors.some((v) => v.vector.split('/').includes(token)),
          `Expected fixture to cover ${token}`,
        ).toBe(true);
      }
    }
    for (const token of ['E:P', 'E:U', 'MSI:S']) {
      expect(
        fixture.vectors.some((v) => v.vector.split('/').includes(token)),
        `Expected fixture to cover ${token}`,
      ).toBe(true);
    }

    // Score and round-trip every vector in the fixture
    for (const entry of fixture.vectors) {
      const parsed = parseCvss4Vector(entry.vector);
      expect(parsed.ok, `Expected ${entry.vector} to parse`).toBe(true);
      if (!parsed.ok) {
        continue;
      }
      const computed = scoreCvss4(entry.vector);
      expect(computed, `Score mismatch for ${entry.vector}`).toBe(entry.score);
      expect(cvss4Severity(computed), `Severity mismatch for ${entry.vector}`).toBe(entry.severity);
      expect(buildCvss4Vector(parsed.metrics)).toBe(entry.vector);
      expect(isValidCvss4Vector(entry.vector)).toBe(true);
    }
  });

  it('rejects missing, duplicate, unknown, malformed, and out-of-order CVSS 4.0 metrics', () => {
    // Empty / bad prefix / trailing slash
    expect(parseCvss4Vector('')).toMatchObject({ ok: false });
    expect(parseCvss4Vector('CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H')).toMatchObject({
      ok: false,
    });
    expect(parseCvss4Vector('CVSS:4.0/')).toMatchObject({ ok: false });
    expect(
      parseCvss4Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/'),
    ).toMatchObject({ ok: false });

    // Missing base metrics (SA omitted)
    const missingSa = parseCvss4Vector(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N',
    );
    expect(missingSa.ok).toBe(false);
    if (!missingSa.ok) {
      expect(missingSa.message).toContain('SA');
    }

    // Base metric cannot use X (not defined)
    expect(
      parseCvss4Vector('CVSS:4.0/AV:X/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N').ok,
    ).toBe(false);

    // Duplicate metric (adjacent and non-adjacent)
    const dupAv = parseCvss4Vector(
      'CVSS:4.0/AV:N/AV:A/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    );
    expect(dupAv).toMatchObject({ ok: false });
    if (!dupAv.ok) {
      expect(dupAv.message).toMatch(/Duplicate/i);
    }

    const dupNonAdj = parseCvss4Vector(
      'CVSS:4.0/AV:N/AC:L/AV:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    );
    expect(dupNonAdj).toMatchObject({ ok: false });
    if (!dupNonAdj.ok) {
      expect(dupNonAdj.message).toMatch(/Duplicate/i);
    }

    // Unknown metric key (including Object.prototype keys) and unknown metric value
    expect(
      parseCvss4Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/FOO:B'),
    ).toMatchObject({ ok: false });
    expect(
      parseCvss4Vector(
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/__proto__:X',
      ),
    ).toMatchObject({ ok: false });
    expect(
      parseCvss4Vector('CVSS:4.0/AV:Z/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N'),
    ).toMatchObject({ ok: false });
    expect(
      parseCvss4Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/U:amber'),
    ).toMatchObject({ ok: false });

    // Out-of-order metrics (base AC before AV; threat E after environmental CR; supplemental S before MSI)
    const outOfOrderBase = parseCvss4Vector(
      'CVSS:4.0/AC:L/AV:N/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
    );
    expect(outOfOrderBase.ok).toBe(false);
    if (!outOfOrderBase.ok) {
      expect(outOfOrderBase.message).toMatch(/out of order/i);
    }
    expect(
      parseCvss4Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/CR:H/E:P')
        .ok,
    ).toBe(false);
    expect(
      parseCvss4Vector('CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/S:P/MSI:S')
        .ok,
    ).toBe(false);

    // scoreCvss4 throws on invalid vector
    expect(() => scoreCvss4('CVSS:4.0/AV:N/AC:L')).toThrow(/Missing required CVSS 4.0 base/);
  });

  it('round-trips buildCvss4Vector -> parseCvss4Vector in canonical order and omits X (not defined)', () => {
    const metricsWithNotDefined: Cvss4Metrics = {
      AV: 'N',
      AC: 'L',
      AT: 'N',
      PR: 'L',
      UI: 'P',
      VC: 'H',
      VI: 'L',
      VA: 'N',
      SC: 'L',
      SI: 'N',
      SA: 'N',
      E: 'X',
      CR: 'H',
      IR: 'X',
      AR: undefined,
      MAV: 'X',
      MSI: 'S',
      S: 'X',
      AU: 'Y',
      U: 'Amber',
    };

    const built = buildCvss4Vector(metricsWithNotDefined);
    expect(built).toBe(
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:P/VC:H/VI:L/VA:N/SC:L/SI:N/SA:N/CR:H/MSI:S/AU:Y/U:Amber',
    );
    const reparsed = parseCvss4Vector(built);
    expect(reparsed).toEqual({
      ok: true,
      metrics: {
        AV: 'N',
        AC: 'L',
        AT: 'N',
        PR: 'L',
        UI: 'P',
        VC: 'H',
        VI: 'L',
        VA: 'N',
        SC: 'L',
        SI: 'N',
        SA: 'N',
        CR: 'H',
        MSI: 'S',
        AU: 'Y',
        U: 'Amber',
      },
    });

    // Vector containing explicit :X parses cleanly, scores identically, and normalizes without :X
    const withExplicitX =
      'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N/E:X/CR:X';
    const parsedExplicitX = parseCvss4Vector(withExplicitX);
    expect(parsedExplicitX.ok).toBe(true);
    if (parsedExplicitX.ok) {
      expect(scoreCvss4(withExplicitX)).toBe(9.3);
      expect(buildCvss4Vector(parsedExplicitX.metrics)).toBe(
        'CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N',
      );
    }
  });

  it('maps cvss4Severity accurately across all band edges (0, 0.1, 3.9, 4.0, 6.9, 7.0, 8.9, 9.0, 10.0)', () => {
    expect(cvss4Severity(0)).toBe('NONE');
    expect(cvss4Severity(0.0)).toBe('NONE');
    expect(cvss4Severity(0.1)).toBe('LOW');
    expect(cvss4Severity(3.9)).toBe('LOW');
    expect(cvss4Severity(4.0)).toBe('MEDIUM');
    expect(cvss4Severity(6.9)).toBe('MEDIUM');
    expect(cvss4Severity(7.0)).toBe('HIGH');
    expect(cvss4Severity(8.9)).toBe('HIGH');
    expect(cvss4Severity(9.0)).toBe('CRITICAL');
    expect(cvss4Severity(10.0)).toBe('CRITICAL');

    expect(() => cvss4Severity(-0.1)).toThrow(RangeError);
    expect(() => cvss4Severity(10.1)).toThrow(RangeError);
    expect(() => cvss4Severity(Number.NaN)).toThrow(RangeError);
  });

  it('redacts sensitive HTTP headers case-insensitively including folded continuation lines while preserving body and line endings', () => {
    const rawRequest = [
      'POST /api/v1/transfer HTTP/1.1',
      'Host: bank.example.test',
      'authorization: Bearer eyJhbGciOiJIUzI1NiIs',
      ' InR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0',
      '\t.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c',
      'Proxy-Authorization: Basic dXNlcjpzdXBlcnNlY3JldA==',
      'COOKIE: session=live_sess_991; csrf=tok_882',
      'X-API-Key: sk_live_top_secret_key',
      'User-Agent: AuditDeckManualProbe/1.0',
      ' (folded non-sensitive header kept intact)',
      'Content-Type: application/json',
      '',
      '{',
      '  "amount": 100,',
      '  "note": "Cookie: inside JSON body is not a header line"',
      '}',
    ].join('\r\n');

    const redactedRequest = redactHttpProof(rawRequest);
    expect(redactedRequest).toBe(
      [
        'POST /api/v1/transfer HTTP/1.1',
        'Host: bank.example.test',
        'authorization: [redacted]',
        'Proxy-Authorization: [redacted]',
        'COOKIE: [redacted]',
        'X-API-Key: [redacted]',
        'User-Agent: AuditDeckManualProbe/1.0',
        ' (folded non-sensitive header kept intact)',
        'Content-Type: application/json',
        '',
        '{',
        '  "amount": 100,',
        '  "note": "Cookie: inside JSON body is not a header line"',
        '}',
      ].join('\r\n'),
    );
    expect(redactedRequest).not.toContain('eyJhbGci');
    expect(redactedRequest).not.toContain('SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c');
    expect(redactedRequest).not.toContain('dXNlcjpzdXBlcnNlY3JldA==');
    expect(redactedRequest).not.toContain('live_sess_991');
    expect(redactedRequest).not.toContain('sk_live_top_secret_key');

    const rawResponse = [
      'HTTP/1.1 200 OK',
      'Set-Cookie: sid=s3cr3t_1; Path=/; HttpOnly; Secure',
      'set-cookie: refresh=s3cr3t_2;',
      '  Max-Age=2592000; SameSite=Lax',
      'Cache-Control: no-store',
    ].join('\n');

    expect(redactHttpProof(rawResponse)).toBe(
      [
        'HTTP/1.1 200 OK',
        'Set-Cookie: [redacted]',
        'set-cookie: [redacted]',
        'Cache-Control: no-store',
      ].join('\n'),
    );
    expect(redactHttpProof(redactHttpProof(rawRequest))).toBe(redactedRequest);
    expect(redactHttpProof(redactHttpProof(rawResponse))).toBe(redactHttpProof(rawResponse));
  });

  it('redacts curl -v prefixed pastes, indented pastes, indented folded headers, lone CR, and U+2028/U+2029 idempotently', () => {
    // 1. curl -v request and response (`>` and `<` prefixes preserved, next headers & blank `> ` kept)
    const curlVerbosePaste = [
      '* Connected to staging.example.test (198.51.100.10) port 443',
      '> GET /api/v1/profile HTTP/1.1',
      '> Authorization: Bearer CURL_VERBOSE_MARKER_ONE',
      '> Cookie: sid=CURL_COOKIE_MARKER_TWO',
      '>   folded_part=CURL_FOLDED_MARKER_THREE',
      '> Host: staging.example.test',
      '> ',
      '< HTTP/1.1 200 OK',
      '< Set-Cookie: sid=CURL_RESP_MARKER_FOUR; Path=/; HttpOnly',
      '< Content-Type: application/json',
      '< ',
      '{"status":"ok"}',
    ].join('\n');

    const redactedCurl = redactHttpProof(curlVerbosePaste);
    expect(redactedCurl).toBe(
      [
        '* Connected to staging.example.test (198.51.100.10) port 443',
        '> GET /api/v1/profile HTTP/1.1',
        '> Authorization: [redacted]',
        '> Cookie: [redacted]',
        '> Host: staging.example.test',
        '> ',
        '< HTTP/1.1 200 OK',
        '< Set-Cookie: [redacted]',
        '< Content-Type: application/json',
        '< ',
        '{"status":"ok"}',
      ].join('\n'),
    );

    // 2. Indented request where `Host:` follows `Cookie:` at the same indentation and is kept
    const indentedRequest = [
      '    GET /api/v1/orders HTTP/1.1',
      '    Cookie: sid=INDENT_MARKER_ONE',
      '    Host: api.staging.example.test',
      '    Accept: application/json',
    ].join('\r\n');

    const redactedIndented = redactHttpProof(indentedRequest);
    expect(redactedIndented).toBe(
      [
        '    GET /api/v1/orders HTTP/1.1',
        '    Cookie: [redacted]',
        '    Host: api.staging.example.test',
        '    Accept: application/json',
      ].join('\r\n'),
    );

    // 3. Folded header inside an indented paste (extra space or tab after header prefix is swallowed; next header kept)
    const indentedFoldedPaste = [
      '    HTTP/1.1 200 OK',
      '    Set-Cookie: sid=INDENT_FOLD_ONE;',
      '      continuation=INDENT_FOLD_TWO;',
      '    \ttab_continuation=INDENT_FOLD_THREE',
      '    Host: api.staging.example.test',
      '    X-Api-Key: INDENT_HEADER_FOUR',
    ].join('\n');

    const redactedIndentedFolded = redactHttpProof(indentedFoldedPaste);
    expect(redactedIndentedFolded).toBe(
      [
        '    HTTP/1.1 200 OK',
        '    Set-Cookie: [redacted]',
        '    Host: api.staging.example.test',
        '    X-Api-Key: [redacted]',
      ].join('\n'),
    );

    // 4. Lone `\r` line breaks (both separate lines and folded continuation after lone `\r`)
    const loneCrLines =
      'GET / HTTP/1.1\rAuthorization: Bearer LONE_CR_MARKER_ONE\rProxy-Authorization: Basic LONE_CR_TWO\r\tLONE_CR_FOLDED_THREE\rHost: example.test';
    const redactedLoneCr = redactHttpProof(loneCrLines);
    expect(redactedLoneCr).toBe(
      'GET / HTTP/1.1\rAuthorization: [redacted]\rProxy-Authorization: [redacted]\rHost: example.test',
    );
    expect(redactHttpProof('Authorization: Bearer\rNEXT_LINE_TEXT')).toBe(
      'Authorization: [redacted]\rNEXT_LINE_TEXT',
    );

    // 5. U+2028 (Line Separator) and U+2029 (Paragraph Separator) inside header values
    const unicodeSeparators =
      'Authorization: Bearer BEFORE_SEP\u2028AFTER_LS_MARKER\u2029AFTER_PS_MARKER\nHost: example.test';
    const redactedUnicode = redactHttpProof(unicodeSeparators);
    expect(redactedUnicode).toBe('Authorization: [redacted]\nHost: example.test');
    expect(redactedUnicode).not.toContain('AFTER_LS_MARKER');
    expect(redactedUnicode).not.toContain('AFTER_PS_MARKER');

    // 6. Idempotency: running redactHttpProof twice equals running it once across every case
    for (const sample of [
      curlVerbosePaste,
      indentedRequest,
      indentedFoldedPaste,
      loneCrLines,
      unicodeSeparators,
    ]) {
      const once = redactHttpProof(sample);
      expect(redactHttpProof(once)).toBe(once);
    }
  });

  it('validates cweId, affectedLocations, proofRequest/proofResponse, and rejects client-sent cvssScore in schemas', () => {
    const valid = FindingInputSchema.parse({
      title: 'SQL injection in order search filter',
      description: 'Unsanitized sort parameter concatenated into ORDER BY clause.',
      areaKey: 'WSTG-INPV',
      likelihood: 5,
      impact: 5,
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
      cweId: 'CWE-89',
      affectedLocations: [
        { url: '/api/v1/orders?sort=price', method: 'GET', parameter: 'sort' },
        { url: 'https://shop.example.test/graphql', method: 'POST' },
      ],
      proofRequest: 'GET /api/v1/orders?sort=price HTTP/1.1\r\nHost: shop.example.test',
      proofResponse: 'HTTP/1.1 500 Internal Server Error\r\n\r\nsyntax error at or near "\'"',
    });
    expect(valid.cweId).toBe('CWE-89');
    expect(valid.affectedLocations).toHaveLength(2);

    // Client-sent cvssScore is rejected on both create and update
    expect(
      FindingInputSchema.safeParse({
        title: 'T',
        description: 'D',
        areaKey: 'AC',
        likelihood: 3,
        impact: 3,
        cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
        cvssScore: 8.6,
      }).success,
    ).toBe(false);
    expect(UpdateFindingInputSchema.safeParse({ cvssScore: 8.6 }).success).toBe(false);

    // Invalid CWE formats (CWE-0, CWE-1234567, lowercase) rejected
    for (const badCwe of ['CWE-0', 'CWE-01', 'CWE-1234567', 'cwe-89', '89']) {
      expect(UpdateFindingInputSchema.safeParse({ cweId: badCwe }).success).toBe(false);
    }

    // Location bounds: > 50 locations, multiline URL, unsupported HTTP method rejected
    expect(
      UpdateFindingInputSchema.safeParse({
        affectedLocations: Array.from({ length: 51 }, (_, i) => ({ url: `/path/${i}` })),
      }).success,
    ).toBe(false);
    expect(
      UpdateFindingInputSchema.safeParse({
        affectedLocations: [{ url: '/api/v1/orders\n/injected' }],
      }).success,
    ).toBe(false);
    expect(
      UpdateFindingInputSchema.safeParse({
        affectedLocations: [{ url: '/api/v1/orders', method: 'TRACE' }],
      }).success,
    ).toBe(false);

    // NUL (\u0000) bytes in proofRequest or proofResponse rejected with validation failure
    expect(
      FindingInputSchema.safeParse({
        title: 'Binary proof',
        description: 'Recorded raw binary body.',
        areaKey: 'WSTG-INPV',
        likelihood: 3,
        impact: 3,
        proofRequest: 'POST /upload HTTP/1.1\r\n\r\n\u0000PNG',
      }).success,
    ).toBe(false);
    expect(
      UpdateFindingInputSchema.safeParse({
        proofResponse: 'HTTP/1.1 200 OK\r\n\r\n\u0000\u0001\u0002',
      }).success,
    ).toBe(false);
  });

  it('clears manual verification when affectedLocations, proofRequest, or proofResponse change', () => {
    const base: FindingVerificationClaimSnapshot = {
      title: 'SQL injection',
      description: 'SQL error triggered.',
      affectedAsset: '/api/orders',
      areaKey: 'WSTG-INPV',
      likelihood: 4,
      impact: 4,
      stepsToReproduce: '1. Send GET /api/orders?id=1%27',
      affectedLocations: [{ url: '/api/orders', method: 'GET', parameter: 'id' }],
      proofRequest: 'GET /api/orders?id=1%27 HTTP/1.1',
      proofResponse: 'HTTP/1.1 500 Internal Server Error',
    };

    expect(doesFindingEditInvalidateVerification(base, { ...base })).toBe(false);
    expect(
      doesFindingEditInvalidateVerification(base, {
        ...base,
        affectedLocations: [{ url: '/api/orders', method: 'POST', parameter: 'id' }],
      }),
    ).toBe(true);
    expect(
      doesFindingEditInvalidateVerification(base, {
        ...base,
        proofRequest: 'GET /api/orders?id=2%27 HTTP/1.1',
      }),
    ).toBe(true);
    expect(
      doesFindingEditInvalidateVerification(base, {
        ...base,
        proofResponse: 'HTTP/1.1 200 OK',
      }),
    ).toBe(true);
  });

  it('enforces high_findings_have_repro_steps blocker and high_findings_without_proof non-blocking warning on pen test profiles only', () => {
    const config = AuditProfilesConfigSchema.parse(parse(readFileSync(profilesPath, 'utf8')));
    const pentestProfile = resolveProfile(config, 'INTERNAL', ['PENETRATION_SOCIAL_ENGINEERING']);
    const vulnProfile = resolveProfile(config, 'INTERNAL', ['VULNERABILITY_CONFIGURATION']);

    const validPentestAudit = {
      authorization: { name: 'Dana Client', role: 'CISO', date: '2026-12-15' },
      partyDetails: {
        purpose: 'ROUTINE_CONTROL_CHECK',
        independenceNote: 'Independent offensive security team.',
      },
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          testApproach: 'GREY_BOX',
          rulesOfEngagement: {
            allowedTechniques: ['Authenticated OWASP WSTG testing'],
            emergencyStopContact: 'soc@example.test',
            dataHandling: 'Purge tokens within 7 days.',
            signedBy: 'Dana Client',
            signedDate: '2026-12-15',
            documentEvidenceId: 'ev_roe_1',
          },
        },
      },
    };

    // High finding without repro steps or proof: blocked by high_findings_have_repro_steps AND warns high_findings_without_proof
    const missingBoth = evaluatePublishGate(validPentestAudit, pentestProfile, {
      hasReviewedSummaryOverview: true,
      findings: [
        {
          code: 'F-001',
          likelihood: 4,
          impact: 4,
          manuallyVerified: true,
          cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          remediation: 'Use parameterized queries.',
          hasReproSteps: false,
          hasProof: false,
        },
        {
          code: 'F-002',
          likelihood: 5,
          impact: 5,
          status: 'FALSE_POSITIVE',
          manuallyVerified: false,
          hasReproSteps: false,
          hasProof: false,
        },
      ],
      seCampaigns: [],
    });
    expect(missingBoth.canPublish).toBe(false);
    expect(missingBoth.blockers.map((b) => b.code)).toEqual(['high_findings_have_repro_steps']);
    expect(missingBoth.blockers[0]!.message).toContain('F-001');
    expect(missingBoth.blockers[0]!.message).not.toContain('F-002');
    expect(missingBoth.warnings.map((w) => w.code)).toEqual(['high_findings_without_proof']);
    expect(missingBoth.warnings[0]!.message).toContain('F-001');

    // Adding repro steps unblocks publishing even while proof is still absent (warning does not block)
    const stepsOnly = evaluatePublishGate(validPentestAudit, pentestProfile, {
      hasReviewedSummaryOverview: true,
      findings: [
        {
          code: 'F-001',
          likelihood: 4,
          impact: 4,
          manuallyVerified: true,
          cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          remediation: 'Use parameterized queries.',
          hasReproSteps: true,
          hasProof: false,
        },
      ],
      seCampaigns: [],
    });
    expect(stepsOnly.canPublish).toBe(true);
    expect(stepsOnly.blockers).toEqual([]);
    expect(stepsOnly.warnings.map((w) => w.code)).toEqual(['high_findings_without_proof']);

    // Adding proof clears high_findings_without_proof warning
    const withProof = evaluatePublishGate(validPentestAudit, pentestProfile, {
      hasReviewedSummaryOverview: true,
      findings: [
        {
          code: 'F-001',
          likelihood: 4,
          impact: 4,
          manuallyVerified: true,
          cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
          remediation: 'Use parameterized queries.',
          hasReproSteps: true,
          hasProof: true,
        },
      ],
      seCampaigns: [],
    });
    expect(withProof.canPublish).toBe(true);
    expect(withProof.warnings).toEqual([]);

    // Non-pentest profile (without high_findings_have_repro_steps) does not emit high_findings_without_proof
    const nonPentest = evaluatePublishGate(
      {
        authorization: validPentestAudit.authorization,
        partyDetails: validPentestAudit.partyDetails,
        objectiveDetails: {},
      },
      vulnProfile,
      {
        findings: [
          {
            code: 'F-001',
            likelihood: 4,
            impact: 4,
            manuallyVerified: true,
            remediation: 'Fix it.',
            hasReproSteps: false,
            hasProof: false,
          },
        ],
      },
    );
    expect(nonPentest.canPublish).toBe(true);
    expect(nonPentest.warnings).toEqual([]);
  });
});
