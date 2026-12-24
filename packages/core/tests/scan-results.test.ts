import { describe, expect, it } from 'vitest';

import {
  countScanResults,
  describeScanCounts,
  parseScannerOutput,
  scannerFromFingerprint,
} from '../src/index.js';

describe('scan result counts (FR-123)', () => {
  it('counts what was found, what is new and what was left out', () => {
    const counts = countScanResults(
      [
        { skip: null },
        { skip: null },
        { skip: 'already_imported' },
        { skip: 'same_title' },
        { skip: 'informational' },
        { skip: 'limit' },
      ],
      2,
    );
    expect(counts).toEqual({
      found: 5,
      created: 2,
      alreadyRecorded: 2,
      informational: 1,
      overLimit: 1,
    });
    expect(describeScanCounts(counts)).toBe(
      '5 found, 2 new, 2 already recorded. 1 left out, because one scan adds at most 300 findings. 1 informational result is only in the raw file.',
    );
  });

  it('says plainly that a clean scan found nothing', () => {
    expect(describeScanCounts(countScanResults([], 0))).toBe('No findings.');
  });

  it('reads the scanner from a fingerprint and ignores anything else', () => {
    expect(scannerFromFingerprint('nuclei:tls-version:app.example.com')).toBe('nuclei');
    for (const value of [null, undefined, '', 'constructor:x', '__proto__', 'manual:1']) {
      expect(scannerFromFingerprint(value)).toBeNull();
    }
  });
});

describe('hostile scanner output', () => {
  it('survives null and wrong types where a record belongs', () => {
    const good = '{"template-id":"tls-version","info":{"name":"Old TLS","severity":"low"}}';
    expect(
      parseScannerOutput('nuclei_jsonl', `{"template-id":"a","info":null}\n${good}`),
    ).toHaveLength(1);
    const zap = JSON.stringify({
      site: [null, { '@name': 'x', alerts: [null, { instances: [null] }] }],
    });
    expect(parseScannerOutput('zap_json', zap)).toEqual(expect.any(Array));
  });
});
