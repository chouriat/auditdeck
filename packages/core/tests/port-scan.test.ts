import { describe, expect, it } from 'vitest';

import {
  countScanResults,
  describeScanCounts,
  detectScannerFormat,
  listOpenPorts,
  NOTABLE_PORTS,
  parseScannerOutput,
  planScannerImport,
} from '../src/index.js';

const ours = [80, 443, 22, 6379, 5432]
  .map((port) =>
    JSON.stringify({
      hosts: ['app.example.com', 'api.example.com'],
      ip: '198.51.100.20',
      port,
      protocol: 'tcp',
    }),
  )
  .join('\n');

describe('port scan results (FR-125)', () => {
  it('rates exactly the ports of the severity table', () => {
    const bySeverity = (severity: string) =>
      [...NOTABLE_PORTS].flatMap(([port, meta]) => (meta.severity === severity ? [port] : []));
    expect(bySeverity('high')).toEqual([23, 445, 2375, 6379, 9200, 11211, 27017]);
    expect(bySeverity('medium')).toEqual([21, 1433, 1521, 3306, 3389, 5432, 5900]);
  });

  it('turns only notable ports into drafts, once per server', () => {
    const issues = parseScannerOutput('naabu_jsonl', ours);
    const plan = planScannerImport({ issues, existingFindings: [], availableAreaKeys: ['VS'] });
    const drafts = plan.flatMap((entry) => (entry.draft ? [entry.draft] : []));
    expect(drafts.map((d) => [d.fingerprint, d.title, d.riskLevel])).toEqual([
      [
        'naabu:app.example.com:6379',
        'Port 6379 (Redis) is open to the internet on app.example.com',
        'HIGH',
      ],
      [
        'naabu:app.example.com:5432',
        'Port 5432 (PostgreSQL) is open to the internet on app.example.com',
        'MEDIUM',
      ],
    ]);
    expect(drafts[0]!.description).toContain('normally used for Redis');
    expect(drafts[0]!.description).toContain('did not confirm which service answers');
    expect(drafts[0]!.description).toContain('api.example.com:6379');
  });

  it('lists every open port, and counts in plain words', () => {
    const openPorts = listOpenPorts(ours);
    expect(openPorts).toEqual([
      { hosts: ['app.example.com', 'api.example.com'], ports: [22, 80, 443, 5432, 6379] },
    ]);
    const plan = planScannerImport({
      issues: parseScannerOutput('naabu_jsonl', ours),
      existingFindings: [],
      availableAreaKeys: ['VS'],
    });
    expect(describeScanCounts({ ...countScanResults(plan, 2), openPorts })).toBe(
      '5 open ports. 2 should not be open to the internet: 2 new, 0 already recorded.',
    );
    const web = listOpenPorts('{"host":"app.example.com","port":443}');
    expect(describeScanCounts({ ...countScanResults([], 0), openPorts: web })).toBe(
      '1 open port, nothing unusual for a website.',
    );
    expect(describeScanCounts({ ...countScanResults([], 0), openPorts: [] })).toBe(
      'No open ports.',
    );
  });

  it('reads a file straight from naabu and skips lines it cannot trust', () => {
    const raw = [
      '{"ip":"198.51.100.20","timestamp":"2026-12-24T11:08:00Z","port":3306,"protocol":"tcp","tls":false}',
      '{"ip":"198.51.100.20","port":0}',
      '{"ip":"198.51.100.20","port":"3306"}',
      '{"ip":"<script>","port":3306}',
      '{"hosts":[],"port":3306}',
      'null',
    ].join('\n');
    expect(detectScannerFormat('ports.jsonl', raw)).toBe('naabu_jsonl');
    expect(detectScannerFormat('x.jsonl', '{"template-id":"a","port":"443"}')).toBe('nuclei_jsonl');
    expect(parseScannerOutput('naabu_jsonl', raw).map((issue) => issue.fingerprint)).toEqual([
      'naabu:198.51.100.20:3306',
    ]);
    expect(parseScannerOutput('naabu_jsonl', '')).toEqual([]);
    expect(() => parseScannerOutput('naabu_jsonl', 'not json')).toThrow('Line 1');
  });
});
