import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { ScansPanel } from '../src/components/audits/automation/ScansPanel';

import type { AuditScansResponse, ScanRunResponse } from '@auditdeck/api-client';

const run: ScanRunResponse = {
  id: 'run-1',
  kind: 'KNOWN_VULNERABILITIES',
  status: 'COMPLETED',
  endReason: 'finished',
  endMessage: 'The scan finished.',
  partial: false,
  signedIn: false,
  target: { id: 'target-1', name: '<script>alert(1)</script>', environment: 'staging' },
  startedBy: { id: 'user-1', name: 'Ines Owner' },
  stopRequestedBy: null,
  hosts: [
    {
      host: 'app.example.com',
      ports: [443],
      urls: ['https://app.example.com/'],
      allPortsInScope: true,
    },
  ],
  requestsPerSecond: 10,
  deadline: '2026-06-10T14:00:00.000Z',
  requestCount: 1200,
  toolVersions: { nuclei: '3.11.1' },
  resolvedAddresses: {},
  evidenceId: 'evidence-1',
  scanner: 'nuclei',
  counts: { found: 3, created: 2, alreadyRecorded: 1, informational: 0, overLimit: 0 },
  countsMessage: '3 found, 2 new, 1 already recorded.',
  queuedAt: '2026-06-10T10:00:00.000Z',
  startedAt: '2026-06-10T10:00:10.000Z',
  endedAt: '2026-06-10T10:20:10.000Z',
};

const scans: AuditScansResponse = {
  auditId: 'audit-1',
  enabled: true,
  canStart: true,
  canStop: true,
  blocker: null,
  terms: null,
  targets: [],
  runs: [],
};

const render = (overrides: Partial<AuditScansResponse>) =>
  renderToStaticMarkup(<ScansPanel initialScans={{ ...scans, ...overrides }} />);

describe('ScansPanel (FR-123)', () => {
  it('says why scanning is not available and links to the fix', () => {
    const html = render({
      blocker: { code: 'terms_not_signed', message: 'The rules of engagement are not signed yet.' },
    });
    expect(html).toContain('The rules of engagement are not signed yet.');
    expect(html).toContain('href="/audits/audit-1?view=rules"');
    expect(html).not.toContain('Review and start');
  });

  it('keeps the stop button while a scan runs, and hides it from readers', () => {
    const running = { ...run, status: 'RUNNING', endReason: null, endedAt: null } as const;
    expect(render({ runs: [running] })).toContain('Stop scan');
    expect(render({ runs: [running], canStop: false })).not.toContain('Stop scan');
    expect(render({ canStart: false })).toContain('Only an owner or a lead auditor');
  });

  it('shows the result, the link to the new findings and inert names', () => {
    const html = render({ runs: [run] });
    expect(html).toContain('3 found, 2 new, 1 already recorded.');
    expect(html).toContain('href="/audits/audit-1?view=findings&amp;scanner=nuclei"');
    expect(html).toContain('Download the raw file');
    expect(html).toContain('20 min 0 s');
    expect(html).not.toContain('<script>');
  });

  it('lists every open port of a port scan, and names the unusual ones', () => {
    const html = render({
      runs: [
        {
          ...run,
          kind: 'OPEN_PORTS',
          scanner: 'naabu',
          counts: {
            found: 1,
            created: 1,
            alreadyRecorded: 0,
            informational: 2,
            overLimit: 0,
            openPorts: [{ hosts: ['app.example.com'], ports: [80, 443, 6379] }],
          },
          countsMessage: '3 open ports.',
        },
      ],
    });
    expect(html).toContain('6379 (Redis)');
    expect(html).toContain('about 1,000 common TCP ports');
    expect(html).toContain('scanner=naabu');
  });

  it('offers the login only for a scan that may use it, and says why when it cannot', () => {
    const option = {
      kind: 'WEBSITE_PASSIVE',
      ready: true,
      blocker: null,
      message: null,
      hosts: run.hosts,
      refusedHosts: [],
      requestsPerSecond: 10,
      deadline: run.deadline,
      signedIn: null,
    } as const;
    const withSignedIn = (
      signedIn: AuditScansResponse['targets'][number]['options'][number]['signedIn'],
    ) => render({ targets: [{ ...run.target, options: [{ ...option, signedIn }] }] });
    expect(withSignedIn(null)).not.toContain('Pages behind a login');
    expect(withSignedIn({ ready: true, message: null })).toContain('No password is needed');
    const off = withSignedIn({ ready: false, message: 'Scans behind a login are not set up.' });
    expect(off).toContain('Scans behind a login are not set up.');
    expect(render({ runs: [{ ...run, kind: 'WEBSITE_PASSIVE', signedIn: true }] })).toContain(
      ', signed in',
    );
  });

  it('offers no findings link when the scan added nothing', () => {
    const html = render({
      runs: [
        {
          ...run,
          counts: { found: 0, created: 0, alreadyRecorded: 0, informational: 0, overLimit: 0 },
          countsMessage: 'No findings.',
        },
      ],
    });
    expect(html).toContain('No findings.');
    expect(html).not.toContain('Check the findings');
    expect(html).toContain('Download the raw file');
  });
});
