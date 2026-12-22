import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { PassiveChecksPanel } from '../src/components/audits/automation/PassiveChecksPanel';

describe('PassiveChecksPanel (FR-80 / Task 10.1)', () => {
  it('states clearly that no checklist items were pre-filled when the audit does not include web-app-security-audit', () => {
    const html = renderToStaticMarkup(
      <PassiveChecksPanel
        auditId="audit-wstg-1"
        readiness={{
          canRun: true,
          ready: true,
          message: null,
          hosts: ['wstg.example.com'],
          refusedHosts: [],
        }}
        itemTitles={{ 'WSTG-INFO-01': 'Conduct Search Engine Discovery Reconnaissance' }}
        initialRun={{
          ranAt: '2026-12-22T12:00:00.000Z',
          hosts: ['wstg.example.com'],
          refusedHosts: [],
          results: [
            {
              host: 'wstg.example.com',
              checkId: 'tls-version',
              itemKey: 'SC-01',
              title: 'TLS protocol version',
              outcome: 'ok',
              summary: 'TLSv1.3 negotiated.',
              details: { protocol: 'TLSv1.3' },
            },
          ],
          items: [],
          unmatchedItemKeys: ['SC-01'],
        }}
      />,
    );

    expect(html).toContain('no checklist items were pre-filled');
    expect(html).toContain('Not in this checklist');
  });
});
