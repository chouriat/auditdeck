import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { loadContentFromDir } from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const contentDir = path.join(repoRoot, 'content');

describe('loadContentFromDir (@auditdeck/db)', () => {
  it('loads and validates the real content/ directory sorted by template filename', () => {
    const loaded = loadContentFromDir(contentDir);

    expect(loaded.auditProfiles.parties).toHaveLength(3);
    expect(loaded.auditProfiles.objectives).toHaveLength(5);
    expect(loaded.frameworks.frameworks).toHaveLength(7);
    expect(loaded.templates.map((t) => t.key)).toEqual([
      'event-driven-review',
      'gdpr-website',
      'iso-27001-annex-a',
      'owasp-asvs-5-level-1',
      'owasp-asvs-5-level-2',
      'owasp-wstg-4-2',
      'pci-dss-4',
      'risk-assessment',
      'security-program-compliance',
      'social-engineering',
      'vendor-security-assessment',
      'web-app-security-audit',
    ]);

    const itemCount = loaded.templates.reduce(
      (sum, tpl) => sum + tpl.areas.reduce((areaSum, area) => areaSum + area.items.length, 0),
      0,
    );
    expect(itemCount).toBe(863);
  });
});
