import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  compareControlIds,
  computeAuditComplianceControls,
  generateAuditItems,
  loadContent,
} from '../src/index.js';

const contentDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../content');
const readYaml = (...segments: string[]): unknown =>
  parse(readFileSync(path.join(contentDir, ...segments), 'utf8'));

const { templates, frameworks } = loadContent({
  auditProfiles: readYaml('audit-profiles.yaml'),
  frameworks: readYaml('frameworks.yaml'),
  templates: readdirSync(path.join(contentDir, 'templates')).map((f) => readYaml('templates', f)),
});

function getTemplate(key: string) {
  const template = templates.find((t) => t.key === key);
  if (!template) throw new Error(`Missing template ${key}`);
  return template;
}

function countItems(key: string): number {
  return getTemplate(key).areas.reduce((sum, area) => sum + area.items.length, 0);
}

function getControlIds(frameworkKey: string): string[] {
  const framework = frameworks.frameworks.find((f) => f.key === frameworkKey);
  if (!framework) throw new Error(`Missing framework ${frameworkKey}`);
  return framework.controls.map((c) => c.id);
}

/** Control IDs of `frameworkKey` that no item of the template maps to. */
function uncoveredControls(templateKey: string, frameworkKey: string): string[] {
  const mapped = new Set(
    getTemplate(templateKey).areas.flatMap((a) => a.items.flatMap((i) => i.controls ?? [])),
  );
  return getControlIds(frameworkKey).filter((id) => !mapped.has(`${frameworkKey}/${id}`));
}

describe('Standards-based system templates cover their standard in full', () => {
  it.each([
    ['owasp-asvs-5-level-1', 70],
    ['owasp-asvs-5-level-2', 183],
    ['iso-27001-annex-a', 93],
    ['pci-dss-4', 250],
    ['gdpr-website', 49],
  ])('%s has %i items', (key, expected) => {
    expect(countItems(key)).toBe(expected);
  });

  it('maps every catalog control of each standard to at least one item', () => {
    expect(uncoveredControls('owasp-asvs-5-level-1', 'ASVS-5.0-L1')).toEqual([]);
    expect(uncoveredControls('owasp-asvs-5-level-2', 'ASVS-5.0-L2')).toEqual([]);
    expect(uncoveredControls('pci-dss-4', 'PCIDSS-4.0.1')).toEqual([]);
    expect(uncoveredControls('gdpr-website', 'GDPR')).toEqual([]);
    // Management system clauses belong to security-program-compliance, not to Annex A.
    expect(uncoveredControls('iso-27001-annex-a', 'ISO27001-2022')).toEqual([
      '6.1.2',
      '6.1.3',
      '9.2',
      '9.3',
    ]);
  });

  it('keeps the OWASP attribution required by CC BY-SA 4.0 in both ASVS templates', () => {
    for (const key of ['owasp-asvs-5-level-1', 'owasp-asvs-5-level-2']) {
      expect(getTemplate(key).description).toContain('(c) OWASP Foundation, CC BY-SA 4.0');
    }
  });

  it('combines ASVS Level 1 and Level 2 into one website audit with full coverage', () => {
    const items = generateAuditItems(
      [getTemplate('owasp-asvs-5-level-1'), getTemplate('owasp-asvs-5-level-2')],
      ['WEBSITE'],
    );
    expect(items).toHaveLength(253);

    const result = computeAuditComplianceControls(
      frameworks.frameworks
        .filter((f) => f.key.startsWith('ASVS-5.0-'))
        .map((f) => ({
          id: f.key,
          key: f.key,
          name: f.name,
          kind: f.kind,
          version: 1,
          controls: f.controls.map((c) => ({
            id: `${f.key}/${c.id}`,
            controlId: c.id,
            title: c.title,
          })),
        })),
      items.map((item) => ({
        id: item.itemKey,
        itemKey: item.itemKey,
        areaKey: item.areaKey,
        templateKey: item.templateKey,
        title: item.title,
        result: 'PASS' as const,
        controls: item.guidance.controls,
      })),
    );
    expect(result.overallCoverage).toMatchObject({ assessed: 253, total: 253, percent: 100 });
  });

  it('applies ISO and PCI templates in full to an organization target, and GDPR to a website', () => {
    expect(generateAuditItems([getTemplate('iso-27001-annex-a')], ['ORGANIZATION'])).toHaveLength(
      93,
    );
    expect(generateAuditItems([getTemplate('pci-dss-4')], ['ORGANIZATION'])).toHaveLength(250);
    expect(generateAuditItems([getTemplate('gdpr-website')], ['WEBSITE'])).toHaveLength(49);
  });

  it('orders control IDs the way the standards number them', () => {
    expect(['A.5.10', '10.1', 'A.5.2', '2.2', '1.2.10', '1.2.9'].sort(compareControlIds)).toEqual([
      '1.2.9',
      '1.2.10',
      '2.2',
      '10.1',
      'A.5.2',
      'A.5.10',
    ]);
  });
});
