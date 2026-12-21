import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  exportTemplateToYaml,
  loadContent,
  moveListItem,
  moveTemplateArea,
  parseAndValidateTemplateYaml,
  renumberTemplateAreas,
  summarizeTemplateContent,
  toTemplateContentFromVersionInput,
  validateTemplateCrossReferences,
} from '../src/index.js';

const contentDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../content');

function loadSeedContent() {
  const auditProfiles = parse(readFileSync(path.join(contentDir, 'audit-profiles.yaml'), 'utf8'));
  const frameworks = parse(readFileSync(path.join(contentDir, 'frameworks.yaml'), 'utf8'));
  const templatesDir = path.join(contentDir, 'templates');
  const templateFiles = readdirSync(templatesDir)
    .filter((name) => name.endsWith('.yaml') || name.endsWith('.yml'))
    .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));

  const rawYamlByKey = new Map<string, string>();
  const templates = templateFiles.map((fileName) => {
    const rawYaml = readFileSync(path.join(templatesDir, fileName), 'utf8');
    const parsed = parse(rawYaml) as { readonly key?: string };
    if (typeof parsed?.key === 'string') {
      rawYamlByKey.set(parsed.key, rawYaml);
    }
    return parsed;
  });

  const loaded = loadContent({ auditProfiles, frameworks, templates });
  const validControlRefs = new Set<string>();
  for (const fw of loaded.frameworks.frameworks) {
    for (const ctrl of fw.controls) {
      validControlRefs.add(`${fw.key}/${ctrl.id}`);
    }
  }

  return { loaded, rawYamlByKey, validControlRefs };
}

describe('Template library YAML export/import & editor helpers (FR-21, FR-23 / PLAN 3.2)', () => {
  const { loaded, rawYamlByKey, validControlRefs } = loadSeedContent();

  it('losslessly round-trips every seeded system template (export → import equals original)', () => {
    expect(loaded.templates).toHaveLength(11);

    for (const originalTemplate of loaded.templates) {
      // 1. Raw seed YAML (including x-* anchors) parses cleanly via parseAndValidateTemplateYaml
      const rawSeedYaml = rawYamlByKey.get(originalTemplate.key);
      expect(rawSeedYaml).toBeDefined();
      const fromSeed = parseAndValidateTemplateYaml(rawSeedYaml!, { validControlRefs });
      expect(fromSeed.ok).toBe(true);
      if (fromSeed.ok) {
        expect(fromSeed.content).toEqual(originalTemplate);
      }

      // 2. Canonical export → import round-trip equals original (PLAN 3.2 Verify)
      const exportedYaml = exportTemplateToYaml(originalTemplate);
      const reimported = parseAndValidateTemplateYaml(exportedYaml, { validControlRefs });
      expect(reimported.ok).toBe(true);
      if (reimported.ok) {
        expect(reimported.content).toEqual(originalTemplate);
      }
    }
  });

  it('reports 1-based line/column coordinates on malformed YAML syntax', () => {
    const badYaml = [
      'key: broken-template',
      'name: Broken Template',
      'version: 1',
      'objectives: [COMPLIANCE',
      'recommendedParties: [INTERNAL]',
    ].join('\n');

    const result = parseAndValidateTemplateYaml(badYaml);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.fields._yaml).toMatch(/Line \d+, col \d+:/);
      expect(result.issues[0]?.line).toBeGreaterThanOrEqual(4);
    }
  });

  it('reports exact dot-joined Zod field paths AND 1-based YAML line numbers on schema violations', () => {
    const invalidSchemaYaml = [
      'key: Invalid_Key',
      'name: Sample Template',
      'version: 1',
      'objectives: [VULNERABILITY_CONFIGURATION]',
      'recommendedParties: [INTERNAL]',
      'areas:',
      '  - key: WEB',
      '    number: 2',
      '    title: Web Controls',
      '    objective: Verify web controls.',
      '    items:',
      '      - key: WEB-901',
      '        title: Enforce HTTPS',
      '        why: Prevents downgrade attacks.',
      '        howToTest:',
      '          - Request HTTP endpoint.',
      '        passCriteria: Redirects to HTTPS with HSTS.',
      '        tools: [curl]',
      '        references: []',
      '        defaultSeverity: EXTREME',
      '        appliesTo: [WEBSITE]',
      '        remediationHint: Enable HTTPS and HSTS.',
      '        unexpectedKey: should-fail',
    ].join('\n');

    const result = parseAndValidateTemplateYaml(invalidSchemaYaml);
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.fields['key']).toMatch(/^Line 1, col \d+: /);
      expect(result.fields['areas.0.items.0.defaultSeverity']).toMatch(/^Line 20, col \d+: /);
      expect(result.fields['areas.0.items.0.unexpectedKey']).toMatch(/^Line 23, col \d+: /);
    }
  });

  it('rejects unknown framework control references and cross-template duplicate item keys with paths and line numbers', () => {
    const yamlWithCrossErrors = [
      'key: custom-review',
      'name: Custom Review',
      'version: 1',
      'objectives: [COMPLIANCE]',
      'recommendedParties: [EXTERNAL]',
      'areas:',
      '  - key: CST',
      '    number: 1',
      '    title: Custom Area',
      '    objective: Verify custom controls.',
      '    items:',
      '      - key: AC-03',
      '        title: Reused key check',
      '        why: Important check.',
      '        howToTest:',
      '          - Inspect configuration.',
      '        passCriteria: Configured securely.',
      '        tools: []',
      '        references: []',
      '        controls:',
      '          - ISO27001-2022/DOES-NOT-EXIST',
      '        defaultSeverity: HIGH',
      '        appliesTo: [WEBSITE]',
      '        remediationHint: Fix configuration.',
    ].join('\n');

    const existingItemKeyOwners = new Map<string, string>([['AC-03', 'web-app-security-audit']]);

    const result = parseAndValidateTemplateYaml(yamlWithCrossErrors, {
      validControlRefs,
      existingItemKeyOwners,
    });
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.fields['areas.0.items.0.key']).toContain('Line 12, col');
      expect(result.fields['areas.0.items.0.key']).toContain('web-app-security-audit');
      expect(result.fields['areas.0.items.0.controls.0']).toContain('Line 21, col');
      expect(result.fields['areas.0.items.0.controls.0']).toContain('ISO27001-2022/DOES-NOT-EXIST');
    }

    // Direct validateTemplateCrossReferences works for form-editor payloads without YAML AST
    const sample = loaded.templates[0]!;
    const crossOnly = validateTemplateCrossReferences(sample, {
      validControlRefs: new Set<string>(),
    });
    expect(crossOnly.length).toBeGreaterThan(0);
  });

  it('blocks excessive YAML alias expansion safely without throwing', () => {
    const anchorLines = ['x-bomb:', '  a0: &a0 [WEBSITE]'];
    for (let i = 1; i <= 12; i += 1) {
      anchorLines.push(`  a${i}: &a${i} [*a${i - 1}, *a${i - 1}]`);
    }
    anchorLines.push(
      'key: bomb-test',
      'name: Alias Bomb',
      'version: 1',
      'objectives: [COMPLIANCE]',
      'recommendedParties: [INTERNAL]',
      'areas: *a12',
    );

    const result = parseAndValidateTemplateYaml(anchorLines.join('\n'));
    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.fields._yaml).toBeDefined();
    }
  });

  it('reorders items, reorders & contiguously renumbers areas, stamps version input, and summarizes content', () => {
    expect(moveListItem(['A', 'B', 'C'], 0, 'up')).toEqual(['A', 'B', 'C']);
    expect(moveListItem(['A', 'B', 'C'], 2, 'down')).toEqual(['A', 'B', 'C']);
    expect(moveListItem(['A', 'B', 'C'], 0, 'down')).toEqual(['B', 'A', 'C']);
    expect(moveListItem(['A', 'B', 'C'], 2, 'up')).toEqual(['A', 'C', 'B']);

    const initialAreas = [
      { key: 'FIRST', number: 1, title: 'First' },
      { key: 'SECOND', number: 2, title: 'Second' },
      { key: 'THIRD', number: 3, title: 'Third' },
    ];
    const movedAreas = moveTemplateArea(initialAreas, 0, 'down');
    expect(movedAreas).toEqual([
      { key: 'SECOND', number: 1, title: 'Second' },
      { key: 'FIRST', number: 2, title: 'First' },
      { key: 'THIRD', number: 3, title: 'Third' },
    ]);

    const afterDelete = renumberTemplateAreas(movedAreas.filter((a) => a.key !== 'FIRST'));
    expect(afterDelete).toEqual([
      { key: 'SECOND', number: 1, title: 'Second' },
      { key: 'THIRD', number: 2, title: 'Third' },
    ]);

    const baseTemplate = loaded.templates.find((t) => t.key === 'social-engineering')!;
    const stamped = toTemplateContentFromVersionInput(
      {
        name: 'Updated SE Template',
        objectives: baseTemplate.objectives,
        recommendedParties: baseTemplate.recommendedParties,
        areas: baseTemplate.areas,
      },
      'org-se-template',
      3,
    );
    expect(stamped.key).toBe('org-se-template');
    expect(stamped.version).toBe(3);

    const summary = summarizeTemplateContent(baseTemplate);
    expect(summary.areaCount).toBe(baseTemplate.areas.length);
    expect(summary.itemCount).toBe(
      baseTemplate.areas.reduce((sum, area) => sum + area.items.length, 0),
    );
    expect(summary.objectives).toEqual(baseTemplate.objectives);
  });
});
