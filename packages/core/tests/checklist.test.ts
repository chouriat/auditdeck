import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

import {
  buildChecklistSections,
  createCustomAuditItem,
  generateAuditItems,
  ItemResult,
  loadContent,
  NO_APPLICABLE_ITEMS_LABEL,
  progress,
  type ItemResult as ItemResultType,
  type TemplateContent,
} from '../src/index.js';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const contentDir = path.join(repoRoot, 'content');

function loadSeedTemplates(): ReadonlyMap<string, TemplateContent> {
  const auditProfiles = parse(readFileSync(path.join(contentDir, 'audit-profiles.yaml'), 'utf8'));
  const frameworks = parse(readFileSync(path.join(contentDir, 'frameworks.yaml'), 'utf8'));
  const templatesDir = path.join(contentDir, 'templates');
  const templates = readdirSync(templatesDir)
    .filter((f) => f.endsWith('.yaml'))
    .sort()
    .map((f) => parse(readFileSync(path.join(templatesDir, f), 'utf8')));

  const loaded = loadContent({ auditProfiles, frameworks, templates });
  return new Map(loaded.templates.map((tpl) => [tpl.key, tpl]));
}

describe('Task 1.3: generateAuditItems (FR-22, FR-30, FR-93)', () => {
  const templatesByKey = loadSeedTemplates();
  const webAppTemplate = templatesByKey.get('web-app-security-audit')!;
  const eventDrivenTemplate = templatesByKey.get('event-driven-review')!;
  const complianceTemplate = templatesByKey.get('security-program-compliance')!;

  it('excludes MOBILE_*-only items (e.g. SC-07, EH-06) for WEBSITE targets while keeping SM-04', () => {
    const items = generateAuditItems([webAppTemplate], ['WEBSITE']);
    const keys = items.map((item) => item.itemKey);

    expect(keys).not.toContain('SC-07');
    expect(keys).not.toContain('EH-06');
    expect(keys).toContain('SM-04');

    for (const item of items) {
      expect(item.guidance.appliesTo).toContain('WEBSITE');
      expect(item.templateKey).toBe('web-app-security-audit');
      expect(item.isCustom).toBe(false);
      expect(item.result).toBe(ItemResult.NOT_STARTED);
    }
  });

  it('excludes WEBSITE-only items (SM-04) for MOBILE_IOS while keeping SC-07 and EH-06', () => {
    const items = generateAuditItems([webAppTemplate], ['MOBILE_IOS']);
    const keys = items.map((item) => item.itemKey);

    expect(keys).not.toContain('SM-04');
    expect(keys).toContain('SC-07');
    expect(keys).toContain('EH-06');

    for (const item of items) {
      expect(item.guidance.appliesTo).toContain('MOBILE_IOS');
    }
  });

  it('includes the union of applicable items for WEBSITE + MOBILE_IOS without duplicating items', () => {
    const combined = generateAuditItems([webAppTemplate], ['WEBSITE', 'MOBILE_IOS']);
    const combinedKeys = combined.map((item) => item.itemKey);

    expect(combinedKeys).toContain('SM-04');
    expect(combinedKeys).toContain('SC-07');
    expect(combinedKeys).toContain('EH-06');
    expect(new Set(combinedKeys).size).toBe(combinedKeys.length);

    // Passing duplicate target types (e.g. two WEBSITE targets) produces identical unique items
    const duplicateTargets = generateAuditItems([webAppTemplate], ['WEBSITE', 'WEBSITE']);
    const singleTarget = generateAuditItems([webAppTemplate], ['WEBSITE']);
    expect(duplicateTargets.map((i) => i.itemKey)).toEqual(singleTarget.map((i) => i.itemKey));
  });

  it('filters event-driven-review items by trigger and marks zero-item areas as "No applicable items"', () => {
    const incidentItems = generateAuditItems(
      [eventDrivenTemplate],
      ['ORGANIZATION'],
      'SECURITY_INCIDENT',
    );
    expect(incidentItems.map((i) => i.itemKey)).toEqual([
      'EVI-01',
      'EVI-02',
      'EVI-03',
      'EVI-04',
      'EVI-05',
    ]);
    expect(incidentItems.every((i) => i.areaKey === 'EVI')).toBe(true);

    const sections = buildChecklistSections([eventDrivenTemplate], incidentItems);
    expect(sections.templates).toHaveLength(1);
    const [eviArea, evcArea, evrArea] = sections.templates[0]!.areas;

    expect(eviArea?.hasApplicableItems).toBe(true);
    expect(eviArea?.emptyStateLabel).toBeNull();
    expect(eviArea?.items).toHaveLength(5);

    expect(evcArea?.hasApplicableItems).toBe(false);
    expect(evcArea?.emptyStateLabel).toBe(NO_APPLICABLE_ITEMS_LABEL);
    expect(evcArea?.items).toEqual([]);

    expect(evrArea?.hasApplicableItems).toBe(false);
    expect(evrArea?.emptyStateLabel).toBe(NO_APPLICABLE_ITEMS_LABEL);
    expect(evrArea?.items).toEqual([]);

    const vendorItems = generateAuditItems(
      [eventDrivenTemplate],
      ['ORGANIZATION'],
      'NEW_CRITICAL_VENDOR',
    );
    expect(vendorItems.map((i) => i.itemKey)).toEqual(['EVC-01', 'EVC-04']);

    // Items with triggers are excluded when trigger is omitted
    const withoutTrigger = generateAuditItems([eventDrivenTemplate], ['ORGANIZATION']);
    expect(withoutTrigger).toEqual([]);
  });

  it('preserves template order -> area order -> item order and freezes guidance snapshots', () => {
    const items = generateAuditItems(
      [complianceTemplate, webAppTemplate],
      ['ORGANIZATION', 'WEBSITE'],
    );

    expect(items.map((i) => i.sortOrder)).toEqual(items.map((_, idx) => idx));

    const firstWebIndex = items.findIndex((i) => i.templateKey === 'web-app-security-audit');
    const lastComplianceIndex = items
      .map((i) => i.templateKey)
      .lastIndexOf('security-program-compliance');
    expect(firstWebIndex).toBeGreaterThan(lastComplianceIndex);

    // Mutating a cloned template object after generation does not mutate snapshotted guidance
    const mutableTemplate = JSON.parse(JSON.stringify(webAppTemplate)) as TemplateContent;
    const generated = generateAuditItems([mutableTemplate], ['WEBSITE']);
    const originalStepCount = generated[0]!.guidance.howToTest.length;
    mutableTemplate.areas[0]!.items[0]!.howToTest.push('Mutated post-generation step');

    expect(generated[0]!.guidance.howToTest).toHaveLength(originalStepCount);
    expect(Object.isFrozen(generated[0])).toBe(true);
    expect(Object.isFrozen(generated[0]!.guidance)).toBe(true);
    expect(Object.isFrozen(generated[0]!.guidance.howToTest)).toBe(true);
  });

  it('rejects duplicate template keys or duplicate item keys across templates', () => {
    expect(() => generateAuditItems([webAppTemplate, webAppTemplate], ['WEBSITE'])).toThrow(
      /Duplicate template key/,
    );

    const collidingClone = {
      ...(JSON.parse(JSON.stringify(webAppTemplate)) as TemplateContent),
      key: 'cloned-web-audit',
    };
    expect(() => generateAuditItems([webAppTemplate, collidingClone], ['WEBSITE'])).toThrow(
      /Duplicate item key/,
    );
  });

  it('matches snapshot of per-area item counts across target profiles', () => {
    function areaCountMap(
      tpl: TemplateContent,
      targets: Array<'WEBSITE' | 'MOBILE_IOS' | 'ORGANIZATION'>,
      trigger?: 'SECURITY_INCIDENT' | 'NEW_CRITICAL_VENDOR',
    ) {
      const items = generateAuditItems([tpl], targets, trigger);
      const [section] = buildChecklistSections([tpl], items).templates;
      return Object.fromEntries(section!.areas.map((a) => [a.areaKey, a.items.length]));
    }

    const countsSnapshot = {
      webAppWebsite: areaCountMap(webAppTemplate, ['WEBSITE']),
      webAppMobileIos: areaCountMap(webAppTemplate, ['MOBILE_IOS']),
      webAppCombined: areaCountMap(webAppTemplate, ['WEBSITE', 'MOBILE_IOS']),
      complianceOrg: areaCountMap(complianceTemplate, ['ORGANIZATION']),
      eventDrivenIncident: areaCountMap(eventDrivenTemplate, ['ORGANIZATION'], 'SECURITY_INCIDENT'),
      eventDrivenNewVendor: areaCountMap(
        eventDrivenTemplate,
        ['ORGANIZATION'],
        'NEW_CRITICAL_VENDOR',
      ),
    };

    expect(countsSnapshot).toMatchInlineSnapshot(`
      {
        "complianceOrg": {
          "AST": 4,
          "GOV": 4,
          "OPS": 6,
          "PPL": 2,
          "PRV": 2,
          "RES": 3,
          "RSK": 2,
          "SUP": 2,
        },
        "eventDrivenIncident": {
          "EVC": 0,
          "EVI": 5,
          "EVR": 0,
        },
        "eventDrivenNewVendor": {
          "EVC": 2,
          "EVI": 0,
          "EVR": 0,
        },
        "webAppCombined": {
          "AC": 7,
          "BR": 4,
          "CM": 5,
          "EH": 6,
          "IG": 6,
          "IV": 7,
          "SC": 7,
          "SM": 5,
          "TP": 5,
          "VS": 5,
        },
        "webAppMobileIos": {
          "AC": 7,
          "BR": 4,
          "CM": 3,
          "EH": 4,
          "IG": 3,
          "IV": 3,
          "SC": 1,
          "SM": 4,
          "TP": 4,
          "VS": 3,
        },
        "webAppWebsite": {
          "AC": 7,
          "BR": 4,
          "CM": 5,
          "EH": 5,
          "IG": 6,
          "IV": 7,
          "SC": 6,
          "SM": 5,
          "TP": 4,
          "VS": 4,
        },
      }
    `);
  });
});

describe('Task 1.3: progress and custom items (FR-32, FR-35)', () => {
  const templatesByKey = loadSeedTemplates();
  const eventDrivenTemplate = templatesByKey.get('event-driven-review')!;
  const complianceTemplate = templatesByKey.get('security-program-compliance')!;

  it('computes progress per template, per area, and overall while keeping zero-item areas out of math', () => {
    // event-driven-review with SECURITY_INCIDENT has 5 EVI items and 0 items in EVC & EVR
    const incidentItems = generateAuditItems(
      [eventDrivenTemplate],
      ['ORGANIZATION'],
      'SECURITY_INCIDENT',
    );
    const nonNotStarted: readonly ItemResultType[] = [
      'PASS',
      'FAIL',
      'PARTIAL',
      'NA',
      'NEEDS_REVIEW',
    ];
    const completedIncidentItems = incidentItems.map((item, idx) => ({
      ...item,
      result: nonNotStarted[idx]!,
    }));

    const incidentProgress = progress(completedIncidentItems);
    expect(incidentProgress.overall).toEqual({ completed: 5, total: 5, percent: 100 });
    expect(incidentProgress.byTemplate['event-driven-review']).toEqual({
      completed: 5,
      total: 5,
      percent: 100,
    });
    expect(incidentProgress.byArea['EVI']).toEqual({ completed: 5, total: 5, percent: 100 });
    expect(incidentProgress.byArea['EVC']).toBeUndefined();
    expect(incidentProgress.byArea['EVR']).toBeUndefined();
  });

  it('tracks multi-template progress, custom items (CUST-01...), and clamps <100% completion to 99%', () => {
    const baseItems = generateAuditItems(
      [complianceTemplate, eventDrivenTemplate],
      ['ORGANIZATION'],
      'NEW_CRITICAL_VENDOR',
    );

    const custom1 = createCustomAuditItem(
      {
        templateKey: 'security-program-compliance',
        areaKey: 'GOV',
        title: 'Board cybersecurity committee charter reviewed',
      },
      baseItems,
    );
    const custom2 = createCustomAuditItem(
      {
        areaKey: 'CUSTOM',
        title: 'Target-specific data-room watermark check',
      },
      [...baseItems, custom1],
    );

    expect(custom1.itemKey).toBe('CUST-01');
    expect(custom1.isCustom).toBe(true);
    expect(custom1.sortOrder).toBe(baseItems.length);
    expect(custom2.itemKey).toBe('CUST-02');
    expect(custom2.templateKey).toBeNull();
    expect(custom2.sortOrder).toBe(baseItems.length + 1);

    const sections = buildChecklistSections(
      [complianceTemplate, eventDrivenTemplate],
      [...baseItems, custom1, custom2],
    );
    const govArea = sections.templates[0]!.areas.find((a) => a.areaKey === 'GOV');
    expect(govArea?.items.some((i) => i.itemKey === 'CUST-01')).toBe(true);
    expect(sections.unassignedItems.map((i) => i.itemKey)).toEqual(['CUST-02']);

    // Empty progress check
    expect(progress([]).overall).toEqual({ completed: 0, total: 0, percent: 0 });

    // 199 of 200 completed items must report 99%, never premature 100%
    const almostDone = Array.from({ length: 200 }, (_, idx) => ({
      templateKey: 'web-app-security-audit',
      areaKey: 'AC',
      result: (idx < 199 ? 'PASS' : 'NOT_STARTED') as ItemResultType,
    }));
    expect(progress(almostDone).overall).toEqual({ completed: 199, total: 200, percent: 99 });
  });
});

describe('progress() with hostile area/template keys', () => {
  it('keeps "__proto__" as an ordinary key instead of replacing the record prototype', () => {
    const result = progress([
      { templateKey: '__proto__', areaKey: '__proto__', result: 'PASS' },
      { areaKey: 'AC', result: 'NOT_STARTED' },
    ]);

    expect(Object.keys(result.byArea).sort()).toEqual(['AC', '__proto__']);
    expect(Object.getPrototypeOf(result.byArea)).toBe(Object.prototype);
    expect(Object.keys(result.byTemplate)).toEqual(['__proto__']);
    expect(Object.getOwnPropertyDescriptor(result.byArea, '__proto__')?.value).toEqual({
      completed: 1,
      total: 1,
      percent: 100,
    });
  });
});
