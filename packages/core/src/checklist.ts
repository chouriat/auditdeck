import { z } from 'zod';

import {
  ItemResult,
  RiskLevel,
  RiskLevelSchema,
  TargetTypeSchema,
  type EventTrigger,
  type ItemResult as ItemResultType,
  type RiskLevel as RiskLevelType,
  type TargetType,
} from './enums.js';
import {
  ControlReferenceSchema,
  MAX_LIST_ITEMS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  MAX_SINGLE_LINE_TEXT_LENGTH,
  type TemplateContent,
  type TemplateItem,
} from './schemas.js';

export const NO_APPLICABLE_ITEMS_LABEL = 'No applicable items';

export interface AuditItemGuidance {
  readonly why: string;
  readonly howToTest: readonly string[];
  readonly passCriteria: string;
  readonly tools: readonly string[];
  readonly references: readonly string[];
  readonly defaultSeverity: RiskLevelType;
  readonly appliesTo: readonly TargetType[];
  readonly remediationHint: string;
  readonly controls: readonly string[];
  readonly triggers?: readonly EventTrigger[];
}

export interface GeneratedAuditItem {
  readonly templateKey: string | null;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly title: string;
  readonly guidance: AuditItemGuidance;
  readonly isCustom: boolean;
  readonly result: ItemResultType;
  readonly sortOrder: number;
}

export interface AuditItemLike {
  readonly templateKey?: string | null;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly sortOrder?: number;
}

export interface ChecklistAreaSection<T extends AuditItemLike = GeneratedAuditItem> {
  readonly templateKey: string;
  readonly areaKey: string;
  readonly number: number;
  readonly title: string;
  readonly objective: string;
  readonly items: readonly T[];
  readonly hasApplicableItems: boolean;
  readonly emptyStateLabel: typeof NO_APPLICABLE_ITEMS_LABEL | null;
}

export interface ChecklistTemplateSection<T extends AuditItemLike = GeneratedAuditItem> {
  readonly templateKey: string;
  readonly templateName: string;
  readonly version: number;
  readonly areas: readonly ChecklistAreaSection<T>[];
}

export interface ChecklistSectionsResult<T extends AuditItemLike = GeneratedAuditItem> {
  readonly templates: readonly ChecklistTemplateSection<T>[];
  readonly unassignedItems: readonly T[];
}

export interface ProgressItemInput {
  readonly templateKey?: string | null;
  readonly areaKey: string;
  readonly result: ItemResultType;
}

export interface ProgressSummary {
  readonly completed: number;
  readonly total: number;
  readonly percent: number;
}

export interface ChecklistProgress {
  readonly overall: ProgressSummary;
  readonly byTemplate: Readonly<Record<string, ProgressSummary>>;
  readonly byArea: Readonly<Record<string, ProgressSummary>>;
  readonly byTemplateArea: Readonly<Record<string, Readonly<Record<string, ProgressSummary>>>>;
}

const shortText = z.string().trim().min(1).max(MAX_SHORT_TEXT_LENGTH);
const singleLineText = z.string().trim().min(1).max(MAX_SINGLE_LINE_TEXT_LENGTH);
const longText = z.string().trim().min(1).max(MAX_LONG_TEXT_LENGTH);

export const CustomAuditItemInputSchema = z.strictObject({
  templateKey: shortText.nullable().optional(),
  areaKey: shortText,
  title: singleLineText,
  why: longText.default('Target-specific custom check added for this audit.'),
  howToTest: z
    .array(longText)
    .min(1)
    .max(MAX_LIST_ITEMS)
    .default(['Perform and document the target-specific verification steps.']),
  passCriteria: longText.default('Control verified and evidenced for the in-scope target.'),
  tools: z.array(singleLineText).max(MAX_LIST_ITEMS).default([]),
  references: z.array(singleLineText).max(MAX_LIST_ITEMS).default([]),
  defaultSeverity: RiskLevelSchema.default(RiskLevel.MEDIUM),
  appliesTo: z.array(TargetTypeSchema).min(1).max(MAX_LIST_ITEMS).default(['OTHER']),
  remediationHint: longText.default('Remediate the identified weakness and re-verify.'),
  controls: z.array(ControlReferenceSchema).max(MAX_LIST_ITEMS).default([]),
});
export const CustomAuditItemInput = CustomAuditItemInputSchema;
export type CustomAuditItemInput = z.infer<typeof CustomAuditItemInputSchema>;
export type CustomAuditItemCreateInput = z.input<typeof CustomAuditItemInputSchema>;

function snapshotItemGuidance(item: TemplateItem): AuditItemGuidance {
  const base = {
    why: item.why,
    howToTest: Object.freeze([...item.howToTest]),
    passCriteria: item.passCriteria,
    tools: Object.freeze([...item.tools]),
    references: Object.freeze([...item.references]),
    defaultSeverity: item.defaultSeverity,
    appliesTo: Object.freeze([...item.appliesTo]),
    remediationHint: item.remediationHint,
    controls: Object.freeze([...(item.controls ?? [])]),
  };

  if (item.triggers !== undefined) {
    return Object.freeze({
      ...base,
      triggers: Object.freeze([...item.triggers]),
    });
  }

  return Object.freeze(base);
}

/**
 * Generates ordered audit checklist items from one or more template versions (SPEC FR-22, FR-30, FR-93).
 *
 * - Preserves `templates` array order, then area order, then item order (`sortOrder: 0..n-1`).
 * - Keeps an item if any of `targetTypes` appears in `item.appliesTo`.
 * - Keeps items that declare `triggers` only when `trigger` is provided and listed in `item.triggers`.
 * - Deeply freezes snapshotted item `guidance` so subsequent template edits never affect an audit.
 */
export function generateAuditItems(
  templates: readonly TemplateContent[],
  targetTypes: readonly TargetType[],
  trigger?: EventTrigger,
): readonly GeneratedAuditItem[] {
  const seenTemplateKeys = new Set<string>();
  const seenItemKeys = new Map<string, string>();

  for (const template of templates) {
    if (seenTemplateKeys.has(template.key)) {
      throw new Error(`Duplicate template key "${template.key}" in audit templates list`);
    }
    seenTemplateKeys.add(template.key);

    for (const area of template.areas) {
      for (const item of area.items) {
        const previousTemplate = seenItemKeys.get(item.key);
        if (previousTemplate !== undefined) {
          throw new Error(
            `Duplicate item key "${item.key}" across templates "${previousTemplate}" and "${template.key}"`,
          );
        }
        seenItemKeys.set(item.key, template.key);
      }
    }
  }

  const targetTypeSet = new Set<TargetType>(targetTypes);
  if (targetTypeSet.size === 0) {
    return Object.freeze([]);
  }

  const generated: GeneratedAuditItem[] = [];
  let sortOrder = 0;

  for (const template of templates) {
    for (const area of template.areas) {
      for (const item of area.items) {
        const matchesTarget = item.appliesTo.some((type) => targetTypeSet.has(type));
        if (!matchesTarget) {
          continue;
        }

        if (item.triggers !== undefined) {
          if (trigger === undefined || !item.triggers.includes(trigger)) {
            continue;
          }
        }

        generated.push(
          Object.freeze({
            templateKey: template.key,
            areaKey: area.key,
            itemKey: item.key,
            title: item.title,
            guidance: snapshotItemGuidance(item),
            isCustom: false,
            result: ItemResult.NOT_STARTED,
            sortOrder,
          }),
        );
        sortOrder += 1;
      }
    }
  }

  return Object.freeze(generated);
}

/**
 * Creates a new audit-scoped custom checklist item (`isCustom: true`, `CUST-01…`) with a unique
 * `itemKey` and appended `sortOrder` relative to `existingItems` (SPEC FR-35).
 */
export function createCustomAuditItem(
  rawInput: z.input<typeof CustomAuditItemInputSchema>,
  existingItems: readonly Pick<GeneratedAuditItem, 'itemKey' | 'sortOrder'>[],
): GeneratedAuditItem {
  const input = CustomAuditItemInputSchema.parse(rawInput);
  const existingKeys = new Set(existingItems.map((item) => item.itemKey));

  let seq = 1;
  let candidateKey = `CUST-${String(seq).padStart(2, '0')}`;
  while (existingKeys.has(candidateKey)) {
    seq += 1;
    candidateKey = `CUST-${String(seq).padStart(2, '0')}`;
  }

  let maxSortOrder = -1;
  for (const item of existingItems) {
    if (item.sortOrder > maxSortOrder) {
      maxSortOrder = item.sortOrder;
    }
  }

  const guidance: AuditItemGuidance = Object.freeze({
    why: input.why,
    howToTest: Object.freeze([...input.howToTest]),
    passCriteria: input.passCriteria,
    tools: Object.freeze([...input.tools]),
    references: Object.freeze([...input.references]),
    defaultSeverity: input.defaultSeverity,
    appliesTo: Object.freeze([...input.appliesTo]),
    remediationHint: input.remediationHint,
    controls: Object.freeze([...input.controls]),
  });

  return Object.freeze({
    templateKey: input.templateKey ?? null,
    areaKey: input.areaKey,
    itemKey: candidateKey,
    title: input.title,
    guidance,
    isCustom: true,
    result: ItemResult.NOT_STARTED,
    sortOrder: maxSortOrder + 1,
  });
}

/**
 * Groups audit items back into template -> area sections while keeping every template area present.
 * Areas with zero applicable items receive `hasApplicableItems: false` and
 * `emptyStateLabel: "No applicable items"` for wizard summaries and reports (PLAN 1.3 & FR-61).
 */
export function buildChecklistSections<T extends AuditItemLike>(
  templates: readonly TemplateContent[],
  items: readonly T[],
): ChecklistSectionsResult<T> {
  const orderedItems = [...items]
    .map((item, idx) => ({ item, idx }))
    .sort((a, b) => {
      const orderA = a.item.sortOrder ?? a.idx;
      const orderB = b.item.sortOrder ?? b.idx;
      return orderA !== orderB ? orderA - orderB : a.idx - b.idx;
    })
    .map((entry) => entry.item);

  const areaBuckets = new Map<string, T[]>();
  const uniqueAreaOwner = new Map<string, string | null>();

  for (const template of templates) {
    for (const area of template.areas) {
      const compositeKey = `${template.key}::${area.key}`;
      areaBuckets.set(compositeKey, []);

      if (!uniqueAreaOwner.has(area.key)) {
        uniqueAreaOwner.set(area.key, template.key);
      } else {
        uniqueAreaOwner.set(area.key, null);
      }
    }
  }

  const unassignedItems: T[] = [];

  for (const item of orderedItems) {
    const resolvedTemplateKey = item.templateKey ?? uniqueAreaOwner.get(item.areaKey) ?? null;
    const compositeKey =
      resolvedTemplateKey !== null ? `${resolvedTemplateKey}::${item.areaKey}` : null;
    const bucket = compositeKey !== null ? areaBuckets.get(compositeKey) : undefined;

    if (bucket !== undefined) {
      bucket.push(item);
    } else {
      unassignedItems.push(item);
    }
  }

  const templateSections: ChecklistTemplateSection<T>[] = templates.map((template) => {
    const areas: ChecklistAreaSection<T>[] = template.areas.map((area) => {
      const areaItems = Object.freeze([...(areaBuckets.get(`${template.key}::${area.key}`) ?? [])]);
      const hasApplicableItems = areaItems.length > 0;

      return Object.freeze({
        templateKey: template.key,
        areaKey: area.key,
        number: area.number,
        title: area.title,
        objective: area.objective,
        items: areaItems,
        hasApplicableItems,
        emptyStateLabel: hasApplicableItems ? null : NO_APPLICABLE_ITEMS_LABEL,
      });
    });

    return Object.freeze({
      templateKey: template.key,
      templateName: template.name,
      version: template.version,
      areas: Object.freeze(areas),
    });
  });

  return Object.freeze({
    templates: Object.freeze(templateSections),
    unassignedItems: Object.freeze(unassignedItems),
  });
}

interface MutableCounter {
  completed: number;
  total: number;
}

function toProgressSummary(counter: MutableCounter): ProgressSummary {
  const { completed, total } = counter;
  let percent = 0;

  if (total > 0 && completed > 0) {
    percent = completed === total ? 100 : Math.min(99, Math.round((completed / total) * 100));
  }

  return Object.freeze({
    completed,
    total,
    percent,
  });
}

function assertValidItemResult(result: ItemResultType): void {
  switch (result) {
    case ItemResult.NOT_STARTED:
    case ItemResult.PASS:
    case ItemResult.FAIL:
    case ItemResult.PARTIAL:
    case ItemResult.NA:
    case ItemResult.NEEDS_REVIEW:
      return;
    default: {
      const exhaustive: never = result;
      throw new RangeError(`Unknown checklist item result: ${String(exhaustive)}`);
    }
  }
}

/**
 * Computes completion progress (`result !== 'NOT_STARTED'`) overall, per template, and per area
 * (SPEC FR-32 & PLAN 1.3). Areas with zero items never enter progress math.
 */
export function progress(items: readonly ProgressItemInput[]): ChecklistProgress {
  const overallCounter: MutableCounter = { completed: 0, total: 0 };
  const templateCounters = new Map<string, MutableCounter>();
  const areaCounters = new Map<string, MutableCounter>();
  const templateAreaCounters = new Map<string, Map<string, MutableCounter>>();

  for (const item of items) {
    assertValidItemResult(item.result);
    const isCompleted = item.result !== ItemResult.NOT_STARTED;
    const delta = isCompleted ? 1 : 0;

    overallCounter.total += 1;
    overallCounter.completed += delta;

    let areaCounter = areaCounters.get(item.areaKey);
    if (!areaCounter) {
      areaCounter = { completed: 0, total: 0 };
      areaCounters.set(item.areaKey, areaCounter);
    }
    areaCounter.total += 1;
    areaCounter.completed += delta;

    if (
      item.templateKey !== undefined &&
      item.templateKey !== null &&
      item.templateKey.length > 0
    ) {
      let tplCounter = templateCounters.get(item.templateKey);
      if (!tplCounter) {
        tplCounter = { completed: 0, total: 0 };
        templateCounters.set(item.templateKey, tplCounter);
      }
      tplCounter.total += 1;
      tplCounter.completed += delta;

      let nestedAreas = templateAreaCounters.get(item.templateKey);
      if (!nestedAreas) {
        nestedAreas = new Map<string, MutableCounter>();
        templateAreaCounters.set(item.templateKey, nestedAreas);
      }
      let nestedCounter = nestedAreas.get(item.areaKey);
      if (!nestedCounter) {
        nestedCounter = { completed: 0, total: 0 };
        nestedAreas.set(item.areaKey, nestedCounter);
      }
      nestedCounter.total += 1;
      nestedCounter.completed += delta;
    }
  }

  // Object.fromEntries defines own properties, so user-supplied keys such as "__proto__"
  // (custom item areaKey) become ordinary entries instead of replacing the record's prototype.
  const summarize = (counters: Map<string, MutableCounter>): Record<string, ProgressSummary> =>
    Object.fromEntries(
      [...counters.entries()].map(([key, counter]) => [key, toProgressSummary(counter)]),
    );

  const byTemplate = summarize(templateCounters);
  const byArea = summarize(areaCounters);
  const byTemplateArea: Record<
    string,
    Readonly<Record<string, ProgressSummary>>
  > = Object.fromEntries(
    [...templateAreaCounters.entries()].map(([tplKey, nestedAreas]) => [
      tplKey,
      Object.freeze(summarize(nestedAreas)),
    ]),
  );

  return Object.freeze({
    overall: toProgressSummary(overallCounter),
    byTemplate: Object.freeze(byTemplate),
    byArea: Object.freeze(byArea),
    byTemplateArea: Object.freeze(byTemplateArea),
  });
}
