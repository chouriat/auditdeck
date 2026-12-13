import {
  isMap,
  isNode,
  isPair,
  isScalar,
  LineCounter,
  parseDocument,
  stringify,
  type Document,
  type Node,
} from 'yaml';

import { type AuditObjective, type AuditParty, type TargetType } from './enums.js';
import {
  MAX_TEMPLATE_YAML_LENGTH,
  TemplateContentSchema,
  type TemplateContent,
  type TemplateVersionInput,
} from './schemas.js';

/** Cap YAML alias dereferences during `doc.toJS` to block exponential billion-laughs payloads. */
export const MAX_TEMPLATE_YAML_ALIAS_COUNT = 500;

export interface TemplateCrossValidationOptions {
  /**
   * Set of valid `<frameworkKey>/<controlId>` control references visible to the organization
   * (system frameworks + organization-imported frameworks, SPEC §8.1 & FR-20/FR-23).
   */
  readonly validControlRefs?: ReadonlySet<string>;
  /**
   * Map of `itemKey -> templateKey` across other templates visible to the organization, used to
   * enforce global item-key uniqueness on YAML import (SPEC §8.1 & FR-93).
   */
  readonly existingItemKeyOwners?: ReadonlyMap<string, string>;
}

export interface TemplateYamlValidationIssue {
  /** Dot-joined Zod/field path (e.g. `areas.0.items.1.defaultSeverity`, `_root`, or `_yaml`). */
  readonly path: string;
  readonly pathSegments: readonly (string | number)[];
  /** 1-based YAML line number when available. */
  readonly line?: number;
  /** 1-based YAML column number when available. */
  readonly column?: number;
  /** Raw validation message without line/column prefix. */
  readonly reason: string;
  /** Formatted user-facing message prefixed with `Line L, col C: ` when location is known. */
  readonly message: string;
}

export type ParseTemplateYamlResult =
  | {
      readonly ok: true;
      readonly content: TemplateContent;
    }
  | {
      readonly ok: false;
      readonly issues: readonly TemplateYamlValidationIssue[];
      readonly fields: Readonly<Record<string, string>>;
    };

export interface TemplateContentSummary {
  readonly areaCount: number;
  readonly itemCount: number;
  readonly objectives: readonly AuditObjective[];
  readonly recommendedParties: readonly AuditParty[];
  readonly targetTypes: readonly TargetType[];
  readonly mappedControlsCount: number;
}

interface YamlSourceLocation {
  readonly line: number;
  readonly column: number;
}

function normalizePathSegments(rawPath: readonly PropertyKey[]): (string | number)[] {
  return rawPath.map((segment) => (typeof segment === 'number' ? segment : String(segment)));
}

function formatIssueMessage(reason: string, location?: YamlSourceLocation): string {
  if (location === undefined) {
    return reason;
  }
  return `Line ${location.line}, col ${location.column}: ${reason}`;
}

function buildIssue(
  pathSegments: readonly (string | number)[],
  reason: string,
  location?: YamlSourceLocation,
  explicitPathKey?: string,
): TemplateYamlValidationIssue {
  const path =
    explicitPathKey ?? (pathSegments.length > 0 ? pathSegments.map(String).join('.') : '_root');
  return Object.freeze({
    path,
    pathSegments: Object.freeze([...pathSegments]),
    ...(location !== undefined ? { line: location.line, column: location.column } : {}),
    reason,
    message: formatIssueMessage(reason, location),
  });
}

function issuesToFieldsRecord(
  issues: readonly TemplateYamlValidationIssue[],
): Readonly<Record<string, string>> {
  const entries: Array<readonly [string, string]> = [];
  const seenKeys = new Set<string>();

  for (const issue of issues) {
    if (!seenKeys.has(issue.path)) {
      seenKeys.add(issue.path);
      entries.push([issue.path, issue.message]);
    }
  }

  return Object.freeze(Object.fromEntries(entries));
}

function offsetToLocation(
  lineCounter: LineCounter,
  offset: number | undefined,
): YamlSourceLocation | undefined {
  if (offset === undefined || offset < 0) {
    return undefined;
  }
  const pos = lineCounter.linePos(offset);
  return {
    line: pos.line,
    column: pos.col,
  };
}

function findMapKeyLocation(
  parentNode: unknown,
  keyName: string | number,
  lineCounter: LineCounter,
): YamlSourceLocation | undefined {
  if (!isMap(parentNode)) {
    return undefined;
  }
  for (const pair of parentNode.items) {
    if (isPair(pair) && isScalar(pair.key) && String(pair.key.value) === String(keyName)) {
      return offsetToLocation(lineCounter, pair.key.range?.[0]);
    }
  }
  return undefined;
}

function resolveYamlPathLocation(
  doc: Document<Node, boolean>,
  lineCounter: LineCounter,
  segments: readonly (string | number)[],
): YamlSourceLocation | undefined {
  if (segments.length === 0) {
    const rootRange = isNode(doc.contents) ? doc.contents.range : undefined;
    return offsetToLocation(lineCounter, rootRange?.[0]);
  }

  const exactNode = doc.getIn(segments, true);
  if (isNode(exactNode) && exactNode.range) {
    return offsetToLocation(lineCounter, exactNode.range[0]);
  }

  // Check if the final segment exists as a key on its parent map (e.g. null/empty value or unrecognized key)
  const parentSegments = segments.slice(0, -1);
  const lastSegment = segments[segments.length - 1];
  const immediateParent =
    parentSegments.length === 0 ? doc.contents : doc.getIn(parentSegments, true);
  if (lastSegment !== undefined) {
    const keyLoc = findMapKeyLocation(immediateParent, lastSegment, lineCounter);
    if (keyLoc !== undefined) {
      return keyLoc;
    }
  }

  // Walk backwards to the closest ancestor AST node (e.g. parent item map when a required field is omitted)
  for (let depth = segments.length - 1; depth >= 1; depth -= 1) {
    const ancestor = doc.getIn(segments.slice(0, depth), true);
    if (isNode(ancestor) && ancestor.range) {
      return offsetToLocation(lineCounter, ancestor.range[0]);
    }
  }

  const rootRange = isNode(doc.contents) ? doc.contents.range : undefined;
  return offsetToLocation(lineCounter, rootRange?.[0]);
}

/**
 * Validates cross-template and catalog invariants on an already schema-validated `TemplateContent`:
 * - Every `item.controls` entry exists in `options.validControlRefs` (`<frameworkKey>/<controlId>`).
 * - Every `item.key` is absent from `options.existingItemKeyOwners` (enforced on import per FR-93 & SPEC §8.1).
 */
export function validateTemplateCrossReferences(
  content: TemplateContent,
  options?: TemplateCrossValidationOptions,
  locatePath?: (segments: readonly (string | number)[]) => YamlSourceLocation | undefined,
): readonly TemplateYamlValidationIssue[] {
  const issues: TemplateYamlValidationIssue[] = [];
  const validControlRefs = options?.validControlRefs;
  const existingItemKeyOwners = options?.existingItemKeyOwners;

  if (validControlRefs === undefined && existingItemKeyOwners === undefined) {
    return Object.freeze([]);
  }

  for (const [areaIdx, area] of content.areas.entries()) {
    for (const [itemIdx, item] of area.items.entries()) {
      if (existingItemKeyOwners !== undefined) {
        const existingOwner = existingItemKeyOwners.get(item.key);
        if (existingOwner !== undefined) {
          const pathSegments = ['areas', areaIdx, 'items', itemIdx, 'key'] as const;
          issues.push(
            buildIssue(
              pathSegments,
              `Duplicate item key "${item.key}" is already used by template "${existingOwner}"`,
              locatePath?.(pathSegments),
            ),
          );
        }
      }

      if (validControlRefs !== undefined && item.controls !== undefined) {
        for (const [ctrlIdx, controlRef] of item.controls.entries()) {
          if (!validControlRefs.has(controlRef)) {
            const pathSegments = ['areas', areaIdx, 'items', itemIdx, 'controls', ctrlIdx] as const;
            issues.push(
              buildIssue(
                pathSegments,
                `Unknown control reference "${controlRef}" on item "${item.key}"`,
                locatePath?.(pathSegments),
              ),
            );
          }
        }
      }
    }
  }

  return Object.freeze(issues);
}

/**
 * Parses a YAML template string and validates it against `TemplateContentSchema` plus optional
 * framework-control and item-key uniqueness checks, attaching both dot-joined Zod paths and
 * 1-based YAML line/column coordinates to every error (SPEC FR-23, §8.1 & PLAN 3.2).
 */
export function parseAndValidateTemplateYaml(
  yamlText: string,
  options?: TemplateCrossValidationOptions,
): ParseTemplateYamlResult {
  if (yamlText.trim().length === 0) {
    const issue = buildIssue([], 'YAML content must not be empty', { line: 1, column: 1 }, '_yaml');
    return Object.freeze({
      ok: false,
      issues: Object.freeze([issue]),
      fields: issuesToFieldsRecord([issue]),
    });
  }

  if (yamlText.length > MAX_TEMPLATE_YAML_LENGTH) {
    const issue = buildIssue(
      [],
      `YAML content exceeds maximum length of ${MAX_TEMPLATE_YAML_LENGTH} characters`,
      { line: 1, column: 1 },
      '_yaml',
    );
    return Object.freeze({
      ok: false,
      issues: Object.freeze([issue]),
      fields: issuesToFieldsRecord([issue]),
    });
  }

  const lineCounter = new LineCounter();
  const doc = parseDocument(yamlText, {
    lineCounter,
    prettyErrors: false,
    uniqueKeys: true,
  });

  if (doc.errors.length > 0) {
    const syntaxIssues = doc.errors.map((err, idx) => {
      const errPos = err.linePos?.[0];
      const fallbackLoc = offsetToLocation(lineCounter, err.pos?.[0]);
      const location =
        errPos !== undefined ? { line: errPos.line, column: errPos.col } : fallbackLoc;
      const cleanReason = err.message.replace(/\s+at line \d+, column \d+:[\s\S]*$/, '').trim();
      return buildIssue(
        [],
        cleanReason.length > 0 ? cleanReason : 'Invalid YAML syntax',
        location,
        idx === 0 ? '_yaml' : `_yaml.${idx}`,
      );
    });

    return Object.freeze({
      ok: false,
      issues: Object.freeze(syntaxIssues),
      fields: issuesToFieldsRecord(syntaxIssues),
    });
  }

  let rawValue: unknown;
  try {
    rawValue = doc.toJS({ maxAliasCount: MAX_TEMPLATE_YAML_ALIAS_COUNT });
  } catch (err) {
    const reason =
      err instanceof Error && err.message.trim().length > 0
        ? err.message.trim()
        : 'Unable to resolve YAML aliases';
    const issue = buildIssue([], reason, { line: 1, column: 1 }, '_yaml');
    return Object.freeze({
      ok: false,
      issues: Object.freeze([issue]),
      fields: issuesToFieldsRecord([issue]),
    });
  }

  const parsed = TemplateContentSchema.safeParse(rawValue);
  if (!parsed.success) {
    const schemaIssues: TemplateYamlValidationIssue[] = parsed.error.issues.map((zodIssue) => {
      const baseSegments = normalizePathSegments(zodIssue.path);
      const extraKeys =
        zodIssue.code === 'unrecognized_keys' &&
        'keys' in zodIssue &&
        Array.isArray(zodIssue.keys) &&
        typeof zodIssue.keys[0] === 'string'
          ? [zodIssue.keys[0]]
          : [];
      const fullSegments = [...baseSegments, ...extraKeys];
      const location = resolveYamlPathLocation(doc, lineCounter, fullSegments);
      return buildIssue(fullSegments, zodIssue.message, location);
    });

    return Object.freeze({
      ok: false,
      issues: Object.freeze(schemaIssues),
      fields: issuesToFieldsRecord(schemaIssues),
    });
  }

  const crossIssues = validateTemplateCrossReferences(parsed.data, options, (segments) =>
    resolveYamlPathLocation(doc, lineCounter, segments),
  );
  if (crossIssues.length > 0) {
    return Object.freeze({
      ok: false,
      issues: crossIssues,
      fields: issuesToFieldsRecord(crossIssues),
    });
  }

  return Object.freeze({
    ok: true,
    content: parsed.data,
  });
}

/**
 * Serializes a `TemplateContent` object to canonical SPEC §8.1 YAML suitable for file download
 * and lossless `export → import` round-tripping (FR-23 & PLAN 3.2).
 */
export function exportTemplateToYaml(rawContent: TemplateContent): string {
  const content = TemplateContentSchema.parse(rawContent);

  const serializable = {
    key: content.key,
    name: content.name,
    version: content.version,
    ...(content.description !== undefined ? { description: content.description } : {}),
    objectives: [...content.objectives],
    recommendedParties: [...content.recommendedParties],
    ...(content.reportTitle !== undefined ? { reportTitle: content.reportTitle } : {}),
    areas: content.areas.map((area) => ({
      key: area.key,
      number: area.number,
      title: area.title,
      objective: area.objective,
      items: area.items.map((item) => ({
        key: item.key,
        title: item.title,
        why: item.why,
        howToTest: [...item.howToTest],
        passCriteria: item.passCriteria,
        tools: [...item.tools],
        references: [...item.references],
        ...(item.controls !== undefined ? { controls: [...item.controls] } : {}),
        ...(item.triggers !== undefined ? { triggers: [...item.triggers] } : {}),
        defaultSeverity: item.defaultSeverity,
        appliesTo: [...item.appliesTo],
        remediationHint: item.remediationHint,
      })),
    })),
  };

  return stringify(serializable, {
    lineWidth: 0,
  });
}

/**
 * Stamps authoritative `key` and `version` values onto a `TemplateVersionInput` payload and
 * validates the resulting `TemplateContent` snapshot.
 */
export function toTemplateContentFromVersionInput(
  input: TemplateVersionInput,
  key: string,
  version: number,
): TemplateContent {
  return TemplateContentSchema.parse({
    key,
    name: input.name,
    version,
    ...(input.description !== undefined ? { description: input.description } : {}),
    objectives: input.objectives,
    recommendedParties: input.recommendedParties,
    ...(input.reportTitle !== undefined ? { reportTitle: input.reportTitle } : {}),
    areas: input.areas,
  });
}

/**
 * Re-assigns contiguous 1-based `number` values (`1..n`) across an ordered array of template areas
 * so `TemplateContentSchema`'s contiguous area-number invariant always holds after add/remove/move.
 */
export function renumberTemplateAreas<T extends { readonly number: number }>(
  areas: readonly T[],
): readonly T[] {
  return Object.freeze(
    areas.map((area, idx) => ({
      ...area,
      number: idx + 1,
    })),
  );
}

/**
 * Moves the element at `index` one slot `'up'` (`index - 1`) or `'down'` (`index + 1`), returning
 * a new array. Out-of-range moves are safe no-ops.
 */
export function moveListItem<T>(
  items: readonly T[],
  index: number,
  direction: 'up' | 'down',
): readonly T[] {
  if (!Number.isInteger(index) || index < 0 || index >= items.length) {
    return Object.freeze([...items]);
  }
  const targetIndex = direction === 'up' ? index - 1 : index + 1;
  if (targetIndex < 0 || targetIndex >= items.length) {
    return Object.freeze([...items]);
  }

  const copy = [...items];
  const current = copy[index]!;
  copy[index] = copy[targetIndex]!;
  copy[targetIndex] = current;
  return Object.freeze(copy);
}

/**
 * Moves an area `'up'` or `'down'` and renumbers all areas contiguously (`1..n`).
 */
export function moveTemplateArea<T extends { readonly number: number }>(
  areas: readonly T[],
  index: number,
  direction: 'up' | 'down',
): readonly T[] {
  return renumberTemplateAreas(moveListItem(areas, index, direction));
}

/**
 * Computes summary counts and metadata chips for a `TemplateContent` snapshot.
 */
export function summarizeTemplateContent(content: TemplateContent): TemplateContentSummary {
  let itemCount = 0;
  const targetTypesSet = new Set<TargetType>();
  const controlsSet = new Set<string>();

  for (const area of content.areas) {
    itemCount += area.items.length;
    for (const item of area.items) {
      for (const targetType of item.appliesTo) {
        targetTypesSet.add(targetType);
      }
      for (const ctrl of item.controls ?? []) {
        controlsSet.add(ctrl);
      }
    }
  }

  return Object.freeze({
    areaCount: content.areas.length,
    itemCount,
    objectives: Object.freeze([...content.objectives]),
    recommendedParties: Object.freeze([...content.recommendedParties]),
    targetTypes: Object.freeze([...targetTypesSet]),
    mappedControlsCount: controlsSet.size,
  });
}
