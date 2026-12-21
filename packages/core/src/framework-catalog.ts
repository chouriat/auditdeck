import {
  isMap,
  isNode,
  isPair,
  isScalar,
  LineCounter,
  parseDocument,
  type Document,
  type Node,
} from 'yaml';

import { type ControlStatus, type FrameworkKind, type ItemResult } from './enums.js';
import { coverage, deriveControlStatus, type ControlCoverageSummary } from './modules.js';
import {
  FrameworkCatalogSchema,
  FrameworkDefSchema,
  MAX_TEMPLATE_YAML_LENGTH,
  type FrameworkControlDef,
} from './schemas.js';
import { type GateControlStatusInput } from './status.js';
import { MAX_TEMPLATE_YAML_ALIAS_COUNT } from './template-library.js';

export interface FrameworkYamlValidationIssue {
  readonly path: string;
  readonly pathSegments: readonly (string | number)[];
  readonly line?: number;
  readonly column?: number;
  readonly reason: string;
  readonly message: string;
}

export interface ValidatedFrameworkImportEntry {
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly controls: readonly FrameworkControlDef[];
}

export type ParseFrameworkYamlResult =
  | {
      readonly ok: true;
      readonly frameworks: readonly ValidatedFrameworkImportEntry[];
    }
  | {
      readonly ok: false;
      readonly issues: readonly FrameworkYamlValidationIssue[];
      readonly fields: Readonly<Record<string, string>>;
    };

export interface ComplianceFrameworkSource {
  readonly id: string;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly controls: ReadonlyArray<{
    readonly id: string;
    readonly controlId: string;
    readonly title: string;
  }>;
}

export interface ComplianceAuditItemSource {
  readonly id: string;
  readonly itemKey: string;
  readonly areaKey: string;
  readonly templateKey: string | null;
  readonly title: string;
  readonly result: ItemResult;
  readonly controls: readonly string[];
}

export interface ComplianceControlOverrideSource {
  readonly id?: string | null;
  readonly frameworkControlId: string;
  readonly overrideStatus: ControlStatus | null;
  readonly overrideJustification: string | null;
  readonly overriddenBy?: {
    readonly id: string;
    readonly name: string;
  } | null;
}

export interface ComputedAuditControlMappedItem {
  readonly id: string;
  readonly itemKey: string;
  readonly areaKey: string;
  readonly templateKey: string | null;
  readonly title: string;
  readonly result: ItemResult;
}

export interface ComputedAuditControlRow {
  readonly controlStatusId: string | null;
  readonly frameworkControlId: string;
  readonly frameworkId: string;
  readonly frameworkKey: string;
  readonly controlId: string;
  readonly controlRef: string;
  readonly title: string;
  readonly mappedItems: readonly ComputedAuditControlMappedItem[];
  readonly derivedStatus: ControlStatus;
  readonly overrideStatus: ControlStatus | null;
  readonly overrideJustification: string | null;
  readonly overriddenBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly effectiveStatus: ControlStatus;
}

export interface ComputedAuditFrameworkControls {
  readonly id: string;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly coverage: ControlCoverageSummary;
  readonly controls: readonly ComputedAuditControlRow[];
}

export interface ComputedAuditComplianceControls {
  readonly frameworks: readonly ComputedAuditFrameworkControls[];
  readonly overallCoverage: ControlCoverageSummary;
  readonly gateControlStatuses: readonly GateControlStatusInput[];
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
): FrameworkYamlValidationIssue {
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
  issues: readonly FrameworkYamlValidationIssue[],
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

  for (let depth = segments.length - 1; depth >= 1; depth -= 1) {
    const ancestor = doc.getIn(segments.slice(0, depth), true);
    if (isNode(ancestor) && ancestor.range) {
      return offsetToLocation(lineCounter, ancestor.range[0]);
    }
  }

  const rootRange = isNode(doc.contents) ? doc.contents.range : undefined;
  return offsetToLocation(lineCounter, rootRange?.[0]);
}

function stripTopLevelExtensionKeys(rawValue: unknown): unknown {
  if (typeof rawValue !== 'object' || rawValue === null || Array.isArray(rawValue)) {
    return rawValue;
  }
  const entries = Object.entries(rawValue as Record<string, unknown>).filter(
    ([key]) => !key.startsWith('x-'),
  );
  return Object.fromEntries(entries);
}

/**
 * Parses and validates a compliance framework YAML payload (SPEC FR-97 & PLAN 5.5).
 * Accepts either:
 * - A multi-framework catalog (`version: 1`, `frameworks: [...]`, matching `content/frameworks.yaml`), or
 * - A single framework definition (`key`, `name`, `kind`, `version?`, `controls: [...]`).
 * Top-level `x-*` YAML anchor helper keys are stripped before schema validation.
 */
export function parseAndValidateFrameworkYaml(yamlText: string): ParseFrameworkYamlResult {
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

  const stripped = stripTopLevelExtensionKeys(rawValue);
  const isCatalogPayload =
    typeof stripped === 'object' &&
    stripped !== null &&
    !Array.isArray(stripped) &&
    Object.hasOwn(stripped, 'frameworks');

  if (isCatalogPayload) {
    const parsedCatalog = FrameworkCatalogSchema.safeParse(stripped);
    if (!parsedCatalog.success) {
      const issues = parsedCatalog.error.issues.map((zodIssue) => {
        const segments = normalizePathSegments(zodIssue.path);
        const location = resolveYamlPathLocation(doc, lineCounter, segments);
        return buildIssue(segments, zodIssue.message, location);
      });
      return Object.freeze({
        ok: false,
        issues: Object.freeze(issues),
        fields: issuesToFieldsRecord(issues),
      });
    }

    const normalizedFrameworks: ValidatedFrameworkImportEntry[] = parsedCatalog.data.frameworks.map(
      (fw) =>
        Object.freeze({
          key: fw.key,
          name: fw.name,
          kind: fw.kind,
          version: fw.version ?? parsedCatalog.data.version,
          controls: Object.freeze(fw.controls.map((c) => Object.freeze({ ...c }))),
        }),
    );

    return Object.freeze({
      ok: true,
      frameworks: Object.freeze(normalizedFrameworks),
    });
  }

  const parsedSingle = FrameworkDefSchema.safeParse(stripped);
  if (!parsedSingle.success) {
    const issues = parsedSingle.error.issues.map((zodIssue) => {
      const segments = normalizePathSegments(zodIssue.path);
      const location = resolveYamlPathLocation(doc, lineCounter, segments);
      return buildIssue(segments, zodIssue.message, location);
    });
    return Object.freeze({
      ok: false,
      issues: Object.freeze(issues),
      fields: issuesToFieldsRecord(issues),
    });
  }

  const fw = parsedSingle.data;
  return Object.freeze({
    ok: true,
    frameworks: Object.freeze([
      Object.freeze({
        key: fw.key,
        name: fw.name,
        kind: fw.kind,
        version: fw.version ?? 1,
        controls: Object.freeze(fw.controls.map((c) => Object.freeze({ ...c }))),
      }),
    ]),
  });
}

/** Orders control IDs the way standards number them: `1.2` before `1.10`, clauses before `A.5.1`. */
export function compareControlIds(a: string, b: string): number {
  return a.localeCompare(b, 'en', { numeric: true });
}

/**
 * Pure compliance control mapping & coverage engine used identically on both server and client
 * (SPEC FR-97 & PLAN 5.5):
 * - Maps audit items via `<frameworkKey>/<controlId>` references to every control of every in-scope framework.
 * - Derives each control's status (`deriveControlStatus`) live from its mapped item results.
 * - Applies persisted Lead overrides (`overrideStatus ?? derivedStatus`) and computes per-framework and
 *   overall `coverage(...)` percentages alongside `GateControlStatusInput[]` for `evaluatePublishGate`.
 */
export function computeAuditComplianceControls(
  frameworks: readonly ComplianceFrameworkSource[],
  items: readonly ComplianceAuditItemSource[],
  overrides: readonly ComplianceControlOverrideSource[] = [],
): ComputedAuditComplianceControls {
  const itemsByControlRef = new Map<string, ComputedAuditControlMappedItem[]>();

  for (const item of items) {
    const seenOnItem = new Set<string>();
    for (const rawRef of item.controls) {
      const controlRef = rawRef.trim();
      if (controlRef.length === 0 || seenOnItem.has(controlRef)) {
        continue;
      }
      seenOnItem.add(controlRef);

      let bucket = itemsByControlRef.get(controlRef);
      if (!bucket) {
        bucket = [];
        itemsByControlRef.set(controlRef, bucket);
      }
      bucket.push(
        Object.freeze({
          id: item.id,
          itemKey: item.itemKey,
          areaKey: item.areaKey,
          templateKey: item.templateKey,
          title: item.title,
          result: item.result,
        }),
      );
    }
  }

  const overrideByControlId = new Map<string, ComplianceControlOverrideSource>();
  for (const ov of overrides) {
    overrideByControlId.set(ov.frameworkControlId, ov);
  }

  const allControls: ComputedAuditControlRow[] = [];
  const gateControlStatuses: GateControlStatusInput[] = [];

  const computedFrameworks: ComputedAuditFrameworkControls[] = frameworks.map((fw) => {
    const orderedControls = [...fw.controls].sort((a, b) =>
      compareControlIds(a.controlId, b.controlId),
    );
    const controls: ComputedAuditControlRow[] = orderedControls.map((ctrl) => {
      const controlRef = `${fw.key}/${ctrl.controlId}`;
      const mappedItems = Object.freeze([...(itemsByControlRef.get(controlRef) ?? [])]);
      const derivedStatus = deriveControlStatus(mappedItems);
      const override = overrideByControlId.get(ctrl.id);
      const overrideStatus = override?.overrideStatus ?? null;
      const overrideJustification =
        overrideStatus !== null ? (override?.overrideJustification ?? null) : null;
      const overriddenBy =
        overrideStatus !== null && override?.overriddenBy
          ? Object.freeze({
              id: override.overriddenBy.id,
              name: override.overriddenBy.name,
            })
          : null;
      const effectiveStatus = overrideStatus ?? derivedStatus;

      const row: ComputedAuditControlRow = Object.freeze({
        controlStatusId: override?.id ?? null,
        frameworkControlId: ctrl.id,
        frameworkId: fw.id,
        frameworkKey: fw.key,
        controlId: ctrl.controlId,
        controlRef,
        title: ctrl.title,
        mappedItems,
        derivedStatus,
        overrideStatus,
        overrideJustification,
        overriddenBy,
        effectiveStatus,
      });

      allControls.push(row);
      gateControlStatuses.push(
        Object.freeze({
          frameworkControlId: ctrl.id,
          controlRef,
          derivedStatus,
          overrideStatus,
          overrideJustification,
        }),
      );

      return row;
    });

    return Object.freeze({
      id: fw.id,
      key: fw.key,
      name: fw.name,
      kind: fw.kind,
      version: fw.version,
      coverage: coverage(controls),
      controls: Object.freeze(controls),
    });
  });

  return Object.freeze({
    frameworks: Object.freeze(computedFrameworks),
    overallCoverage: coverage(allControls),
    gateControlStatuses: Object.freeze(gateControlStatuses),
  });
}
