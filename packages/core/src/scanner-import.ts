/**
 * Scanner import (FR-81, PLAN 8.2): parses OWASP ZAP (JSON and XML reports), nuclei (JSONL) and
 * Trivy (JSON) output into normalised issues, merges repeats, and turns them into draft findings.
 * Pure functions only; the web server stores the file and creates the findings.
 */
import { z } from 'zod';

import { severityToLikelihoodImpact } from './risk.js';
import { MAX_LIST_ITEMS, MAX_LONG_TEXT_LENGTH, MAX_SINGLE_LINE_TEXT_LENGTH } from './schemas.js';

import type { RiskLevel } from './enums.js';

export const SCANNER_IMPORT_LIMITS = Object.freeze({
  /** Largest file accepted, in characters (about 5 MB of text). */
  maxContentLength: 5_000_000,
  /** Draft findings created from one file. */
  maxIssues: 300,
  /** Affected URLs or packages listed in one finding's description. */
  maxInstancesListed: 25,
});

export const ScannerFormatSchema = z.enum(['zap_json', 'zap_xml', 'nuclei_jsonl', 'trivy_json']);
export type ScannerFormat = z.infer<typeof ScannerFormatSchema>;

export const ScannerSeveritySchema = z.enum(['info', 'low', 'medium', 'high', 'critical']);
export type ScannerSeverity = z.infer<typeof ScannerSeveritySchema>;

const SEVERITY_RANK: Readonly<Record<ScannerSeverity, number>> = {
  info: 0,
  low: 1,
  medium: 2,
  high: 3,
  critical: 4,
};

export type ScannerName = 'zap' | 'nuclei' | 'trivy';

export const SCANNER_LABELS: Readonly<Record<ScannerName, string>> = {
  zap: 'OWASP ZAP',
  nuclei: 'nuclei',
  trivy: 'Trivy',
};

export interface ScannerIssue {
  /** Stable across imports of the same scanner rule (and package, for Trivy). */
  readonly fingerprint: string;
  readonly scanner: ScannerName;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: ScannerSeverity;
  readonly description: string;
  readonly remediation: string | null;
  readonly references: readonly string[];
  /** URLs, hosts or `package@version` the issue was seen on, de-duplicated. */
  readonly instances: readonly string[];
  readonly cwe: readonly string[];
  readonly cve: readonly string[];
}

export class ScannerParseError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'ScannerParseError';
  }
}

// ---------------------------------------------------------------- text helpers

const NAMED_ENTITIES: Readonly<Record<string, string>> = {
  amp: '&',
  lt: '<',
  gt: '>',
  quot: '"',
  apos: "'",
  nbsp: ' ',
};

export function decodeXmlEntities(text: string): string {
  return text.replace(/&(#x[0-9a-f]+|#[0-9]+|[a-z]+);/gi, (match, entity: string) => {
    if (entity.startsWith('#x') || entity.startsWith('#X')) {
      const code = parseInt(entity.slice(2), 16);
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    if (entity.startsWith('#')) {
      const code = parseInt(entity.slice(1), 10);
      return Number.isFinite(code) && code <= 0x10ffff ? String.fromCodePoint(code) : match;
    }
    return NAMED_ENTITIES[entity.toLowerCase()] ?? match;
  });
}

/** ZAP descriptions are small HTML fragments; keep the text and paragraph breaks only. */
export function htmlToPlainText(html: string): string {
  const withBreaks = html
    .replace(/<\s*br\s*\/?>/gi, '\n')
    .replace(/<\s*\/\s*(p|div|li|h[1-6])\s*>/gi, '\n\n')
    .replace(/<\s*li[^>]*>/gi, '- ');
  const stripped = withBreaks.replace(/<[^>]*>/g, '');
  return decodeXmlEntities(stripped)
    .replace(/[ \t]+\n/g, '\n')
    .replace(/\n{3,}/g, '\n\n')
    .trim();
}

function clip(text: string, max: number): string {
  return text.length <= max ? text : `${text.slice(0, max - 1).trimEnd()}…`;
}

function asString(value: unknown): string {
  if (typeof value === 'string') {
    return value;
  }
  if (typeof value === 'number' && Number.isFinite(value)) {
    return String(value);
  }
  return '';
}

function asArray(value: unknown): unknown[] {
  if (Array.isArray(value)) {
    return value;
  }
  return value === undefined || value === null ? [] : [value];
}

function extractUrls(text: string): string[] {
  return [...text.matchAll(/https?:\/\/[^\s<>"')]+/g)].map((m) => m[0].replace(/[.,;]+$/, ''));
}

function unique(values: Iterable<string>): string[] {
  const seen = new Set<string>();
  const out: string[] = [];
  for (const value of values) {
    const trimmed = value.trim();
    if (trimmed.length > 0 && !seen.has(trimmed)) {
      seen.add(trimmed);
      out.push(trimmed);
    }
  }
  return out;
}

// ---------------------------------------------------------------- format detection

/** Picks the parser from the file name and the first bytes. Returns null when unsure. */
export function detectScannerFormat(fileName: string, content: string): ScannerFormat | null {
  const head = content.trimStart().slice(0, 4096);
  const lower = fileName.toLowerCase();
  if (head.startsWith('<')) {
    return /OWASPZAPReport/i.test(head) ? 'zap_xml' : null;
  }
  if (lower.endsWith('.jsonl') || /^\{[^\n]*"template-id"/.test(head)) {
    return 'nuclei_jsonl';
  }
  if (/"SchemaVersion"\s*:/.test(head) || /"ArtifactName"\s*:/.test(head)) {
    return 'trivy_json';
  }
  if (/"@programName"\s*:\s*"ZAP"|"site"\s*:\s*\[/.test(head) || /"@version"\s*:/.test(head)) {
    return 'zap_json';
  }
  if (/"template-id"/.test(head)) {
    return 'nuclei_jsonl';
  }
  return null;
}

// ---------------------------------------------------------------- ZAP

const ZAP_RISK: Readonly<Record<string, ScannerSeverity>> = {
  '0': 'info',
  '1': 'low',
  '2': 'medium',
  '3': 'high',
};

interface ZapAlertLike {
  readonly pluginid: string;
  readonly alertRef: string;
  readonly name: string;
  readonly riskcode: string;
  readonly confidence: string;
  readonly desc: string;
  readonly solution: string;
  readonly reference: string;
  readonly cweid: string;
  readonly instances: readonly string[];
  readonly siteName: string;
}

function zapAlertToIssue(alert: ZapAlertLike): ScannerIssue | null {
  // Confidence 0 means the alert was marked as a false positive in ZAP.
  if (alert.confidence === '0') {
    return null;
  }
  const ruleId = alert.pluginid || alert.alertRef;
  if (!ruleId || !alert.name) {
    return null;
  }
  const cwe =
    alert.cweid && alert.cweid !== '-1' && alert.cweid !== '0' ? [`CWE-${alert.cweid}`] : [];
  return {
    fingerprint: `zap:${ruleId}`,
    scanner: 'zap',
    ruleId,
    title: htmlToPlainText(alert.name),
    severity: ZAP_RISK[alert.riskcode] ?? 'info',
    description: htmlToPlainText(alert.desc),
    remediation: htmlToPlainText(alert.solution) || null,
    references: unique(extractUrls(decodeXmlEntities(alert.reference))),
    instances: unique(alert.instances.length > 0 ? alert.instances : [alert.siteName]),
    cwe,
    cve: [],
  };
}

export function parseZapJson(content: string): ScannerIssue[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    throw new ScannerParseError('The ZAP file is not valid JSON.');
  }
  const sites = asArray((parsed as { site?: unknown })?.site);
  if (sites.length === 0) {
    throw new ScannerParseError('The ZAP JSON report has no "site" list.');
  }
  const issues: ScannerIssue[] = [];
  for (const site of sites) {
    const s = site as { '@name'?: unknown; alerts?: unknown };
    for (const raw of asArray(s.alerts)) {
      const a = raw as Record<string, unknown>;
      const issue = zapAlertToIssue({
        pluginid: asString(a['pluginid']),
        alertRef: asString(a['alertRef']),
        name: asString(a['name']) || asString(a['alert']),
        riskcode: asString(a['riskcode']),
        confidence: asString(a['confidence']),
        desc: asString(a['desc']),
        solution: asString(a['solution']),
        reference: asString(a['reference']),
        cweid: asString(a['cweid']),
        instances: asArray(a['instances']).map((i) => asString((i as { uri?: unknown })?.uri)),
        siteName: asString(s['@name']),
      });
      if (issue) {
        issues.push(issue);
      }
    }
  }
  return issues;
}

function xmlText(block: string, tag: string): string {
  const match = new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'i').exec(block);
  if (!match) {
    return '';
  }
  const inner = match[1]!.replace(/^<!\[CDATA\[([\s\S]*)\]\]>$/, '$1');
  return decodeXmlEntities(inner.trim());
}

function xmlBlocks(text: string, tag: string): string[] {
  return [...text.matchAll(new RegExp(`<${tag}(?:\\s[^>]*)?>([\\s\\S]*?)</${tag}>`, 'gi'))].map(
    (m) => m[0],
  );
}

/** Reads ZAP's traditional XML report. It refuses DOCTYPE declarations (no entity expansion). */
export function parseZapXml(content: string): ScannerIssue[] {
  if (/<!DOCTYPE|<!ENTITY/i.test(content)) {
    throw new ScannerParseError('XML files with a DOCTYPE are not accepted.');
  }
  if (!/<OWASPZAPReport/i.test(content)) {
    throw new ScannerParseError('The XML file is not an OWASP ZAP report.');
  }
  const issues: ScannerIssue[] = [];
  for (const site of xmlBlocks(content, 'site')) {
    const siteName = decodeXmlEntities(/<site[^>]*\sname="([^"]*)"/i.exec(site)?.[1] ?? '');
    for (const alert of xmlBlocks(site, 'alertitem')) {
      const issue = zapAlertToIssue({
        pluginid: xmlText(alert, 'pluginid'),
        alertRef: xmlText(alert, 'alertRef'),
        name: xmlText(alert, 'name') || xmlText(alert, 'alert'),
        riskcode: xmlText(alert, 'riskcode'),
        confidence: xmlText(alert, 'confidence'),
        desc: xmlText(alert, 'desc'),
        solution: xmlText(alert, 'solution'),
        reference: xmlText(alert, 'reference'),
        cweid: xmlText(alert, 'cweid'),
        instances: xmlBlocks(alert, 'instance').map((i) => xmlText(i, 'uri')),
        siteName,
      });
      if (issue) {
        issues.push(issue);
      }
    }
  }
  return issues;
}

// ---------------------------------------------------------------- nuclei

function normalizeSeverity(value: string): ScannerSeverity {
  const lower = value.trim().toLowerCase();
  // Trivy "UNKNOWN" and anything unrecognised count as informational.
  return (ScannerSeveritySchema.options as readonly string[]).includes(lower)
    ? (lower as ScannerSeverity)
    : 'info';
}

export function parseNucleiJsonl(content: string): ScannerIssue[] {
  const issues: ScannerIssue[] = [];
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  // `nuclei -json-export` writes one JSON array instead of JSON lines.
  let records: unknown[] = [];
  if (lines.length > 0 && lines[0]!.trimStart().startsWith('[')) {
    try {
      records = asArray(JSON.parse(content));
    } catch {
      throw new ScannerParseError('The nuclei file is not valid JSON.');
    }
  } else {
    lines.forEach((line, index) => {
      try {
        records.push(JSON.parse(line));
      } catch {
        throw new ScannerParseError(`Line ${index + 1} of the nuclei file is not valid JSON.`);
      }
    });
  }
  for (const raw of records) {
    const r = raw as Record<string, unknown>;
    const info = (r['info'] ?? {}) as Record<string, unknown>;
    const templateId = asString(r['template-id']) || asString(r['templateID']);
    const name = asString(info['name']);
    if (!templateId || !name) {
      continue;
    }
    const classification = (info['classification'] ?? {}) as Record<string, unknown>;
    const references = asArray(info['reference']).flatMap((ref) => extractUrls(asString(ref)));
    issues.push({
      fingerprint: `nuclei:${templateId}`,
      scanner: 'nuclei',
      ruleId: templateId,
      title: name,
      severity: normalizeSeverity(asString(info['severity'])),
      description: asString(info['description']).trim(),
      remediation: asString(info['remediation']).trim() || null,
      references: unique(references),
      instances: unique([asString(r['matched-at']) || asString(r['host'])]),
      cwe: unique(asArray(classification['cwe-id']).map((c) => asString(c).toUpperCase())),
      cve: unique(asArray(classification['cve-id']).map((c) => asString(c).toUpperCase())),
    });
  }
  if (records.length > 0 && issues.length === 0) {
    throw new ScannerParseError('No nuclei results with a template id and name were found.');
  }
  return issues;
}

// ---------------------------------------------------------------- Trivy

export function parseTrivyJson(content: string): ScannerIssue[] {
  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    throw new ScannerParseError('The Trivy file is not valid JSON.');
  }
  const results = (parsed as { Results?: unknown })?.Results;
  if (!Array.isArray(results)) {
    throw new ScannerParseError('The Trivy report has no "Results" list.');
  }
  const issues: ScannerIssue[] = [];
  for (const result of results) {
    const res = result as { Target?: unknown; Vulnerabilities?: unknown };
    for (const raw of asArray(res.Vulnerabilities)) {
      const v = raw as Record<string, unknown>;
      const vulnId = asString(v['VulnerabilityID']);
      const pkg = asString(v['PkgName']);
      if (!vulnId || !pkg) {
        continue;
      }
      const installed = asString(v['InstalledVersion']);
      const fixed = asString(v['FixedVersion']);
      const title = asString(v['Title']);
      issues.push({
        fingerprint: `trivy:${vulnId}:${pkg}`,
        scanner: 'trivy',
        ruleId: vulnId,
        title: clip(`${vulnId} in ${pkg}${title ? `: ${title}` : ''}`, 300),
        severity: normalizeSeverity(asString(v['Severity'])),
        description: asString(v['Description']).trim(),
        remediation: fixed
          ? `Upgrade ${pkg} from ${installed || 'the installed version'} to ${fixed} or later.`
          : `No fixed version of ${pkg} is published yet. Check for a workaround or replace the package.`,
        references: unique([
          asString(v['PrimaryURL']),
          ...asArray(v['References']).map(asString),
        ]).filter((u) => /^https?:\/\//.test(u)),
        instances: unique([`${pkg}@${installed || '?'} (${asString(res.Target) || 'target'})`]),
        cwe: unique(asArray(v['CweIDs']).map(asString)),
        cve: vulnId.startsWith('CVE-') ? [vulnId] : [],
      });
    }
  }
  return issues;
}

// ---------------------------------------------------------------- merge & drafts

/** Merges issues that share a fingerprint, keeping the highest severity and every instance. */
export function mergeScannerIssues(issues: readonly ScannerIssue[]): ScannerIssue[] {
  const merged = new Map<string, ScannerIssue>();
  for (const issue of issues) {
    const existing = merged.get(issue.fingerprint);
    if (!existing) {
      merged.set(issue.fingerprint, issue);
      continue;
    }
    merged.set(issue.fingerprint, {
      ...existing,
      severity:
        SEVERITY_RANK[issue.severity] > SEVERITY_RANK[existing.severity]
          ? issue.severity
          : existing.severity,
      instances: unique([...existing.instances, ...issue.instances]),
      references: unique([...existing.references, ...issue.references]),
      cwe: unique([...existing.cwe, ...issue.cwe]),
      cve: unique([...existing.cve, ...issue.cve]),
    });
  }
  return [...merged.values()].sort(
    (a, b) =>
      SEVERITY_RANK[b.severity] - SEVERITY_RANK[a.severity] ||
      a.title.localeCompare(b.title) ||
      a.fingerprint.localeCompare(b.fingerprint),
  );
}

export function parseScannerOutput(format: ScannerFormat, content: string): ScannerIssue[] {
  if (content.length > SCANNER_IMPORT_LIMITS.maxContentLength) {
    throw new ScannerParseError('The file is larger than 5 MB.');
  }
  switch (format) {
    case 'zap_json':
      return mergeScannerIssues(parseZapJson(content));
    case 'zap_xml':
      return mergeScannerIssues(parseZapXml(content));
    case 'nuclei_jsonl':
      return mergeScannerIssues(parseNucleiJsonl(content));
    case 'trivy_json':
      return mergeScannerIssues(parseTrivyJson(content));
    default: {
      const exhaustive: never = format;
      throw new ScannerParseError(`Unknown scanner format ${String(exhaustive)}`);
    }
  }
}

const SEVERITY_TO_RISK: Readonly<Record<Exclude<ScannerSeverity, 'info'>, RiskLevel>> = {
  low: 'LOW',
  medium: 'MEDIUM',
  high: 'HIGH',
  critical: 'CRITICAL',
};

const CWE_AREA: readonly (readonly [RegExp, string])[] = [
  [/^CWE-(79|80|89|77|78|91|94|611|643|917|918|20|113|116|943|1336)$/, 'IV'],
  [/^CWE-(352|384|613|614|1004|1275)$/, 'SM'],
  [/^CWE-(287|306|307|521|522|798|284|285|639|862|863|640)$/, 'AC'],
  [/^CWE-(319|311|326|327|295|523|693|1021|829|16)$/, 'SC'],
  [/^CWE-(200|209|497|538|548|532|215|540)$/, 'EH'],
  [/^CWE-(1104|937|1035|1395)$/, 'TP'],
];

/**
 * Suggests the checklist area for an issue: Trivy findings go to third-party components, others
 * by CWE, then by keywords; the fallback is Vulnerability Scanning. Only areas the audit has are
 * returned; the first available area is the last resort.
 */
export function suggestAreaForScannerIssue(
  issue: ScannerIssue,
  availableAreaKeys: readonly string[],
): string | null {
  const available = new Set(availableAreaKeys);
  const candidates: string[] = [];
  if (issue.scanner === 'trivy') {
    candidates.push('TP');
  }
  for (const cwe of issue.cwe) {
    const hit = CWE_AREA.find(([pattern]) => pattern.test(cwe));
    if (hit) {
      candidates.push(hit[1]);
    }
  }
  const text = `${issue.title} ${issue.ruleId}`.toLowerCase();
  if (/header|hsts|tls|ssl|https|csp|cookie.*secure|clickjack/.test(text)) {
    candidates.push('SC');
  }
  if (/cookie|session/.test(text)) {
    candidates.push('SM');
  }
  if (/disclos|leak|error|stack trace|debug|exposed|\.git|\.env|backup file/.test(text)) {
    candidates.push('EH');
  }
  if (/xss|inject|sqli|traversal|ssrf|xxe|rce|redirect/.test(text)) {
    candidates.push('IV');
  }
  if (/outdated|vulnerable (js|library|component)|cve-/.test(text)) {
    candidates.push('TP');
  }
  candidates.push('VS');
  return candidates.find((c) => available.has(c)) ?? availableAreaKeys[0] ?? null;
}

export interface ScannerFindingDraft {
  readonly fingerprint: string;
  readonly title: string;
  readonly description: string;
  readonly affectedAsset: string | null;
  readonly areaKey: string;
  readonly likelihood: number;
  readonly impact: number;
  readonly riskLevel: RiskLevel;
  readonly remediation: string | null;
  readonly references: readonly string[];
}

/** Builds the draft finding for one issue. Informational issues have no draft (returns null). */
export function buildScannerFindingDraft(
  issue: ScannerIssue,
  areaKey: string,
): ScannerFindingDraft | null {
  if (issue.severity === 'info') {
    return null;
  }
  const level = SEVERITY_TO_RISK[issue.severity];
  const { likelihood, impact } = severityToLikelihoodImpact(level);
  const listed = issue.instances.slice(0, SCANNER_IMPORT_LIMITS.maxInstancesListed);
  const more = issue.instances.length - listed.length;
  const ids = [...issue.cve, ...issue.cwe];
  const parts = [
    issue.description || issue.title,
    `Seen on ${issue.instances.length} ${issue.instances.length === 1 ? 'location' : 'locations'}:\n${listed
      .map((i) => `- ${i}`)
      .join('\n')}${more > 0 ? `\n- and ${more} more` : ''}`,
    `Imported from ${SCANNER_LABELS[issue.scanner]} (${issue.ruleId}${ids.length > 0 ? `, ${ids.join(', ')}` : ''}). Verify it manually before sharing.`,
  ];
  return {
    fingerprint: issue.fingerprint.slice(0, 200),
    title: clip(issue.title, 300),
    description: clip(parts.join('\n\n'), MAX_LONG_TEXT_LENGTH),
    affectedAsset: listed[0] ? clip(listed[0], MAX_SINGLE_LINE_TEXT_LENGTH) : null,
    areaKey,
    likelihood,
    impact,
    riskLevel: level,
    remediation: issue.remediation ? clip(issue.remediation, MAX_LONG_TEXT_LENGTH) : null,
    references: issue.references
      .filter((r) => r.length <= MAX_SINGLE_LINE_TEXT_LENGTH)
      .slice(0, Math.min(20, MAX_LIST_ITEMS)),
  };
}

export type ScannerImportSkipReason = 'informational' | 'already_imported' | 'same_title' | 'limit';

export interface ScannerImportPlanEntry {
  readonly issue: ScannerIssue;
  readonly draft: ScannerFindingDraft | null;
  readonly skip: ScannerImportSkipReason | null;
  /** Code of the existing finding this duplicates, when skipped as a duplicate. */
  readonly duplicateOf: string | null;
}

function normalizeTitle(title: string): string {
  return title.toLowerCase().replace(/\s+/g, ' ').trim();
}

/**
 * De-duplicates parsed issues against the audit's findings: a finding with the same scanner
 * fingerprint, or the same title, means the issue is not imported again.
 */
export function planScannerImport(options: {
  readonly issues: readonly ScannerIssue[];
  readonly existingFindings: readonly {
    readonly code: string;
    readonly title: string;
    readonly scannerFingerprint: string | null;
  }[];
  readonly availableAreaKeys: readonly string[];
  readonly includeInformational?: boolean;
}): ScannerImportPlanEntry[] {
  const byFingerprint = new Map<string, string>();
  const byTitle = new Map<string, string>();
  for (const f of options.existingFindings) {
    if (f.scannerFingerprint) {
      byFingerprint.set(f.scannerFingerprint, f.code);
    }
    byTitle.set(normalizeTitle(f.title), f.code);
  }
  let created = 0;
  return options.issues.map((issue): ScannerImportPlanEntry => {
    const duplicateCode = byFingerprint.get(issue.fingerprint.slice(0, 200));
    if (duplicateCode) {
      return { issue, draft: null, skip: 'already_imported', duplicateOf: duplicateCode };
    }
    const titleCode = byTitle.get(normalizeTitle(clip(issue.title, 300)));
    if (titleCode) {
      return { issue, draft: null, skip: 'same_title', duplicateOf: titleCode };
    }
    const effective: ScannerIssue =
      issue.severity === 'info' && options.includeInformational
        ? { ...issue, severity: 'low' }
        : issue;
    const area = suggestAreaForScannerIssue(effective, options.availableAreaKeys);
    const draft = area ? buildScannerFindingDraft(effective, area) : null;
    if (!draft) {
      return { issue, draft: null, skip: 'informational', duplicateOf: null };
    }
    if (created >= SCANNER_IMPORT_LIMITS.maxIssues) {
      return { issue, draft: null, skip: 'limit', duplicateOf: null };
    }
    created += 1;
    return { issue, draft, skip: null, duplicateOf: null };
  });
}

export const ScannerImportInputSchema = z.strictObject({
  fileName: z.string().trim().min(1).max(200),
  content: z.string().min(1).max(SCANNER_IMPORT_LIMITS.maxContentLength),
  /** Leave out to detect the format from the file. */
  format: ScannerFormatSchema.optional(),
  /** Preview only: parse and de-duplicate without creating findings. */
  dryRun: z.boolean().default(false),
  /** Import informational alerts as Low findings instead of skipping them. */
  includeInformational: z.boolean().default(false),
  /** Keep only these fingerprints from the preview. Leave out to import every new issue. */
  fingerprints: z.array(z.string().min(1).max(200)).max(1000).optional(),
});
export type ScannerImportInput = z.infer<typeof ScannerImportInputSchema>;
export type ScannerImportRequestInput = z.input<typeof ScannerImportInputSchema>;
