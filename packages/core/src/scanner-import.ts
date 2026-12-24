/**
 * Scanner import (FR-81, PLAN 8.2): parses OWASP ZAP (JSON and XML reports), nuclei (JSONL) and
 * Trivy (JSON) output, and naabu's open ports (JSONL), into normalised issues, merges repeats, and turns them into draft findings.
 * Pure functions only; the web server stores the file and creates the findings.
 */
import { z } from 'zod';

import { HttpMethodSchema, type RiskLevel } from './enums.js';
import { NOTABLE_PORTS, readOpenPort } from './port-scan.js';
import { severityToLikelihoodImpact } from './risk.js';
import {
  CweIdSchema,
  FindingLocationSchema,
  MAX_FINDING_LOCATIONS,
  MAX_LIST_ITEMS,
  MAX_LONG_TEXT_LENGTH,
  MAX_SINGLE_LINE_TEXT_LENGTH,
  type FindingLocation,
} from './schemas.js';

export const SCANNER_IMPORT_LIMITS = Object.freeze({
  /** Largest file accepted, in characters (about 5 MB of text). */
  maxContentLength: 5_000_000,
  /** Draft findings created from one file. */
  maxIssues: 300,
  /** Affected URLs or packages listed in one finding's description. */
  maxInstancesListed: 25,
});

export const ScannerFormatSchema = z.enum([
  'zap_json',
  'zap_xml',
  'nuclei_jsonl',
  'trivy_json',
  'naabu_jsonl',
]);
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

export type ScannerName = 'zap' | 'nuclei' | 'trivy' | 'naabu';

export const SCANNER_LABELS: Readonly<Record<ScannerName, string>> = {
  zap: 'OWASP ZAP',
  nuclei: 'nuclei',
  trivy: 'Trivy',
  naabu: 'naabu',
};

export interface ScannerInstance {
  readonly uri: string;
  readonly method?: string;
  readonly param?: string;
}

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
  /** Per-instance URL, HTTP method and parameter details when the scanner reports them (ZAP). */
  readonly instanceDetails?: readonly ScannerInstance[];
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

/** Anything that is not an object reads as an empty one, so a stray `null` never stops an import. */
function asRecord(value: unknown): Record<string, unknown> {
  return typeof value === 'object' && value !== null ? (value as Record<string, unknown>) : {};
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
  const firstLine = head.split('\n', 1)[0]!;
  if (/^\{.*"port"\s*:\s*\d+/.test(firstLine) && !firstLine.includes('"template-id"')) {
    return 'naabu_jsonl';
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
  readonly instances: readonly ScannerInstance[];
  readonly siteName: string;
}

function uniqueScannerInstances(values: Iterable<ScannerInstance>): ScannerInstance[] {
  const seen = new Set<string>();
  const out: ScannerInstance[] = [];
  for (const value of values) {
    const uri = value.uri.trim();
    if (!uri) {
      continue;
    }
    const method = value.method?.trim();
    const param = value.param?.trim();
    const key = `${uri}\0${method ?? ''}\0${param ?? ''}`;
    if (!seen.has(key)) {
      seen.add(key);
      out.push({
        uri,
        ...(method ? { method } : {}),
        ...(param ? { param } : {}),
      });
    }
  }
  return out;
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
  const rawUris = alert.instances.map((i) => i.uri);
  return {
    fingerprint: `zap:${ruleId}`,
    scanner: 'zap',
    ruleId,
    title: htmlToPlainText(alert.name),
    severity: ZAP_RISK[alert.riskcode] ?? 'info',
    description: htmlToPlainText(alert.desc),
    remediation: htmlToPlainText(alert.solution) || null,
    references: unique(extractUrls(decodeXmlEntities(alert.reference))),
    instances: unique(rawUris.length > 0 ? rawUris : [alert.siteName]),
    instanceDetails: uniqueScannerInstances(
      alert.instances.length > 0 ? alert.instances : [{ uri: alert.siteName }],
    ),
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
    const s = asRecord(site);
    for (const raw of asArray(s['alerts'])) {
      const a = asRecord(raw);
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
        instances: asArray(a['instances']).map((item) => {
          const inst = item as { uri?: unknown; method?: unknown; param?: unknown };
          const method = asString(inst?.method).trim();
          const param = asString(inst?.param).trim();
          return {
            uri: asString(inst?.uri),
            ...(method ? { method } : {}),
            ...(param ? { param } : {}),
          };
        }),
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
        instances: xmlBlocks(alert, 'instance').map((block) => {
          const method = xmlText(block, 'method').trim();
          const param = xmlText(block, 'param').trim();
          return {
            uri: xmlText(block, 'uri'),
            ...(method ? { method } : {}),
            ...(param ? { param } : {}),
          };
        }),
        siteName,
      });
      if (issue) {
        issues.push(issue);
      }
    }
  }
  return issues;
}

// ---------------------------------------------------------------- naabu

/** One issue per server and port. Ports that are normal for a website are informational. */
export function parseNaabuJsonl(content: string): ScannerIssue[] {
  const lines = content.split(/\r?\n/).filter((l) => l.trim().length > 0);
  const issues = lines.flatMap((line, index): ScannerIssue[] => {
    let record: unknown;
    try {
      record = JSON.parse(line);
    } catch {
      throw new ScannerParseError(`Line ${index + 1} of the naabu file is not valid JSON.`);
    }
    const open = readOpenPort(asRecord(record));
    if (!open) {
      return [];
    }
    const host = open.hosts[0]!;
    const notable = NOTABLE_PORTS.get(open.port);
    return [
      {
        fingerprint: `naabu:${host}:${open.port}`,
        scanner: 'naabu',
        ruleId: `port ${open.port}`,
        title: `Port ${open.port}${notable ? ` (${notable.service})` : ''} is open to the internet on ${host}`,
        severity: notable?.severity ?? 'info',
        description: [
          `The server accepts connections on TCP port ${open.port}.`,
          notable ? `This port is normally used for ${notable.use}.` : '',
          'The scan only connected to the port. It did not confirm which service answers.',
        ]
          .filter(Boolean)
          .join(' '),
        remediation: notable
          ? 'Close the port in the firewall, or allow only the addresses that need it. If the service must be reachable from the internet, require strong authentication and encryption.'
          : null,
        references: [],
        instances: open.hosts.map((name) => `${name}:${open.port}`),
        cwe: [],
        cve: [],
      },
    ];
  });
  if (lines.length > 0 && issues.length === 0) {
    throw new ScannerParseError('No open ports were found in the naabu file.');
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
    const r = asRecord(raw);
    const info = asRecord(r['info']);
    const templateId = asString(r['template-id']) || asString(r['templateID']);
    const name = asString(info['name']);
    if (!templateId || !name) {
      continue;
    }
    const classification = asRecord(info['classification']);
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
    const res = asRecord(result);
    for (const raw of asArray(res['Vulnerabilities'])) {
      const v = asRecord(raw);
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
        instances: unique([`${pkg}@${installed || '?'} (${asString(res['Target']) || 'target'})`]),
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
    const hasInstanceDetails =
      existing.instanceDetails !== undefined || issue.instanceDetails !== undefined;
    const mergedInstanceDetails = hasInstanceDetails
      ? uniqueScannerInstances([
          ...(existing.instanceDetails ?? existing.instances.map((uri) => ({ uri }))),
          ...(issue.instanceDetails ?? issue.instances.map((uri) => ({ uri }))),
        ])
      : undefined;
    merged.set(issue.fingerprint, {
      ...existing,
      severity:
        SEVERITY_RANK[issue.severity] > SEVERITY_RANK[existing.severity]
          ? issue.severity
          : existing.severity,
      instances: unique([...existing.instances, ...issue.instances]),
      ...(mergedInstanceDetails !== undefined ? { instanceDetails: mergedInstanceDetails } : {}),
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

/**
 * Cleans the text fields before issues are merged, so de-duplication, the preview and the saved
 * finding all see the same values. URLs stay as reported: `buildAffectedLocations` skips a URL with
 * characters that cannot be stored instead of saving a different one.
 */
function toStorableIssue(issue: ScannerIssue): ScannerIssue {
  return {
    ...issue,
    fingerprint: toStorableText(issue.fingerprint),
    ruleId: toStorableText(issue.ruleId),
    title: toStorableText(issue.title),
    description: toStorableText(issue.description),
    remediation: issue.remediation === null ? null : toStorableText(issue.remediation),
    references: issue.references.map(toStorableText),
    cwe: issue.cwe.map(toStorableText),
    cve: issue.cve.map(toStorableText),
  };
}

export function parseScannerOutput(format: ScannerFormat, content: string): ScannerIssue[] {
  if (content.length > SCANNER_IMPORT_LIMITS.maxContentLength) {
    throw new ScannerParseError('The file is larger than 5 MB.');
  }
  switch (format) {
    case 'zap_json':
      return mergeScannerIssues(parseZapJson(content).map(toStorableIssue));
    case 'zap_xml':
      return mergeScannerIssues(parseZapXml(content).map(toStorableIssue));
    case 'nuclei_jsonl':
      return mergeScannerIssues(parseNucleiJsonl(content).map(toStorableIssue));
    case 'trivy_json':
      return mergeScannerIssues(parseTrivyJson(content).map(toStorableIssue));
    case 'naabu_jsonl':
      return mergeScannerIssues(parseNaabuJsonl(content).map(toStorableIssue));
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

function buildCweAreaMap(
  groups: readonly (readonly [readonly number[], string])[],
): ReadonlyMap<string, string> {
  return new Map(groups.flatMap(([ids, area]) => ids.map((id) => [`CWE-${id}`, area] as const)));
}

const WEB_CWE_GROUPS: readonly (readonly [readonly number[], string])[] = [
  [[79, 80, 89, 77, 78, 91, 94, 611, 643, 917, 918, 20, 113, 116, 943, 1336], 'IV'],
  [[352, 384, 613, 614, 1004, 1275], 'SM'],
  [[287, 306, 307, 521, 522, 798, 284, 285, 639, 862, 863, 640], 'AC'],
  [[319, 311, 326, 327, 295, 523, 693, 1021, 829, 16], 'SC'],
  [[200, 209, 497, 538, 548, 532, 215, 540], 'EH'],
  [[1104, 937, 1035, 1395], 'TP'],
];

const WSTG_CWE_GROUPS: readonly (readonly [readonly number[], string])[] = [
  [[20, 77, 78, 79, 80, 89, 91, 94, 113, 116, 611, 643, 917, 918, 943, 1336], 'WSTG-INPV'],
  [[352, 384, 613, 614, 1004, 1275], 'WSTG-SESS'],
  [[287, 306, 307, 521, 522, 640, 798], 'WSTG-ATHN'],
  [[22, 284, 285, 639, 862, 863], 'WSTG-ATHZ'],
  [[295, 311, 319, 326, 327, 523], 'WSTG-CRYP'],
  [[601, 942, 1021], 'WSTG-CLNT'],
  [[209, 215], 'WSTG-ERRH'],
  [[200, 497, 540], 'WSTG-INFO'],
  [[16, 532, 538, 548, 693, 829, 937, 1035, 1104, 1395], 'WSTG-CONF'],
];

const WEB_CWE_AREA = buildCweAreaMap(WEB_CWE_GROUPS);
const WSTG_CWE_AREA = buildCweAreaMap(WSTG_CWE_GROUPS);

type AreaSuggestionRule =
  | { readonly kind: 'scanner'; readonly scanner: ScannerName; readonly area: string }
  | { readonly kind: 'cwe'; readonly table: ReadonlyMap<string, string> }
  | { readonly kind: 'text'; readonly pattern: RegExp; readonly area: string }
  | { readonly kind: 'fallback'; readonly area: string };

const WEB_AREA_RULES: readonly AreaSuggestionRule[] = [
  { kind: 'scanner', scanner: 'trivy', area: 'TP' },
  { kind: 'cwe', table: WEB_CWE_AREA },
  { kind: 'text', pattern: /header|hsts|tls|ssl|https|csp|cookie.*secure|clickjack/, area: 'SC' },
  { kind: 'text', pattern: /cookie|session/, area: 'SM' },
  {
    kind: 'text',
    pattern: /disclos|leak|error|stack trace|debug|exposed|\.git|\.env|backup file/,
    area: 'EH',
  },
  { kind: 'text', pattern: /xss|inject|sqli|traversal|ssrf|xxe|rce|redirect/, area: 'IV' },
  { kind: 'text', pattern: /outdated|vulnerable (js|library|component)|cve-/, area: 'TP' },
  { kind: 'fallback', area: 'VS' },
];

const WSTG_AREA_RULES: readonly AreaSuggestionRule[] = [
  { kind: 'scanner', scanner: 'trivy', area: 'WSTG-CONF' },
  {
    kind: 'text',
    pattern: /strict-transport|\bhsts\b|\.git|git config|\.env|backup file/,
    area: 'WSTG-CONF',
  },
  { kind: 'cwe', table: WSTG_CWE_AREA },
  { kind: 'text', pattern: /clickjack|redirect|\bcors\b/, area: 'WSTG-CLNT' },
  { kind: 'text', pattern: /cookie|session|csrf/, area: 'WSTG-SESS' },
  { kind: 'text', pattern: /\btls\b|\bssl\b|certificate|cipher/, area: 'WSTG-CRYP' },
  {
    kind: 'text',
    pattern: /\bxss\b|cross[\s-]+site[\s-]+scripting|inject|\bsqli\b|\bssrf\b|\bxxe\b|\brce\b/,
    area: 'WSTG-INPV',
  },
  { kind: 'text', pattern: /traversal/, area: 'WSTG-ATHZ' },
  { kind: 'text', pattern: /stack trace|error message|debug/, area: 'WSTG-ERRH' },
  { kind: 'fallback', area: 'WSTG-CONF' },
];

const AREA_SUGGESTION_RULES: readonly AreaSuggestionRule[] = [
  ...WEB_AREA_RULES,
  ...WSTG_AREA_RULES,
];

/** Every OWASP WSTG 4.2 area key referenced by the scanner area suggestion rules. */
export const WSTG_SCANNER_AREA_KEYS: readonly string[] = Object.freeze([
  ...new Set(
    WSTG_AREA_RULES.flatMap((rule) =>
      rule.kind === 'cwe' ? [...rule.table.values()] : [rule.area],
    ),
  ),
]);

function evaluateAreaRule(
  rule: AreaSuggestionRule,
  issue: ScannerIssue,
  text: string,
): readonly string[] {
  switch (rule.kind) {
    case 'scanner':
      return issue.scanner === rule.scanner ? [rule.area] : [];
    case 'cwe':
      return issue.cwe.flatMap((raw) => {
        const area = rule.table.get(raw.trim().toUpperCase());
        return area ? [area] : [];
      });
    case 'text':
      return rule.pattern.test(text) ? [rule.area] : [];
    case 'fallback':
      return [rule.area];
  }
}

/**
 * Suggests the checklist area for an issue using declarative rule tables: `web-app-security-audit`
 * areas are tried first (ending with `VS`), followed by OWASP WSTG 4.2 areas (ending with
 * `WSTG-CONF`). Only areas the audit has are returned; the first available area is the last resort.
 */
export function suggestAreaForScannerIssue(
  issue: ScannerIssue,
  availableAreaKeys: readonly string[],
): string | null {
  const available = new Set(availableAreaKeys);
  const text = `${issue.title} ${issue.ruleId}`.toLowerCase();
  for (const rule of AREA_SUGGESTION_RULES) {
    for (const area of evaluateAreaRule(rule, issue, text)) {
      if (available.has(area)) {
        return area;
      }
    }
  }
  return availableAreaKeys[0] ?? null;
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
  readonly cweId?: string;
  readonly affectedLocations: readonly FindingLocation[];
  readonly remediation: string | null;
  readonly references: readonly string[];
}

function extractFirstValidCweId(cweList: readonly string[]): string | undefined {
  for (const raw of cweList) {
    const parsed = CweIdSchema.safeParse(raw.trim().toUpperCase());
    if (parsed.success) {
      return parsed.data;
    }
  }
  return undefined;
}

/** Postgres JSON columns reject NUL and unpaired surrogates. */
function isStorableText(value: string): boolean {
  return !value.includes('\0') && !/\p{Surrogate}/u.test(value);
}

/** Replaces characters Postgres cannot store, so one bad character never stops an import. */
function toStorableText(value: string): string {
  return value.replace(/\0|\p{Surrogate}/gu, '\uFFFD');
}

function toValidFindingLocation(raw: ScannerInstance): FindingLocation | null {
  const url = raw.uri.trim();
  if (!/^https?:\/\/[^/\s?#][^\r\n]*$/i.test(url) || !isStorableText(url)) {
    return null;
  }

  const rawMethod = raw.method?.trim().toUpperCase();
  const parsedMethod =
    rawMethod && rawMethod.length > 0 ? HttpMethodSchema.safeParse(rawMethod) : null;

  const rawParam = raw.param?.trim();
  const parsedParam =
    rawParam && rawParam.length > 0 && isStorableText(rawParam)
      ? FindingLocationSchema.shape.parameter.safeParse(rawParam)
      : null;

  const candidate = {
    url,
    ...(parsedMethod?.success ? { method: parsedMethod.data } : {}),
    ...(parsedParam?.success && parsedParam.data !== undefined
      ? { parameter: parsedParam.data }
      : {}),
  };
  const parsedLocation = FindingLocationSchema.safeParse(candidate);
  return parsedLocation.success ? parsedLocation.data : null;
}

function buildAffectedLocations(issue: ScannerIssue): FindingLocation[] {
  const rawInstances: readonly ScannerInstance[] =
    issue.instanceDetails ?? issue.instances.map((uri) => ({ uri }));
  const seen = new Set<string>();
  const locations: FindingLocation[] = [];
  for (const raw of rawInstances) {
    if (locations.length >= MAX_FINDING_LOCATIONS) {
      break;
    }
    const loc = toValidFindingLocation(raw);
    if (!loc) {
      continue;
    }
    const dedupKey = `${loc.method ?? ''}\0${loc.url}\0${loc.parameter ?? ''}`;
    if (seen.has(dedupKey)) {
      continue;
    }
    seen.add(dedupKey);
    locations.push(loc);
  }
  return locations;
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
  const listed = issue.instances
    .slice(0, SCANNER_IMPORT_LIMITS.maxInstancesListed)
    .map(toStorableText);
  const more = issue.instances.length - listed.length;
  const ids = [...issue.cve, ...issue.cwe];
  const parts = [
    issue.description || issue.title,
    `Seen on ${issue.instances.length} ${issue.instances.length === 1 ? 'location' : 'locations'}:\n${listed
      .map((i) => `- ${i}`)
      .join('\n')}${more > 0 ? `\n- and ${more} more` : ''}`,
    `Imported from ${SCANNER_LABELS[issue.scanner]} (${issue.ruleId}${ids.length > 0 ? `, ${ids.join(', ')}` : ''}). Verify it manually before sharing.`,
  ];
  const cweId = extractFirstValidCweId(issue.cwe);
  return {
    fingerprint: issue.fingerprint.slice(0, 200),
    title: clip(issue.title, 300),
    description: clip(parts.join('\n\n'), MAX_LONG_TEXT_LENGTH),
    affectedAsset: listed[0] ? clip(listed[0], MAX_SINGLE_LINE_TEXT_LENGTH) : null,
    areaKey,
    likelihood,
    impact,
    riskLevel: level,
    ...(cweId !== undefined ? { cweId } : {}),
    affectedLocations: buildAffectedLocations(issue),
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
