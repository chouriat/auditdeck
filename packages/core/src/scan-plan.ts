/**
 * Decides whether an automated scan may run, and what it may reach (FR-121 / SCANNING-SPEC 11.2).
 *
 * `planScan` is pure and is called by the web app when a person starts a scan, by the web app again
 * at every heartbeat, and by the scan server before it sends anything. Every rule fails closed: a
 * value that cannot be read is a blocker, never a pass.
 */
import { z } from 'zod';

import {
  ScanKindSchema,
  TargetTypeSchema,
  type AuditStatus,
  type ScanKind,
  type TargetType,
} from './enums.js';
import {
  isHostInScope,
  normalizeHostname,
  parseIpv4,
  parseScopeHostPattern,
  parseWindowBoundary,
} from './passive-checks.js';
import { AutomatedScanningSchema, evaluateScanHours, type AutomatedScanning } from './scan.js';

export const SCAN_LIMITS = Object.freeze({
  maxDurationMs: 4 * 60 * 60 * 1000,
  maxHostsPerRun: 5,
  maxQueuedPerOrg: 5,
  /** The scan server sends a heartbeat this often. */
  heartbeatIntervalMs: 10_000,
  /** The scan server stops itself without a good heartbeat for this long. */
  workerGivesUpAfterMs: 60_000,
  /** Later than `workerGivesUpAfterMs`, so a new scan can never overlap an old one. */
  serverGivesUpAfterMs: 90_000,
  queueTimeoutMs: 60 * 60 * 1000,
  /** Largest scanner output accepted, in characters. */
  maxOutputLength: 5_000_000,
  /** Largest result request accepted, in bytes. JSON escaping makes it larger than the output. */
  maxResultBytes: 9_000_000,
});

/** What one run does. `SIGNED_IN` is an option of a website run, not a run of its own. */
export const ScanRunKindSchema = ScanKindSchema.exclude(['SIGNED_IN']);
export type ScanRunKind = z.infer<typeof ScanRunKindSchema>;
export const ScanRunKindValues = ScanRunKindSchema.options;

export const ScanRunStatusValues = ['QUEUED', 'RUNNING', 'COMPLETED', 'STOPPED', 'FAILED'] as const;
export const ScanRunStatusSchema = z.enum(ScanRunStatusValues);
export type ScanRunStatus = z.infer<typeof ScanRunStatusSchema>;

export function isScanRunActive(status: ScanRunStatus): boolean {
  return status === 'QUEUED' || status === 'RUNNING';
}

export function isWebsiteScanKind(kind: ScanKind): kind is 'WEBSITE_PASSIVE' | 'WEBSITE_ACTIVE' {
  return kind === 'WEBSITE_PASSIVE' || kind === 'WEBSITE_ACTIVE';
}

// ---------------------------------------------------------------- end reasons

export const ScanEndReasonValues = [
  'finished',
  'time_limit',
  'window_closed',
  'stopped_by_person',
  'terms_changed',
  'target_unhealthy',
  'address_refused',
  'worker_lost',
  'not_started_in_time',
  'result_too_large',
  'scanner_error',
  'signed_out',
] as const;
export const ScanEndReasonSchema = z.enum(ScanEndReasonValues);
export type ScanEndReason = z.infer<typeof ScanEndReasonSchema>;

export interface ScanEndReasonMeta {
  readonly status: Exclude<ScanRunStatus, 'QUEUED' | 'RUNNING'>;
  /** Whether results collected before the end are stored. */
  readonly keepsResults: boolean;
  readonly partial: boolean;
  readonly message: string;
}

export const SCAN_END_REASON_META: Readonly<Record<ScanEndReason, ScanEndReasonMeta>> =
  Object.freeze({
    finished: {
      status: 'COMPLETED',
      keepsResults: true,
      partial: false,
      message: 'The scan finished.',
    },
    time_limit: {
      status: 'COMPLETED',
      keepsResults: true,
      partial: true,
      message: 'The scan reached its time limit. The results cover only part of the site.',
    },
    window_closed: {
      status: 'COMPLETED',
      keepsResults: true,
      partial: true,
      message:
        'The agreed testing time ended during the scan. The results cover only part of the site.',
    },
    stopped_by_person: {
      status: 'STOPPED',
      keepsResults: false,
      partial: false,
      message: 'A person stopped the scan. Its results were discarded.',
    },
    terms_changed: {
      status: 'STOPPED',
      keepsResults: false,
      partial: false,
      message:
        'The signed terms, the scope or the audit changed, so the scan stopped. Its results were discarded.',
    },
    target_unhealthy: {
      status: 'STOPPED',
      keepsResults: true,
      partial: true,
      message: 'The site stopped answering, so the scan stopped. Check the site with the client.',
    },
    address_refused: {
      status: 'FAILED',
      keepsResults: false,
      partial: false,
      message:
        'The scan did not start. A host has no public IPv4 address, or one of its addresses is private or reserved.',
    },
    worker_lost: {
      status: 'FAILED',
      keepsResults: false,
      partial: false,
      message: 'The scan server stopped responding. Start the scan again.',
    },
    not_started_in_time: {
      status: 'FAILED',
      keepsResults: false,
      partial: false,
      message: 'The scan server did not pick up the scan within an hour. Check that it is running.',
    },
    result_too_large: {
      status: 'FAILED',
      keepsResults: false,
      partial: false,
      message: 'The results are too large to store. Scan one target at a time.',
    },
    scanner_error: {
      status: 'FAILED',
      keepsResults: false,
      partial: false,
      message: 'The scanner stopped with an error. Start the scan again.',
    },
    signed_out: {
      status: 'STOPPED',
      keepsResults: true,
      partial: true,
      message:
        'The test account was signed out, so the scan stopped. The results cover only part of the site.',
    },
  } satisfies Record<ScanEndReason, ScanEndReasonMeta>);

/**
 * The plain end message. A run that ended before it started never sent anything, and a run that was
 * cut short does not always have results to keep.
 */
export function scanEndMessage(
  reason: ScanEndReason,
  started: boolean,
  hasResults: boolean = true,
): string {
  if (started && !hasResults) {
    switch (reason) {
      case 'time_limit':
        return 'The scan reached its time limit before it had results to keep.';
      case 'window_closed':
        return 'The agreed testing time ended before the scan had results to keep.';
      case 'signed_out':
        return 'The page did not show that the test account is signed in, so the scan stopped. There are no results to keep. Check the page and the text, and sign in again.';
      default:
        break;
    }
  }
  if (!started) {
    switch (reason) {
      case 'stopped_by_person':
        return 'A person cancelled the scan before it started.';
      case 'window_closed':
        return 'The agreed testing time ended before the scan could start.';
      case 'terms_changed':
        return 'The signed terms, the scope or the audit changed before the scan started.';
      default:
        break;
    }
  }
  return SCAN_END_REASON_META[reason].message;
}

// ---------------------------------------------------------------- strict scope

const DEFAULT_SCAN_PORTS: readonly number[] = [80, 443];

type ScanScopeLine =
  | { readonly kind: 'unreadable' }
  | {
      readonly kind: 'host';
      readonly host: string;
      readonly wildcard: boolean;
      readonly port: number | null;
      readonly hasPath: boolean;
    };

/** Reads one scope line, keeping the port and path that `parseScopeHostPattern` drops. */
function parseScanScopeLine(entry: string): ScanScopeLine {
  const pattern = parseScopeHostPattern(entry);
  if (!pattern) {
    return { kind: 'unreadable' };
  }
  const withoutScheme = entry
    .trim()
    .toLowerCase()
    .replace(/^[a-z][a-z0-9+.-]*:\/\//, '');
  const authorityEnd = withoutScheme.search(/[/?#]/);
  const authority = authorityEnd === -1 ? withoutScheme : withoutScheme.slice(0, authorityEnd);
  const rest = authorityEnd === -1 ? '' : withoutScheme.slice(authorityEnd);
  const portText = /:(\d{1,5})$/.exec(authority)?.[1];
  const port = portText === undefined ? null : Number(portText);
  if (port !== null && (port < 1 || port > 65_535)) {
    return { kind: 'unreadable' };
  }
  return {
    kind: 'host',
    host: pattern.host,
    wildcard: pattern.wildcard,
    port,
    hasPath: rest !== '' && rest !== '/',
  };
}

/** False for a scope line such as "payment system", which only a person can judge. */
export function isReadableScopeLine(line: string): boolean {
  return parseScanScopeLine(line).kind === 'host';
}

interface TargetAddress {
  readonly host: string;
  readonly port: number;
  readonly url: string;
}

/** Reads a target URL or bare domain. Returns null for anything a scan cannot use. */
function parseTargetAddress(raw: string): TargetAddress | null {
  const text = raw.trim();
  const match = /^(?:(https?):\/\/)?([^/?#\s@\\]+)([/?#][^\s]*)?$/i.exec(text);
  if (!match) {
    return null;
  }
  const scheme = (match[1] ?? 'https').toLowerCase();
  const authority = match[2]!;
  const portText = /:(\d{1,5})$/.exec(authority)?.[1];
  const host = normalizeHostname(authority.replace(/:\d{1,5}$/, ''));
  const port = portText === undefined ? (scheme === 'https' ? 443 : 80) : Number(portText);
  if (!host || port < 1 || port > 65_535) {
    return null;
  }
  const isDefaultPort = port === (scheme === 'https' ? 443 : 80);
  const path = (match[3] ?? '/').replace(/#.*$/, '') || '/';
  return {
    host,
    port,
    url: `${scheme}://${host}${isDefaultPort ? '' : `:${port}`}${path.startsWith('/') ? path : `/${path}`}`,
  };
}

export const ScanPlanHostSchema = z.strictObject({
  host: z
    .string()
    .max(253)
    .refine((host) => normalizeHostname(host) === host, 'Not a host name'),
  ports: z.array(z.number().int().min(1).max(65_535)).min(1).max(100),
  /** Start addresses, each on one of `ports`. */
  urls: z.array(z.string().max(2048)).max(100),
  /** False when a scope line limits the host to named ports, so its other ports stay untouched. */
  allPortsInScope: z.boolean(),
});
export type ScanPlanHost = z.infer<typeof ScanPlanHostSchema>;

export type ScanHostRefusalReason =
  'not_in_scope' | 'out_of_scope' | 'path_only' | 'port_not_in_scope' | 'host_limit';

export interface ScanHostRefusal {
  readonly host: string;
  readonly reason: ScanHostRefusalReason;
  readonly message: string;
}

export interface ScanScopeResolution {
  readonly hosts: readonly ScanPlanHost[];
  readonly refused: readonly ScanHostRefusal[];
  /** Scope lines code cannot read. A person must confirm that the scan does not touch them. */
  readonly unreadableLines: readonly string[];
}

export interface ScanScopeInput {
  readonly inScope: readonly string[];
  readonly outOfScope?: readonly string[] | undefined;
  readonly windowStart?: string | undefined;
  readonly windowEnd?: string | undefined;
}

/**
 * Reads the scope strictly for a scan (`isHostInScope` ignores ports, paths and unreadable lines,
 * which is right for a handful of passive requests but not for thousands).
 */
export function resolveScanScope(
  scope: ScanScopeInput,
  targetUrls: readonly string[],
): ScanScopeResolution {
  const inScopeLines = scope.inScope.map((line) => ({ line, parsed: parseScanScopeLine(line) }));
  const outOfScope = scope.outOfScope ?? [];
  const unreadableLines = [
    ...inScopeLines.filter((l) => l.parsed.kind === 'unreadable').map((l) => l.line),
    ...outOfScope.filter((line) => parseScanScopeLine(line).kind === 'unreadable'),
  ]
    .map((line) => line.trim())
    .filter((line) => line.length > 0);

  const byHost = new Map<string, TargetAddress[]>();
  for (const raw of targetUrls) {
    const address = parseTargetAddress(raw);
    if (address) {
      byHost.set(address.host, [...(byHost.get(address.host) ?? []), address]);
    }
  }

  const hosts: ScanPlanHost[] = [];
  const refused: ScanHostRefusal[] = [];
  const refuse = (host: string, reason: ScanHostRefusalReason, message: string) =>
    refused.push({ host, reason, message });

  for (const [host, addresses] of byHost) {
    const matching = inScopeLines
      .map((l) => l.parsed)
      .filter((l) => l.kind === 'host')
      .filter((l) => (l.wildcard ? host.endsWith(`.${l.host}`) : host === l.host));
    if (matching.length === 0) {
      refuse(host, 'not_in_scope', `${host} is not in the signed scope.`);
      continue;
    }
    // Any out-of-scope line naming the host refuses the whole host, also with a port or path.
    if (!isHostInScope(host, scope)) {
      refuse(host, 'out_of_scope', `${host} is listed as out of scope.`);
      continue;
    }
    const wholeLines = matching.filter((l) => !l.hasPath);
    if (wholeLines.length === 0) {
      refuse(
        host,
        'path_only',
        `The scope covers only part of ${host}. Scans cannot be limited to a path, so test it by hand or widen the scope.`,
      );
      continue;
    }
    const allPortsInScope = wholeLines.every((l) => l.port === null);
    const ports = new Set<number>();
    for (const line of wholeLines) {
      if (line.port !== null) {
        ports.add(line.port);
      } else {
        DEFAULT_SCAN_PORTS.forEach((port) => ports.add(port));
        addresses.forEach((address) => ports.add(address.port));
      }
    }
    const urls = [...new Set(addresses.filter((a) => ports.has(a.port)).map((a) => a.url))];
    if (urls.length === 0) {
      refuse(
        host,
        'port_not_in_scope',
        `The scope of ${host} covers only port ${[...ports].join(', ')}, and the target has no address on it.`,
      );
      continue;
    }
    if (hosts.length >= SCAN_LIMITS.maxHostsPerRun) {
      refuse(host, 'host_limit', `One scan covers at most ${SCAN_LIMITS.maxHostsPerRun} hosts.`);
      continue;
    }
    hosts.push({ host, ports: [...ports].sort((a, b) => a - b), urls, allPortsInScope });
  }
  return { hosts, refused, unreadableLines: [...new Set(unreadableLines)] };
}

// ---------------------------------------------------------------- decision

export type ScanBlockerCode =
  | 'not_configured'
  | 'organization_not_allowed'
  | 'terms_not_required'
  | 'terms_not_signed'
  | 'audit_not_in_progress'
  | 'kind_not_permitted'
  | 'window_missing'
  | 'window_not_started'
  | 'window_ended'
  | 'outside_hours'
  | 'source_address_not_signed'
  | 'target_not_in_audit'
  | 'target_type'
  | 'target_not_in_scope';

/** Blockers that only mean "not at this time". Everything else is a change to the terms. */
export const SCAN_TIME_BLOCKERS: readonly ScanBlockerCode[] = Object.freeze([
  'window_not_started',
  'window_ended',
  'outside_hours',
]);

export interface ScanPlanInput {
  /** Set by the web app only. The scan server passes null: it holds no list of organizations. */
  readonly access: {
    readonly configured: boolean;
    readonly organizationAllowed: boolean;
  } | null;
  readonly signedTermsRequired: boolean;
  readonly termsSigned: boolean;
  readonly auditStatus: AuditStatus;
  readonly automatedScanning: AutomatedScanning | null | undefined;
  readonly scope: ScanScopeInput | null;
  readonly sourceIps: readonly string[];
  readonly scanSourceIp: string | undefined;
  /** Null when the target does not belong to the audit. */
  readonly target: { readonly type: TargetType; readonly urls: readonly string[] } | null;
  readonly kind: ScanRunKind;
  readonly signedIn?: boolean;
  /** Start of a run that is already going, so the time limit does not move. */
  readonly startedAt?: Date;
}

export type ScanPlan =
  | {
      readonly ready: true;
      readonly hosts: readonly ScanPlanHost[];
      readonly refused: readonly ScanHostRefusal[];
      readonly unreadableLines: readonly string[];
      readonly requestsPerSecond: number;
      readonly deadline: Date;
      /** Why the run ends at `deadline`. */
      readonly deadlineReason: 'time_limit' | 'window_closed';
    }
  | {
      readonly ready: false;
      readonly blocker: ScanBlockerCode;
      readonly message: string;
      readonly refused: readonly ScanHostRefusal[];
    };

/** True when `address` is listed, on its own or inside an IPv4 range such as `198.51.100.0/24`. */
export function isAddressInSourceIps(address: string, sourceIps: readonly string[]): boolean {
  const toNumber = (text: string) => {
    const octets = parseIpv4(text);
    return octets ? octets.reduce((sum, octet) => sum * 256 + octet, 0) : null;
  };
  const wanted = toNumber(address.trim());
  if (wanted === null) {
    return false;
  }
  return sourceIps.some((line) => {
    const [base = '', prefixText, ...rest] = line.trim().split('/');
    const start = toNumber(base);
    if (start === null || rest.length > 0) {
      return false;
    }
    if (prefixText === undefined) {
      return start === wanted;
    }
    if (!/^\d{1,2}$/.test(prefixText) || Number(prefixText) > 32) {
      return false;
    }
    const size = 2 ** (32 - Number(prefixText));
    return Math.floor(start / size) === Math.floor(wanted / size);
  });
}

export function planScan(input: ScanPlanInput, now: Date): ScanPlan {
  const blocked = (
    blocker: ScanBlockerCode,
    message: string,
    refused: readonly ScanHostRefusal[] = [],
  ): ScanPlan => ({ ready: false, blocker, message, refused });

  if (input.access !== null) {
    if (!input.access.configured) {
      return blocked('not_configured', 'Built-in scanning is not set up on this server.');
    }
    if (!input.access.organizationAllowed) {
      return blocked(
        'organization_not_allowed',
        'Built-in scanning is not switched on for your organization.',
      );
    }
  }
  if (!input.signedTermsRequired) {
    return blocked(
      'terms_not_required',
      'Scans run only on penetration tests with signed rules of engagement.',
    );
  }
  if (!input.termsSigned) {
    return blocked(
      'terms_not_signed',
      'The rules of engagement are not signed yet. Upload the signed document first.',
    );
  }
  if (input.auditStatus !== 'IN_PROGRESS') {
    return blocked('audit_not_in_progress', 'Scans run only while the audit is in progress.');
  }

  const scanning = AutomatedScanningSchema.safeParse(input.automatedScanning);
  const needed: ScanKind[] = input.signedIn ? [input.kind, 'SIGNED_IN'] : [input.kind];
  if (!scanning.success || !needed.every((kind) => scanning.data.kinds.includes(kind))) {
    return blocked(
      'kind_not_permitted',
      'The signed rules of engagement do not allow this kind of scan.',
    );
  }
  if (input.signedIn && !isWebsiteScanKind(input.kind)) {
    return blocked('kind_not_permitted', 'Only a website scan can run behind a login.');
  }

  const windowStart = input.scope?.windowStart;
  const windowEnd = input.scope?.windowEnd;
  const startMs = windowStart ? parseWindowBoundary(windowStart, 'start') : NaN;
  const endMs = windowEnd ? parseWindowBoundary(windowEnd, 'end') : NaN;
  const nowMs = now.getTime();
  if (!input.scope || !Number.isFinite(startMs) || !Number.isFinite(endMs)) {
    return blocked(
      'window_missing',
      'The scope needs a start date and an end date before a scan can run.',
    );
  }
  if (!(nowMs >= startMs)) {
    return blocked('window_not_started', 'The agreed testing dates have not started yet.');
  }
  if (!(nowMs < endMs)) {
    return blocked('window_ended', 'The agreed testing dates have ended.');
  }
  const hours = evaluateScanHours(scanning.data.hours, now);
  if (!hours.open) {
    return blocked('outside_hours', 'Scanning is closed at this hour under the signed terms.');
  }

  if (!input.scanSourceIp || !isAddressInSourceIps(input.scanSourceIp, input.sourceIps)) {
    return blocked(
      'source_address_not_signed',
      input.scanSourceIp
        ? `The scan server's address, ${input.scanSourceIp}, is not in the signed source addresses.`
        : "The scan server's address is not set on this server.",
    );
  }

  if (!input.target) {
    return blocked('target_not_in_audit', 'This target does not belong to the audit.');
  }
  if (input.target.type !== 'WEBSITE' && input.target.type !== 'WEB_API') {
    return blocked('target_type', 'Only website and web API targets can be scanned.');
  }
  const resolved = resolveScanScope(input.scope, input.target.urls);
  // A port scan covers ports nobody named, so a line that names a port does not allow it.
  const hosts =
    input.kind === 'OPEN_PORTS' ? resolved.hosts.filter((h) => h.allPortsInScope) : resolved.hosts;
  const refused = [
    ...resolved.hosts
      .filter((host) => !hosts.includes(host))
      .map((host): ScanHostRefusal => ({
        host: host.host,
        reason: 'port_not_in_scope',
        message: `The scope names single ports on ${host.host}, so it does not allow a port scan.`,
      })),
    ...resolved.refused,
  ];
  if (hosts.length === 0) {
    const message =
      refused[0]?.message ?? 'This target has no address with a host name that can be scanned.';
    return blocked('target_not_in_scope', message, refused);
  }

  const startedMs = input.startedAt?.getTime() ?? nowMs;
  const limitMs = startedMs + SCAN_LIMITS.maxDurationMs;
  const closesMs = Math.min(endMs, hours.closesAt?.getTime() ?? Infinity);
  const deadlineMs = Math.min(limitMs, closesMs);
  if (!Number.isFinite(deadlineMs)) {
    return blocked('window_missing', 'The end of the scan could not be worked out.');
  }
  return {
    ready: true,
    hosts,
    refused,
    unreadableLines: resolved.unreadableLines,
    requestsPerSecond: scanning.data.maxRequestsPerSecond,
    deadline: new Date(deadlineMs),
    deadlineReason: limitMs <= closesMs ? 'time_limit' : 'window_closed',
  };
}

// ---------------------------------------------------------------- inputs from people

const headerName = z
  .string()
  .trim()
  .min(1)
  .max(100)
  .regex(/^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/, 'Not a valid header name')
  .refine(
    (name) =>
      !['host', 'content-length', 'transfer-encoding', 'connection', 'x-auditdeck-scan'].includes(
        name.toLowerCase(),
      ),
    'This header cannot be set',
  );

export const ScanSignedInInputSchema = z.strictObject({
  headerName,
  headerValue: z
    .string()
    .min(8, 'The value looks too short')
    .max(8000)
    .regex(/^[\x20-\x7e]+$/, 'Use one line of plain text')
    .refine((value) => value.trim() === value, 'Remove the spaces around the value'),
  checkUrl: z.url({ protocol: /^https?$/ }).max(2048),
  checkText: z
    .string()
    .trim()
    .min(3, 'Use at least 3 characters')
    .max(200)
    .regex(/^[^\r\n]+$/, 'Use one line'),
});
export type ScanSignedInInput = z.infer<typeof ScanSignedInInputSchema>;

export const StartScanInputSchema = z
  .strictObject({
    targetId: z.string().trim().min(1).max(100),
    kind: ScanRunKindSchema,
    confirmedTerms: z.literal(true, { error: 'Confirm the signed terms first' }),
    /** Required for `WEBSITE_ACTIVE`: the scan submits forms. */
    confirmedFormSubmission: z.literal(true).optional(),
    signedIn: ScanSignedInInputSchema.optional(),
    /** Required for `WEBSITE_ACTIVE` behind a login. */
    confirmedTestAccount: z.literal(true).optional(),
  })
  .superRefine((input, ctx) => {
    if (input.kind === 'WEBSITE_ACTIVE' && !input.confirmedFormSubmission) {
      ctx.addIssue({
        code: 'custom',
        path: ['confirmedFormSubmission'],
        message: 'Confirm that the client knows this scan submits forms',
      });
    }
    if (input.signedIn && !isWebsiteScanKind(input.kind)) {
      ctx.addIssue({
        code: 'custom',
        path: ['signedIn'],
        message: 'Only a website scan can run behind a login',
      });
    }
    if (input.signedIn && input.kind === 'WEBSITE_ACTIVE' && !input.confirmedTestAccount) {
      ctx.addIssue({
        code: 'custom',
        path: ['confirmedTestAccount'],
        message: 'Confirm that this is a test account',
      });
    }
  });
export type StartScanInput = z.infer<typeof StartScanInputSchema>;

/** True when `url` has the scheme, host and port of one of the plan's addresses. */
export function isUrlInScanPlan(url: string, hosts: readonly ScanPlanHost[]): boolean {
  const origin = (text: string): string | null => {
    const scheme = /^(https?):\/\//i.exec(text.trim())?.[1]?.toLowerCase();
    const address = scheme ? parseTargetAddress(text) : null;
    return address ? `${scheme}://${address.host}:${address.port}` : null;
  };
  const wanted = origin(url);
  return (
    wanted !== null &&
    hosts.some((host) => host.urls.some((approved) => origin(approved) === wanted))
  );
}

// ---------------------------------------------------------------- messages of the scan server

/** AES-256-GCM ciphertext whose key only the scan server can unwrap (RSA-OAEP, SHA-256). */
export const SealedScanHeaderSchema = z.strictObject({
  wrappedKey: z.string().max(2000),
  iv: z.string().max(64),
  tag: z.string().max(64),
  ciphertext: z.string().max(20_000),
});
export type SealedScanHeader = z.infer<typeof SealedScanHeaderSchema>;

/**
 * What a sealed header is tied to. It cannot be opened for another run, under another name or for
 * other hosts.
 */
export function sealedScanHeaderContext(options: {
  readonly runId: string;
  readonly headerName: string;
  readonly hosts: readonly ScanPlanHost[];
}): string {
  return JSON.stringify([
    'auditdeck.scan-header.v1',
    options.runId,
    options.headerName,
    options.hosts.map((host) => host.host),
  ]);
}

export const ScanSignedInPlanSchema = z.strictObject({
  headerName,
  checkUrl: z.string().max(2048),
  checkText: z.string().max(200),
});
export type ScanSignedInPlan = z.infer<typeof ScanSignedInPlanSchema>;

/** The answer to `claim`. It never holds client names, contacts, findings or evidence. */
export const ScanJobSchema = z.strictObject({
  runId: z.string().min(1).max(100),
  lease: z.string().min(32).max(200),
  kind: ScanRunKindSchema,
  startedAt: z.iso.datetime(),
  plan: z.strictObject({
    hosts: z.array(ScanPlanHostSchema).min(1).max(SCAN_LIMITS.maxHostsPerRun),
    requestsPerSecond: z.number().int().min(1).max(50),
    deadline: z.iso.datetime(),
  }),
  /** Enough for the scan server to repeat `planScan`. */
  terms: z.strictObject({
    automatedScanning: AutomatedScanningSchema,
    scope: z.strictObject({
      inScope: z.array(z.string()),
      outOfScope: z.array(z.string()),
      windowStart: z.string(),
      windowEnd: z.string(),
    }),
    sourceIps: z.array(z.string()),
    target: z.strictObject({ type: TargetTypeSchema, urls: z.array(z.string()) }),
  }),
  signedIn: ScanSignedInPlanSchema.extend({ sealedHeader: SealedScanHeaderSchema }).nullable(),
});
export type ScanJob = z.infer<typeof ScanJobSchema>;

export const ScanClaimResponseSchema = z.strictObject({ job: ScanJobSchema.nullable() });

const requestCount = z.number().int().min(0).max(1_000_000_000);

export const ScanHeartbeatInputSchema = z.strictObject({ requestCount: requestCount.optional() });
export type ScanHeartbeatInput = z.infer<typeof ScanHeartbeatInputSchema>;

export const ScanHeartbeatResponseSchema = z.discriminatedUnion('action', [
  z.strictObject({ action: z.literal('continue') }),
  z.strictObject({ action: z.literal('stop'), reason: ScanEndReasonSchema }),
]);
export type ScanHeartbeatResponse = z.infer<typeof ScanHeartbeatResponseSchema>;

/** Reasons the scan server may report. The others are decided by the web app alone. */
export const ScanWorkerEndReasonSchema = ScanEndReasonSchema.exclude([
  'worker_lost',
  'not_started_in_time',
]);

export const ScanResultInputSchema = z.strictObject({
  reason: ScanWorkerEndReasonSchema,
  toolVersions: z
    .record(z.string().regex(/^[a-z][a-z0-9 -]{0,49}$/i), z.string().regex(/^[\w.+-]{1,50}$/))
    .refine((value) => Object.keys(value).length <= 10)
    .default({}),
  resolvedAddresses: z
    .record(z.string().regex(/^[a-z0-9.-]{1,253}$/), z.array(z.ipv4()).max(20))
    .refine((value) => Object.keys(value).length <= SCAN_LIMITS.maxHostsPerRun)
    .default({}),
  requestCount: requestCount.optional(),
  /** Raw scanner output, or null when there is none to keep. */
  output: z.string().nullable().default(null),
});
export type ScanResultInput = z.infer<typeof ScanResultInputSchema>;
export type ScanResultRequestInput = z.input<typeof ScanResultInputSchema>;

export const SCAN_LEASE_HEADER = 'x-auditdeck-lease';

/**
 * The key pair of the scan server, as one line of base64 (`openssl pkey -outform DER | base64 -w0`),
 * which fits in every env file. A whole PEM block works too, also with `\n` written out.
 */
export function scanKeyToPem(value: string, label: 'PUBLIC KEY' | 'PRIVATE KEY'): string {
  const text = value.replace(/\\n/g, '\n').trim();
  if (text.startsWith('-----BEGIN ')) {
    return `${text}\n`;
  }
  const lines = text.replace(/\s+/g, '').match(/.{1,64}/g) ?? [];
  return [`-----BEGIN ${label}-----`, ...lines, `-----END ${label}-----`, ''].join('\n');
}
