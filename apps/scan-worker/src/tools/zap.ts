import { stringify } from 'yaml';

import { type ScanRunKind } from '@auditdeck/core';

import {
  approvedOrigins,
  SCAN_HEADER,
  ToolInputError,
  webRoutes,
  type ScanTool,
  type ToolContext,
} from './tool.js';

export const ZAP_IMAGE = 'auditdeck/scan-zap:local';
export const ZAP_VERSION = '2.17.1';

const CONTEXT = 'approved site';
const PLAN_FILE = 'plan.yaml';
const REPORT_FILE = 'report.json';

/** ZAP needs this long to start and to write its report. */
const RESERVED_MS = 5 * 60_000;
const MAX_RULE_MINUTES = 10;

/** The first three prove a problem by making the site crash or run out of memory. */
const SKIPPED_RULES = [
  { id: 30001, name: 'Buffer Overflow' },
  { id: 30002, name: 'Format String Error' },
  { id: 40044, name: 'Exponential Entity Expansion (Billion Laughs Attack)' },
  // Tries port 443 even when it is not approved, and would then report our own firewall.
  { id: 10106, name: 'HTTP Only Site' },
] as const;

/**
 * Addresses that would end the session, remove something or unsubscribe somebody. A scan never
 * opens them. The words cover English, Dutch, French, German and Spanish.
 */
const AVOIDED_WORDS = [
  'log[-_]?out',
  'log[-_]?off',
  'sign[-_]?out',
  'sign[-_]?off',
  'delete',
  'remove',
  'destroy',
  'erase',
  'unsubscribe',
  'opt[-_]?out',
  'uitloggen',
  'afmelden',
  'verwijder',
  'd[eé]connexion',
  'se[-_]?d[eé]connecter',
  'supprimer',
  'd[eé]sinscri',
  'abmelden',
  'l[oö]schen',
  'cerrar[-_]?sesi[oó]n',
  'eliminar',
];

export function escapeRegex(text: string): string {
  return text.replace(/[\\^$.*+?()[\]{}|/-]/g, '\\$&');
}

/** Matches every address on this exact scheme, host and port, and nothing else. */
export function originPattern(origin: string): string {
  const url = new URL(origin);
  const defaultPort = url.protocol === 'https:' ? '443' : '80';
  const port = url.port === '' ? `(?::${defaultPort})?` : `:${url.port}`;
  return `^${escapeRegex(`${url.protocol}//${url.hostname}`)}${port}(?:[/?#].*)?$`;
}

export const AVOIDED_PATTERN = `(?i)^[^/]+//[^/]+/.*(?:${AVOIDED_WORDS.join('|')}).*$`;

/** Whole minutes per step. Together they end before the deadline, so ZAP can write its report. */
export function zapMinutes(context: Pick<ToolContext, 'now' | 'deadline'>, active: boolean) {
  const total = Math.max(
    0,
    Math.floor((context.deadline.getTime() - context.now.getTime() - RESERVED_MS) / 60_000),
  );
  const share = (part: number) => Math.max(1, Math.floor(total * part));
  return active
    ? { total, crawl: share(0.1), formCrawl: share(0.1), attack: share(0.7), wait: share(0.03) }
    : { total, crawl: share(0.85), formCrawl: 0, attack: 0, wait: share(0.1) };
}

export function buildZapPlan(context: ToolContext, active: boolean): string {
  const { plan, runId } = context.job;
  const { signedIn } = context;
  const origins = approvedOrigins(plan.hosts);
  if (signedIn && !origins.includes(signedIn.origin)) {
    throw new ToolInputError('The header belongs to an address that is not approved');
  }
  const startUrls = [
    ...plan.hosts.flatMap((host) => host.urls),
    ...(signedIn && context.job.signedIn ? [context.job.signedIn.checkUrl] : []),
  ];
  const minutes = zapMinutes(context, active);

  // ZAP starts from every address of the context, not only from the first one.
  const crawl = (forms: boolean, maxDuration: number) => ({
    type: 'spider',
    parameters: {
      context: CONTEXT,
      maxDuration,
      threadCount: 2,
      processForm: forms,
      postForm: forms,
      logoutAvoidance: true,
    },
  });
  // Also written between two steps, so there is something to keep when the scan ends early.
  const report = {
    type: 'report',
    parameters: {
      // Not `traditional-json-plus`, which holds whole requests and responses.
      template: 'traditional-json',
      reportDir: '/work',
      reportFile: REPORT_FILE,
      reportTitle: 'AuditDeck website scan',
      displayReport: false,
    },
  };
  const waitForChecks = { type: 'passiveScan-wait', parameters: { maxDuration: minutes.wait } };

  const automationPlan = {
    env: {
      contexts: [
        {
          name: CONTEXT,
          urls: startUrls,
          includePaths: origins.map(originPattern),
          excludePaths: [AVOIDED_PATTERN],
        },
      ],
      // ZAP ignores a wrong key here without an error. The speed test is what protects the client.
      configs: {
        'network.ratelimit.rules.rule.description': 'Signed speed limit',
        'network.ratelimit.rules.rule.enabled': true,
        'network.ratelimit.rules.rule.matchStr': '.*',
        'network.ratelimit.rules.rule.regex': true,
        'network.ratelimit.rules.rule.reqsPerSec': zapRateLimit(plan.requestsPerSecond),
        'network.ratelimit.rules.rule.groupBy': 'RULE',
      },
      parameters: {
        failOnError: false,
        failOnWarning: false,
        continueOnFailure: true,
        progressToStdout: true,
      },
    },
    jobs: [
      {
        type: 'passiveScan-config',
        parameters: { maxAlertsPerRule: 10, scanOnlyInScope: true, enableTags: false },
      },
      {
        type: 'replacer',
        parameters: { deleteAllRules: true },
        rules: [
          {
            description: 'Name the scan in every request',
            matchType: 'req_header',
            matchString: SCAN_HEADER,
            matchRegex: false,
            replacementString: runId,
          },
          ...(signedIn
            ? [
                {
                  description: 'Sign in as the test account',
                  url: originPattern(signedIn.origin),
                  matchType: 'req_header',
                  matchString: signedIn.name,
                  matchRegex: false,
                  replacementString: signedIn.value,
                },
              ]
            : []),
        ],
      },
      crawl(false, minutes.crawl),
      waitForChecks,
      ...(active
        ? [
            report,
            crawl(true, minutes.formCrawl),
            waitForChecks,
            {
              type: 'activeScan',
              parameters: {
                context: CONTEXT,
                maxRuleDurationInMins: MAX_RULE_MINUTES,
                maxScanDurationInMins: minutes.attack,
                maxAlertsPerRule: 10,
                threadPerHost: 2,
                addQueryParam: false,
                scanHeadersAllRequests: false,
              },
              policyDefinition: {
                defaultStrength: 'Medium',
                defaultThreshold: 'Medium',
                rules: SKIPPED_RULES.map((rule) => ({ ...rule, threshold: 'Off' })),
              },
            },
            waitForChecks,
          ]
        : []),
      report,
    ],
  };
  // ZAP does not read YAML aliases.
  return stringify(automationPlan, { aliasDuplicateObjects: false });
}

/**
 * True when a step ran until its own limit, so the site was not covered completely. Reads lines such
 * as `Job activeScan finished, time taken: 02:44:00`.
 */
export function zapReachedLimit(line: string, minutes: ReturnType<typeof zapMinutes>): boolean {
  const match = /^Job (spider|activeScan) finished, time taken: (\d+):(\d\d):(\d\d)$/.exec(line);
  if (!match) {
    return false;
  }
  const taken = Number(match[2]) * 60 + Number(match[3]) + Number(match[4]) / 60;
  return taken >= (match[1] === 'spider' ? minutes.crawl : minutes.attack);
}

/** One below the signed limit, because a request can slip over the edge of a second. */
export function zapRateLimit(signedLimit: number): number {
  return Math.max(1, signedLimit - 1);
}

function zapTool(kind: Extract<ScanRunKind, 'WEBSITE_PASSIVE' | 'WEBSITE_ACTIVE'>): ScanTool {
  const active = kind === 'WEBSITE_ACTIVE';
  return {
    versions: { zap: ZAP_VERSION },
    routes: webRoutes,
    files: (context) => ({ [PLAN_FILE]: buildZapPlan(context, active) }),
    container: () => ({
      image: ZAP_IMAGE,
      entrypoint: '/zap/zap.sh',
      // No API and no open port: ZAP runs the plan and ends.
      args: [
        '-Xmx1400m',
        '-cmd',
        '-silent',
        '-dir',
        '/session/zap',
        '-autorun',
        `/work/${PLAN_FILE}`,
      ],
      memoryMb: 2048,
      homeMb: 64,
      // Pages of the crawl can be larger than memory. The folder is deleted with the run.
      diskDir: '/session',
      env: { JDK_JAVA_OPTIONS: '-Djava.io.tmpdir=/home/scan -XX:-UsePerfData' },
    }),
    outputFile: REPORT_FILE,
    // 2 means that a step gave a warning, for example because it reached its time limit.
    successExitCodes: [0, 2],
    outputOptional: false,
    reportMs: 120_000,
    reachedLimit: (line, context) => zapReachedLimit(line, zapMinutes(context, active)),
  };
}

export const zapPassiveTool = zapTool('WEBSITE_PASSIVE');
export const zapActiveTool = zapTool('WEBSITE_ACTIVE');
