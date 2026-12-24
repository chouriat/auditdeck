import {
  approvedOrigins,
  SCAN_HEADER,
  webRoutes,
  type ScanTool,
  type ToolContext,
} from './tool.js';

export const NUCLEI_IMAGE = 'auditdeck/scan-nuclei:local';
export const NUCLEI_VERSION = '3.11.1';
export const NUCLEI_TEMPLATES_VERSION = '10.5.4';

/**
 * The first seven never belong in an automatic run. The last two come from `.nuclei-ignore` in the
 * templates repository, which nuclei does not find inside a container.
 */
export const EXCLUDED_NUCLEI_TAGS = [
  'dos',
  'fuzz',
  'bruteforce',
  'brute-force',
  'intrusive',
  'default-login',
  'oast',
  'local',
  'txt-service',
] as const;

/** nuclei overshoots its own limit by 10 to 30 percent, so it gets 70 percent of the signed one. */
export function nucleiRateLimit(signedLimit: number): number {
  return Math.max(1, Math.floor((signedLimit * 7) / 10));
}

export function buildNucleiArgs(context: ToolContext): readonly string[] {
  return [
    ...approvedOrigins(context.job.plan.hosts).flatMap((origin) => ['-u', origin]),
    '-t',
    '/templates/http',
    '-t',
    '/templates/ssl',
    '-pt',
    'http,ssl',
    '-etags',
    EXCLUDED_NUCLEI_TAGS.join(','),
    // No callback server, no update check, no redirects, no requests and responses in the output.
    '-ni',
    '-duc',
    '-dr',
    '-or',
    '-rl',
    String(nucleiRateLimit(context.job.plan.requestsPerSecond)),
    '-c',
    '5',
    '-H',
    `${SCAN_HEADER}: ${context.job.runId}`,
    '-jsonl',
    '-o',
    '/work/results.jsonl',
    '-nc',
    '-stats',
    '-stats-json',
    '-stats-interval',
    '5',
  ];
}

/** Drops fields that repeat request headers, and a last line that was cut off by a stop. */
export function cleanNucleiOutput(raw: string): string {
  const lines: string[] = [];
  for (const line of raw.split('\n')) {
    if (line.trim() === '') {
      continue;
    }
    let value: unknown;
    try {
      value = JSON.parse(line);
    } catch {
      continue;
    }
    if (typeof value === 'object' && value !== null && !Array.isArray(value)) {
      const result = { ...(value as Record<string, unknown>) };
      delete result['curl-command'];
      delete result['request'];
      delete result['response'];
      lines.push(JSON.stringify(result));
    }
  }
  return lines.join('\n');
}

/** Reads `{"requests":"303",…}` from the progress line. */
export function readNucleiRequestCount(line: string): number | null {
  const match = line.startsWith('{') ? /"requests":"?(\d{1,9})"?/.exec(line) : null;
  return match ? Number(match[1]) : null;
}

export const nucleiTool: ScanTool = {
  versions: { nuclei: NUCLEI_VERSION, 'nuclei-templates': NUCLEI_TEMPLATES_VERSION },
  routes: webRoutes,
  container: (context) => ({
    image: NUCLEI_IMAGE,
    args: buildNucleiArgs(context),
    memoryMb: 1536,
    homeMb: 256,
  }),
  outputFile: 'results.jsonl',
  successExitCodes: [0],
  outputOptional: true,
  cleanOutput: cleanNucleiOutput,
  readRequestCount: readNucleiRequestCount,
};
