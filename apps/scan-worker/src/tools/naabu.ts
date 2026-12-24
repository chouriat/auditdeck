import { NOTABLE_PORTS } from '@auditdeck/core';

import { requireAddress, type ScanTool, type ToolContext } from './tool.js';

export const NAABU_IMAGE = 'auditdeck/scan-naabu:local';
export const NAABU_VERSION = '2.8.0';

/** Time kept for the last answers and for writing the results. */
const RESERVED_MS = 2 * 60_000;

/**
 * naabu sends its connections in one burst per second, so 10 seconds can hold 11 bursts. 90 percent
 * of the signed limit keeps those inside it.
 */
export function naabuRateLimit(signedLimit: number): number {
  return Math.max(1, Math.floor((signedLimit * 9) / 10));
}

/** Approved address to every approved host on it: two hosts on one server are scanned once. */
function hostsByAddress(context: ToolContext): ReadonlyMap<string, readonly string[]> {
  const byAddress = new Map<string, string[]>();
  for (const { host } of context.job.plan.hosts) {
    const address = requireAddress(context, host);
    byAddress.set(address, [...(byAddress.get(address) ?? []), host]);
  }
  return byAddress;
}

export function buildNaabuArgs(context: ToolContext): readonly string[] {
  const seconds = Math.floor(
    (context.deadline.getTime() - context.now.getTime() - RESERVED_MS) / 1000,
  );
  return [
    // naabu does not read the hosts file, so it gets the address that was checked.
    '-host',
    [...hostsByAddress(context).keys()].join(','),
    '-iv',
    '4',
    // Ordinary connections: no raw packets, so no extra right.
    '-s',
    'c',
    '-Pn',
    '-tp',
    '1000',
    // naabu's 1,000 most common ports leave out Redis, MongoDB, Memcached and Docker.
    '-p',
    [...NOTABLE_PORTS.keys()].join(','),
    '-rate',
    String(naabuRateLimit(context.job.plan.requestsPerSecond)),
    '-mrt',
    `${Math.max(30, seconds)}s`,
    '-ec',
    '-duc',
    '-no-stdin',
    '-nc',
    '-json',
    '-o',
    '/work/ports.jsonl',
  ];
}

/** Puts the approved host names back, and keeps nothing except open ports of approved addresses. */
export function cleanNaabuOutput(raw: string, context: ToolContext): string {
  const names = hostsByAddress(context);
  const lines = new Set<string>();
  for (const line of raw.split('\n')) {
    let record: { readonly ip?: unknown; readonly port?: unknown } | null;
    try {
      record = JSON.parse(line) as typeof record;
    } catch {
      continue;
    }
    const ip = typeof record?.ip === 'string' ? record.ip : '';
    const hosts = names.get(ip);
    if (hosts && typeof record?.port === 'number') {
      lines.add(JSON.stringify({ hosts, ip, port: record.port, protocol: 'tcp' }));
    }
  }
  return [...lines].join('\n');
}

export const naabuTool: ScanTool = {
  versions: { naabu: NAABU_VERSION },
  routes: (context) =>
    context.job.plan.hosts.map(({ host }) => ({
      host,
      address: requireAddress(context, host),
      ports: 'all',
    })),
  container: (context) => ({
    image: NAABU_IMAGE,
    args: buildNaabuArgs(context),
    memoryMb: 512,
    homeMb: 32,
  }),
  outputFile: 'ports.jsonl',
  successExitCodes: [0],
  outputOptional: true,
  cleanOutput: cleanNaabuOutput,
  reachedLimit: (line) => line.includes('Max runtime') && line.includes('results are partial'),
};
