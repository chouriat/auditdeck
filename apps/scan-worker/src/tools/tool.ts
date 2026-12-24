import { type ScanJob, type ScanPlanHost } from '@auditdeck/core';

import { type GateRoute, type ToolContainer } from '../gate.js';
import { type SignedInHeader } from '../signed-in.js';

export interface ToolContext {
  readonly job: ScanJob;
  /** Approved host to the one address that was checked for it. */
  readonly addresses: ReadonlyMap<string, string>;
  readonly now: Date;
  readonly deadline: Date;
  /** For a scan behind a login. Only website scanners use it. */
  readonly signedIn?: SignedInHeader | null;
}

/** How one scanner is started and read. Everything here is fixed by us, never by a person. */
export interface ScanTool {
  readonly versions: Readonly<Record<string, string>>;
  routes(context: ToolContext): readonly GateRoute[];
  container(context: ToolContext): ToolContainer;
  /** Input files for the exchange folder, which is kept in memory. */
  files?(context: ToolContext): Readonly<Record<string, string>>;
  readonly outputFile: string;
  readonly successExitCodes: readonly number[];
  /** True when a successful run may leave no output file, because it found nothing. */
  readonly outputOptional: boolean;
  /** Turns the raw file into what is uploaded. */
  cleanOutput?(raw: string, context: ToolContext): string;
  /**
   * How long the scanner may take to write its report after its traffic was cut off. Without it the
   * scanner is ended at once.
   */
  readonly reportMs?: number;
  /** True when a line of output says that the scanner stopped early at a time limit of its own. */
  reachedLimit?(line: string, context: ToolContext): boolean;
  /** Requests sent so far, when a line of output says so. */
  readRequestCount?(line: string): number | null;
}

/** Every header a client can search for in their own logs. */
export const SCAN_HEADER = 'X-AuditDeck-Scan';

export class ToolInputError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'ToolInputError';
  }
}

export function requireAddress(context: ToolContext, host: string): string {
  const address = context.addresses.get(host);
  if (!address) {
    throw new ToolInputError('No checked address for an approved host');
  }
  return address;
}

/** Only the approved ports of the approved hosts. */
export function webRoutes(context: ToolContext): readonly GateRoute[] {
  return context.job.plan.hosts.map((host) => ({
    host: host.host,
    address: requireAddress(context, host.host),
    ports: host.ports,
  }));
}

/**
 * The scheme, host and port of every approved start address, each once. Built from parsed parts,
 * so text such as `-u` or `a;b` can never become an argument.
 */
export function approvedOrigins(hosts: readonly ScanPlanHost[]): readonly string[] {
  const origins = new Set<string>();
  for (const host of hosts) {
    for (const raw of host.urls) {
      let url: URL;
      try {
        url = new URL(raw);
      } catch {
        throw new ToolInputError('Not an approved address');
      }
      const port = Number(url.port || (url.protocol === 'https:' ? 443 : 80));
      if (
        (url.protocol !== 'https:' && url.protocol !== 'http:') ||
        url.username !== '' ||
        url.password !== '' ||
        url.hostname !== host.host ||
        !/^[a-z0-9][a-z0-9.-]*$/.test(url.hostname) ||
        !host.ports.includes(port)
      ) {
        throw new ToolInputError('Not an approved address');
      }
      origins.add(url.origin);
    }
  }
  if (origins.size === 0) {
    throw new ToolInputError('No approved address');
  }
  return [...origins];
}
