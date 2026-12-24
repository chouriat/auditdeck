import { expect } from 'vitest';

import {
  type ScanHeartbeatResponse,
  type ScanJob,
  type ScanResultRequestInput,
} from '@auditdeck/core';

import { AddressResolver } from '../src/addresses.js';
import { type Docker } from '../src/docker.js';
import { SCAN_LABEL } from '../src/gate.js';
import { runJob, type RunTiming } from '../src/run.js';
import { type ScanTool } from '../src/tools/tool.js';
import { SOURCE_IP } from './job.js';
import { type TestNetwork, type TestSite } from './test-network.js';

import type { KeyObject } from 'node:crypto';

export const HOST = 'app.scan.example';
export const OTHER = 'other.scan.example';

export interface Outcome {
  readonly results: ScanResultRequestInput[];
  readonly heartbeats: number[];
}

/** Runs a job as the scan server does, against a private site and a fake AuditDeck. */
export async function scanTestSite(options: {
  readonly docker: Docker;
  readonly network: TestNetwork;
  readonly site: TestSite;
  readonly job: ScanJob;
  readonly tool: ScanTool;
  readonly onHeartbeat?: (count: number) => ScanHeartbeatResponse | Promise<ScanHeartbeatResponse>;
  readonly timing?: Partial<RunTiming>;
  readonly privateKey?: KeyObject;
  /** For a job with more than one approved host. */
  readonly addressOf?: (host: string) => string;
}): Promise<Outcome> {
  const outcome: Outcome = { results: [], heartbeats: [] };
  await runJob(options.job, {
    api: {
      heartbeat: async () => {
        outcome.heartbeats.push(Date.now());
        return options.onHeartbeat?.(outcome.heartbeats.length) ?? { action: 'continue' };
      },
      result: async (_lease, input) => {
        outcome.results.push(input);
      },
    },
    docker: options.docker,
    resolver: new AddressResolver({
      sourceIp: SOURCE_IP,
      lookup: async (host) => [options.addressOf?.(host) ?? options.site.address],
      allowPrivateAddresses: true,
    }),
    tools: { [options.job.kind]: options.tool },
    sourceIp: SOURCE_IP,
    network: options.network.name,
    ...(options.privateKey ? { privateKey: options.privateKey } : {}),
    log: () => undefined,
    ...(options.timing ? { timing: options.timing } : {}),
  });
  return outcome;
}

export async function expectNothingLeft(docker: Docker): Promise<void> {
  for (const list of [
    ['ps', '--all'],
    ['volume', 'ls'],
  ]) {
    const left = await docker.run([...list, '--quiet', '--filter', `label=${SCAN_LABEL}`]);
    expect(left).toBe('');
  }
}
