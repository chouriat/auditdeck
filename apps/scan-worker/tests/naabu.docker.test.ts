/** Port scans (SCANNING-SPEC 11.6): what is found, how fast, and what stays out of reach. */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { listOpenPorts } from '@auditdeck/core';

import { Docker } from '../src/docker.js';
import { removeScanLeftovers } from '../src/gate.js';
import { naabuTool } from '../src/tools/naabu.js';
import { makeJob } from './job.js';
import { expectNothingLeft, HOST, OTHER, scanTestSite } from './scan-test-site.js';
import { busiestTenSeconds, TestNetwork } from './test-network.js';

const docker = new Docker();
const SECOND_NAME = 'www.scan.example';

describe('port scans with naabu', () => {
  let network: TestNetwork;

  beforeAll(async () => {
    await removeScanLeftovers(docker);
    network = await TestNetwork.create(docker);
  });
  afterEach(async () => {
    await removeScanLeftovers(docker);
  });
  afterAll(async () => {
    await network?.remove();
  });

  const jobFor = (hosts: readonly string[], requestsPerSecond: number) =>
    makeJob({
      kind: 'OPEN_PORTS',
      urls: hosts.map((host) => `http://${host}/`),
      inScope: hosts,
      requestsPerSecond,
    });

  it('finds the open port and not the closed one, once for two names on one server', async () => {
    const other = await network.startSite({ ports: [80, 6379] });
    const site = await network.startSite({ ports: [80, 6379], other, otherName: OTHER });
    const { results } = await scanTestSite({
      docker,
      network,
      site,
      job: jobFor([HOST, SECOND_NAME], 50),
      tool: naabuTool,
    });
    expect(results).toMatchObject([{ reason: 'finished', toolVersions: { naabu: '2.8.0' } }]);
    expect(listOpenPorts(results[0]!.output!)).toEqual([
      { hosts: [HOST, SECOND_NAME], ports: [80, 6379] },
    ]);
    const redis = (await site.log()).filter((e) => e.kind === 'connection' && e.port === 6379);
    expect(redis.length).toBeGreaterThan(0);
    expect(redis.length).toBeLessThanOrEqual(3);
    expect((await other.log()).filter((entry) => entry.kind !== 'listening')).toEqual([]);
    await expectNothingLeft(docker);
  });

  it('stays under the signed speed over any 10 seconds, and stops within 15 seconds', async () => {
    // Every port answers, so that the site can count the connections.
    const ports = Array.from({ length: 10_000 }, (_, index) => index + 1);
    const site = await network.startSite({ ports: [80, ...ports.filter((port) => port !== 80)] });
    let askedToStopAt = 0;
    const { results } = await scanTestSite({
      docker,
      network,
      site,
      job: jobFor([HOST], 20),
      tool: naabuTool,
      onHeartbeat: (count) => {
        if (count < 3) {
          return { action: 'continue' };
        }
        askedToStopAt ||= Date.now();
        return { action: 'stop', reason: 'stopped_by_person' };
      },
    });
    const connections = (await site.log()).filter((entry) => entry.kind === 'connection');
    expect(connections.length).toBeGreaterThan(300);
    expect(busiestTenSeconds(connections)).toBeLessThanOrEqual(200);
    const last = Math.max(...connections.map((entry) => entry.at));
    expect(last - askedToStopAt).toBeLessThan(5000);
    expect(results).toMatchObject([{ reason: 'stopped_by_person', output: null }]);
    await expectNothingLeft(docker);
  });
});
