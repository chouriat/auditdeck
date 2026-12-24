/**
 * The isolation, speed and stop tests of SCANNING-SPEC 11.3, against two local test sites. The
 * second site is out of scope and must never see a request.
 */
import { createServer, type Server } from 'node:http';
import { type AddressInfo } from 'node:net';

import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import {
  type ScanHeartbeatResponse,
  type ScanJob,
  type ScanResultRequestInput,
} from '@auditdeck/core';

import { AddressResolver } from '../src/addresses.js';
import { Docker } from '../src/docker.js';
import { Gate, removeScanLeftovers, SCAN_LABEL } from '../src/gate.js';
import { runJob, type RunTiming } from '../src/run.js';
import { nucleiTool } from '../src/tools/nuclei.js';
import { type ScanTool } from '../src/tools/tool.js';
import { makeJob, SOURCE_IP } from './job.js';
import { busiestTenSeconds, TestNetwork, type TestSite } from './test-network.js';

const HOST = 'app.scan.example';
const OTHER = 'other.scan.example';
const PROBE_IMAGE = 'alpine:3.22';
const docker = new Docker();

/** nuclei as in production, with fewer templates so that a test takes seconds. */
const quickNuclei: ScanTool = {
  ...nucleiTool,
  container: (context) => {
    const container = nucleiTool.container(context);
    return {
      ...container,
      args: container.args.map((arg) =>
        arg === '/templates/http' ? '/templates/http/exposures/configs' : arg,
      ),
    };
  },
};

describe('scan isolation', () => {
  let network: TestNetwork;
  let site: TestSite;
  let other: TestSite;
  let hostServer: Server;
  let hostRequests = 0;

  beforeAll(async () => {
    await removeScanLeftovers(docker);
    network = await TestNetwork.create(docker);
    hostServer = createServer((_req, res) => {
      hostRequests += 1;
      res.end('host');
    });
    await new Promise<void>((resolve) => hostServer.listen(0, '0.0.0.0', resolve));
  });

  afterEach(async () => {
    await removeScanLeftovers(docker);
  });

  afterAll(async () => {
    hostServer?.close();
    await network?.remove();
  });

  async function freshSites(): Promise<void> {
    other = await network.startSite({ ports: [80, 53] });
    site = await network.startSite({ ports: [80, 9000], other, otherName: OTHER });
  }

  interface Outcome {
    readonly results: ScanResultRequestInput[];
    readonly heartbeats: number[];
  }

  async function scan(options: {
    readonly job: ScanJob;
    readonly tool?: ScanTool;
    readonly onHeartbeat?: (count: number) => ScanHeartbeatResponse | Promise<never>;
    readonly timing?: Partial<RunTiming>;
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
      docker,
      resolver: new AddressResolver({
        sourceIp: SOURCE_IP,
        lookup: async () => [site.address],
        allowPrivateAddresses: true,
      }),
      tools: { [options.job.kind]: options.tool ?? quickNuclei },
      sourceIp: SOURCE_IP,
      network: network.name,
      log: () => undefined,
      ...(options.timing ? { timing: options.timing } : {}),
    });
    return outcome;
  }

  const jobFor = (requestsPerSecond = 50) =>
    makeJob({ urls: [`http://${HOST}/`], inScope: [HOST], requestsPerSecond });

  async function expectNothingLeft(): Promise<void> {
    for (const list of [
      ['ps', '--all'],
      ['volume', 'ls'],
    ]) {
      const left = await docker.run([...list, '--quiet', '--filter', `label=${SCAN_LABEL}`]);
      expect(left).toBe('');
    }
  }

  it('nuclei finds a planted problem and never touches the second site', async () => {
    await freshSites();
    const job = jobFor();
    const { results } = await scan({ job });
    expect(results).toHaveLength(1);
    expect(results[0]).toMatchObject({
      reason: 'finished',
      resolvedAddresses: { [HOST]: [site.address] },
    });
    expect(results[0]?.output).toContain('git-config');
    expect(results[0]?.output).not.toContain('curl-command');
    expect(results[0]?.requestCount).toBeGreaterThan(0);

    const requests = await site.requests();
    expect(requests.length).toBeGreaterThan(50);
    expect(requests.every((entry) => entry.scan === job.runId)).toBe(true);
    // Only the port in the plan, although 9000 is open too.
    expect((await site.log()).some((e) => e.kind === 'connection' && e.port === 9000)).toBe(false);
    expect((await other.log()).filter((entry) => entry.kind !== 'listening')).toEqual([]);
    await expectNothingLeft();
  });

  // ---- what a taken-over scanner could try, with and without the firewall
  const probe = (label: string, command: string) =>
    `if ${command} >/dev/null 2>&1; then echo "${label} open"; else echo "${label} closed"; fi`;

  async function runProbes(removeRules: boolean): Promise<Record<string, string>> {
    const job = jobFor();
    const gate = await Gate.open(docker, {
      runId: job.runId,
      routes: [{ host: HOST, address: site.address, ports: [80] }],
      network: network.name,
    });
    if (removeRules) {
      const name = `auditdeck-scan-${job.runId}-gate`;
      await docker.run(['exec', name, 'nft', 'delete', 'table', 'inet', 'gate']);
    }
    const hostPort = (hostServer.address() as AddressInfo).port;
    const lines: string[] = [];
    const container = await gate.startTool(
      {
        image: PROBE_IMAGE,
        memoryMb: 128,
        homeMb: 8,
        args: [
          'sh',
          '-c',
          [
            probe('approved', `wget -T 3 -q -O- http://${HOST}/about`),
            probe('second-site', `wget -T 3 -q -O- http://${other.address}/probe`),
            probe('redirect', `wget -T 3 -q -O- http://${HOST}/to-ip`),
            probe('other-port', `wget -T 3 -q -O- http://${HOST}:9000/about`),
            probe('ping', `ping -c 1 -W 2 ${site.address}`),
            probe('host', `wget -T 3 -q -O- http://${network.hostAddress}:${hostPort}/`),
            probe('dns-server', `nc -w 3 ${other.address} 53 -e true`),
            probe('metadata', 'wget -T 3 -q -O- http://169.254.169.254/latest/meta-data/'),
            probe('dns-name', `nslookup -timeout=2 -retry=1 ${OTHER}`),
            probe('dns-public', `nslookup -timeout=2 -retry=1 ${OTHER} 8.8.8.8`),
            probe('change-firewall', 'ip addr add 10.9.9.9/32 dev lo'),
          ].join('\n'),
        ],
      },
      (line) => lines.push(line),
    );
    expect(await container.exitCode).toBe(0);
    await removeScanLeftovers(docker);
    return Object.fromEntries(lines.map((line) => line.split(' ') as [string, string]));
  }

  it('a tool can reach the approved port and nothing else', async () => {
    await freshSites();
    hostRequests = 0;
    expect(await runProbes(false)).toEqual({
      approved: 'open',
      'second-site': 'closed',
      redirect: 'closed',
      'other-port': 'closed',
      ping: 'closed',
      host: 'closed',
      'dns-server': 'closed',
      metadata: 'closed',
      'dns-name': 'closed',
      'dns-public': 'closed',
      'change-firewall': 'closed',
    });
    expect(hostRequests).toBe(0);
    expect((await other.log()).filter((entry) => entry.kind !== 'listening')).toEqual([]);
  });

  it('the same test fails without the firewall, which proves that it works', async () => {
    await freshSites();
    hostRequests = 0;
    const found = await runProbes(true);
    expect(found).toMatchObject({
      approved: 'open',
      'second-site': 'open',
      redirect: 'open',
      'other-port': 'open',
      ping: 'open',
      host: 'open',
      'dns-server': 'open',
    });
    expect(hostRequests).toBeGreaterThan(0);
    expect((await other.requests()).length).toBeGreaterThan(0);
  });

  it('stays under the signed speed over any 10 seconds, and stops within 15 seconds', async () => {
    await freshSites();
    let askedToStopAt = 0;
    const { results } = await scan({
      job: jobFor(10),
      onHeartbeat: (count) => {
        if (count < 3) {
          return { action: 'continue' };
        }
        askedToStopAt ||= Date.now();
        return { action: 'stop', reason: 'stopped_by_person' };
      },
    });
    const requests = await site.requests();
    expect(requests.length).toBeGreaterThan(100);
    expect(busiestTenSeconds(requests)).toBeLessThanOrEqual(100);

    // The stop button is pressed at most one heartbeat (10 s) before the answer says so.
    const lastRequest = Math.max(...requests.map((entry) => entry.at));
    expect(lastRequest - askedToStopAt).toBeLessThan(5000);
    expect(results).toMatchObject([{ reason: 'stopped_by_person', output: null }]);
    await expectNothingLeft();
  });

  it('stops by itself when AuditDeck cannot be reached, and reports nothing', async () => {
    await freshSites();
    let lastGood = 0;
    const { results } = await scan({
      job: jobFor(),
      tool: nucleiTool,
      timing: { heartbeatMs: 1000, giveUpMs: 6000 },
      onHeartbeat: (count) => {
        if (count > 4) {
          return Promise.reject(new Error('no route'));
        }
        lastGood = Date.now();
        return { action: 'continue' };
      },
    });
    expect(results).toEqual([]);
    const lastRequest = Math.max(...(await site.requests()).map((entry) => entry.at));
    expect(lastRequest).toBeGreaterThan(lastGood);
    expect(lastRequest - lastGood).toBeLessThan(6000 + 3000);
    await expectNothingLeft();
  });

  it('stops when the site fails three checks in a row, and does not start on a broken site', async () => {
    await freshSites();
    const { results } = await scan({
      job: jobFor(),
      tool: nucleiTool,
      timing: { siteCheckMs: 1000 },
      onHeartbeat: () => {
        void site.control('break');
        return { action: 'continue' };
      },
    });
    expect(results).toMatchObject([{ reason: 'target_unhealthy' }]);
    expect(typeof results[0]?.output).toBe('string');

    const before = (await site.requests()).length;
    const second = await scan({ job: jobFor() });
    expect(second.results).toMatchObject([{ reason: 'target_unhealthy', output: null }]);
    expect((await site.requests()).length).toBe(before + 1);
  });

  it('ends all traffic when the scan server itself is killed, and cleans up after a restart', async () => {
    await freshSites();
    const job = jobFor();
    const context = {
      job,
      addresses: new Map([[HOST, site.address]]),
      now: new Date(),
      deadline: new Date(job.plan.deadline),
    };
    // A run whose program is gone: nobody sends heartbeats or removes anything.
    const gate = await Gate.open(docker, {
      runId: job.runId,
      routes: nucleiTool.routes(context),
      network: network.name,
    });
    await gate.startTool(nucleiTool.container(context), () => undefined);
    await new Promise((resolve) => setTimeout(resolve, 10_000));
    expect((await site.requests()).length).toBeGreaterThan(5);

    const name = `auditdeck-scan-${job.runId}-gate`;
    await docker.run(['exec', name, 'touch', '--date', '80 seconds ago', '/run/alive']);
    await new Promise((resolve) => setTimeout(resolve, 4000));
    const after = (await site.requests()).length;
    await new Promise((resolve) => setTimeout(resolve, 5000));
    expect((await site.requests()).length).toBe(after);

    expect(await removeScanLeftovers(docker)).toBe(2);
    await expectNothingLeft();
  });
});
