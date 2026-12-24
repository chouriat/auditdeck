/** The isolation, speed and stop tests of SCANNING-SPEC 11.3 with ZAP (11.5). */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { parseScannerOutput, type ScanRunKind } from '@auditdeck/core';

import { Docker } from '../src/docker.js';
import { removeScanLeftovers } from '../src/gate.js';
import { zapActiveTool, zapPassiveTool } from '../src/tools/zap.js';
import { makeJob } from './job.js';
import { expectNothingLeft, HOST, OTHER, scanTestSite } from './scan-test-site.js';
import { busiestTenSeconds, TestNetwork, type TestSite } from './test-network.js';

const docker = new Docker();

describe('website scans with ZAP', () => {
  let network: TestNetwork;
  let site: TestSite;
  let other: TestSite;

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

  async function freshSites(): Promise<void> {
    other = await network.startSite({});
    site = await network.startSite({ ports: [80, 9000], other, otherName: OTHER });
  }

  const jobFor = (kind: ScanRunKind, requestsPerSecond = 50) =>
    makeJob({ kind, urls: [`http://${HOST}/`], inScope: [HOST], requestsPerSecond });

  async function expectInsideScope(runId: string): Promise<void> {
    const requests = await site.requests();
    expect(requests.every((entry) => entry.scan === runId)).toBe(true);
    expect(requests.some((entry) => entry.path?.includes('/logout'))).toBe(false);
    expect((await site.log()).some((e) => e.kind === 'connection' && e.port === 9000)).toBe(false);
    expect((await other.log()).filter((entry) => entry.kind !== 'listening')).toEqual([]);
    await expectNothingLeft(docker);
  }

  it('a passive scan follows links, submits nothing and attacks nothing', async () => {
    await freshSites();
    const job = jobFor('WEBSITE_PASSIVE');
    const { results } = await scanTestSite({ docker, network, site, job, tool: zapPassiveTool });
    expect(results).toMatchObject([{ reason: 'finished', toolVersions: { zap: '2.17.1' } }]);
    const issues = parseScannerOutput('zap_json', results[0]!.output!);
    expect(issues.map((issue) => issue.fingerprint)).toContain('zap:10038');

    const requests = await site.requests();
    const paths = new Set(requests.map((entry) => entry.path));
    expect(requests.every((entry) => entry.method === 'GET' && entry.body === '')).toBe(true);
    // Exactly what a visitor can click, and the two files every crawler asks for.
    expect([...paths].sort()).toEqual([
      '/',
      '/about',
      '/account',
      '/robots.txt',
      '/search?q=hello',
      '/sitemap.xml',
      '/to-ip',
      '/to-name',
    ]);
    await expectInsideScope(job.runId);
  });

  it('an active scan submits forms and finds the planted problem', async () => {
    await freshSites();
    const job = jobFor('WEBSITE_ACTIVE');
    const { results } = await scanTestSite({ docker, network, site, job, tool: zapActiveTool });
    expect(results).toMatchObject([{ reason: 'finished' }]);
    const issues = parseScannerOutput('zap_json', results[0]!.output!);
    const xss = issues.find((issue) => issue.fingerprint === 'zap:40012');
    expect(xss).toMatchObject({ severity: 'high' });
    expect(xss?.instances[0]).toContain(`http://${HOST}/search`);

    const requests = await site.requests();
    expect(requests.some((e) => e.method === 'POST' && e.path?.startsWith('/contact'))).toBe(true);
    await expectInsideScope(job.runId);
  });

  it('stays under the signed speed over any 10 seconds, and stops within 15 seconds', async () => {
    await freshSites();
    const job = jobFor('WEBSITE_ACTIVE', 10);
    let askedToStopAt = 0;
    const { results } = await scanTestSite({
      docker,
      network,
      site,
      job,
      tool: zapActiveTool,
      onHeartbeat: (count) => {
        if (count < 4) {
          return { action: 'continue' };
        }
        askedToStopAt ||= Date.now();
        return { action: 'stop', reason: 'stopped_by_person' };
      },
    });
    const requests = await site.requests();
    expect(requests.length).toBeGreaterThan(150);
    expect(busiestTenSeconds(requests)).toBeLessThanOrEqual(100);
    const lastRequest = Math.max(...requests.map((entry) => entry.at));
    expect(lastRequest - askedToStopAt).toBeLessThan(5000);
    expect(results).toMatchObject([{ reason: 'stopped_by_person', output: null }]);
    await expectInsideScope(job.runId);
  });

  it('writes its report before the deadline, and says that it did not finish', async () => {
    await freshSites();
    const job = jobFor('WEBSITE_ACTIVE', 5);
    const tool = {
      ...zapActiveTool,
      // Six minutes left: one minute per step after the time kept for starting and reporting.
      files: (context: Parameters<NonNullable<typeof zapActiveTool.files>>[0]) =>
        zapActiveTool.files!({ ...context, deadline: new Date(context.now.getTime() + 360_000) }),
      reachedLimit: (
        line: string,
        context: Parameters<NonNullable<typeof zapActiveTool.files>>[0],
      ) =>
        zapActiveTool.reachedLimit!(line, {
          ...context,
          deadline: new Date(context.now.getTime() + 360_000),
        }),
    };
    const { results } = await scanTestSite({ docker, network, site, job, tool });
    expect(results).toMatchObject([{ reason: 'time_limit' }]);
    expect(parseScannerOutput('zap_json', results[0]!.output!).length).toBeGreaterThan(0);
  });
});
