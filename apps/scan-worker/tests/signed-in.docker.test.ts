/** A website scan behind a login (SCANNING-SPEC 11.7), against private test sites. */
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { parseScannerOutput } from '@auditdeck/core';

import { Docker } from '../src/docker.js';
import { removeScanLeftovers } from '../src/gate.js';
import { zapActiveTool, zapPassiveTool } from '../src/tools/zap.js';
import { expectNothingLeft, HOST, OTHER, scanTestSite } from './scan-test-site.js';
import { makeSignedInJob, privateKey } from './seal.js';
import { TestNetwork, type TestSite } from './test-network.js';

const docker = new Docker();
const VALUE = 'Bearer test-account-token-123';

describe('website scans behind a login', () => {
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
    site = await network.startSite({ other, otherName: OTHER });
  }

  it('reaches the pages behind the login, and tells no other approved host', async () => {
    await freshSites();
    const job = makeSignedInJob({
      kind: 'WEBSITE_PASSIVE',
      urls: [`http://${HOST}/`, `http://${OTHER}/`],
      inScope: [HOST, OTHER],
      requestsPerSecond: 50,
      headerName: 'Authorization',
      headerValue: VALUE,
      checkUrl: `http://${HOST}/account`,
      checkText: 'Welcome back',
    });
    const { results } = await scanTestSite({
      docker,
      network,
      site,
      job,
      tool: zapPassiveTool,
      privateKey,
      addressOf: (host) => (host === OTHER ? other.address : site.address),
    });
    expect(results).toMatchObject([{ reason: 'finished' }]);
    expect(results[0]!.output).not.toContain('test-account-token-123');

    // This page is linked only from the page behind the login.
    const orders = (await site.requests()).filter((entry) => entry.path === '/account/orders');
    expect(orders.length).toBeGreaterThan(0);
    expect(orders.every((entry) => entry.auth === VALUE)).toBe(true);

    const elsewhere = await other.requests();
    expect(elsewhere.some((entry) => entry.path === '/about')).toBe(true);
    expect(elsewhere.every((entry) => entry.auth === null)).toBe(true);
    await expectNothingLeft(docker);
  });

  it('stops when the account is signed out, and keeps the results so far', async () => {
    await freshSites();
    const job = makeSignedInJob({
      kind: 'WEBSITE_ACTIVE',
      urls: [`http://${HOST}/`],
      inScope: [HOST],
      requestsPerSecond: 20,
      headerName: 'Authorization',
      headerValue: VALUE,
      checkUrl: `http://${HOST}/account`,
      checkText: 'Welcome back',
    });
    let signedOutAt = 0;
    const { results } = await scanTestSite({
      docker,
      network,
      site,
      job,
      tool: zapActiveTool,
      privateKey,
      timing: { signInCheckMs: 2000 },
      onHeartbeat: async () => {
        // Only once the attack has started.
        const requests = signedOutAt ? [] : await site.requests();
        if (requests.filter((entry) => entry.method === 'POST').length > 10) {
          signedOutAt = Date.now();
          await site.control('sign-out');
        }
        return { action: 'continue' };
      },
    });
    expect(signedOutAt).toBeGreaterThan(0);
    expect(results).toMatchObject([{ reason: 'signed_out' }]);
    expect(parseScannerOutput('zap_json', results[0]!.output!).length).toBeGreaterThan(0);
    const last = Math.max(...(await site.requests()).map((entry) => entry.at));
    expect(last - signedOutAt).toBeLessThan(6000);
    await expectNothingLeft(docker);
  });
});
