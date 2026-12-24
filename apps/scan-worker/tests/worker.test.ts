import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';

import { type ScanJob } from '@auditdeck/core';

import { AddressRefusedError, AddressResolver } from '../src/addresses.js';
import { type Docker } from '../src/docker.js';
import { buildGateArgs, buildGateRules, buildToolArgs, GateError } from '../src/gate.js';
import { reasonToStop, runJob, type RunDependencies } from '../src/run.js';
import { readSettings } from '../src/settings.js';
import { buildNaabuArgs, cleanNaabuOutput, naabuRateLimit, naabuTool } from '../src/tools/naabu.js';
import {
  buildNucleiArgs,
  cleanNucleiOutput,
  NUCLEI_TEMPLATES_VERSION,
  NUCLEI_VERSION,
  nucleiRateLimit,
  nucleiTool,
  readNucleiRequestCount,
} from '../src/tools/nuclei.js';
import { type ToolContext } from '../src/tools/tool.js';
import {
  AVOIDED_PATTERN,
  buildZapPlan,
  escapeRegex,
  originPattern,
  zapActiveTool,
  zapMinutes,
  zapPassiveTool,
  zapRateLimit,
  zapReachedLimit,
} from '../src/tools/zap.js';
import { makeJob, SOURCE_IP } from './job.js';

const images = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../../deploy/scan-server/images',
);

function contextFor(job: ScanJob): ToolContext {
  return {
    job,
    addresses: new Map(job.plan.hosts.map((host) => [host.host, '198.51.100.20'])),
    now: new Date(),
    deadline: new Date(job.plan.deadline),
  };
}

const job = makeJob({
  runId: 'run-1',
  urls: ['https://app.example.com/start?x=1', 'http://app.example.com:8080/'],
  inScope: ['app.example.com'],
});

describe('settings', () => {
  const good = {
    AUDITDECK_URL: 'https://audits.example.com',
    SCAN_WORKER_TOKEN: 'a1'.repeat(32),
    SCAN_SOURCE_IP: SOURCE_IP,
  };
  it('reads the three settings', () => {
    expect(readSettings(good)).toMatchObject({ token: good.SCAN_WORKER_TOKEN });
  });
  it.each([
    [{ AUDITDECK_URL: 'http://audits.example.com' }],
    [{ AUDITDECK_URL: 'https://user:pw@audits.example.com' }],
    [{ AUDITDECK_URL: '' }],
    [{ SCAN_WORKER_TOKEN: 'abc123' }],
    [{ SCAN_SOURCE_IP: 'scan.example.com' }],
  ])('refuses %o without repeating the value', (change) => {
    const [name, value] = Object.entries(change)[0]!;
    const act = () => readSettings({ ...good, ...change });
    expect(act).toThrow(name);
    if (value) {
      expect(act).not.toThrow(value);
    }
  });
});

describe('addresses', () => {
  const resolverFor = (answers: Record<string, string[]>, allowPrivateAddresses = false) =>
    new AddressResolver({
      sourceIp: SOURCE_IP,
      allowPrivateAddresses,
      lookup: async (host) => {
        if (!answers[host]) {
          throw new Error('ENODATA');
        }
        return answers[host];
      },
    });
  it('pins the first public address', async () => {
    const found = await resolverFor({ 'a.example': ['93.184.216.34', '93.184.216.35'] }).resolve([
      'a.example',
    ]);
    expect([...found]).toEqual([['a.example', '93.184.216.34']]);
  });
  it.each([
    ['a private answer beside a public one', ['93.184.216.34', '10.0.0.5']],
    ['loopback', ['127.0.0.1']],
    ['the cloud metadata address', ['169.254.169.254']],
    ['the scan server itself', [SOURCE_IP]],
    ['IPv6', ['2606:2800:220:1::1']],
    ['nothing', []],
  ])('refuses the whole run for %s', async (_name, answers) => {
    await expect(
      resolverFor({ 'ok.example': ['93.184.216.34'], 'a.example': answers }).resolve([
        'ok.example',
        'a.example',
      ]),
    ).rejects.toThrow(AddressRefusedError);
  });
  it('refuses a host without IPv4 and a name that is not a host', async () => {
    await expect(resolverFor({}).resolve(['a.example'])).rejects.toThrow(AddressRefusedError);
    for (const host of ['-u', 'a;b', '$(id)', '10.0.0.1']) {
      await expect(resolverFor({ [host]: ['93.184.216.34'] }).resolve([host])).rejects.toThrow(
        AddressRefusedError,
      );
    }
  });
});

describe('gate', () => {
  const route = { host: 'app.example.com', address: '198.51.100.20', ports: [443, 80] };

  it('drops everything except the approved addresses and ports', () => {
    const rules = buildGateRules([
      route,
      { host: 'b.example.com', address: '198.51.100.21', ports: [8443] },
    ]);
    expect(rules.match(/policy drop;/g)).toHaveLength(3);
    expect(rules).not.toContain('policy accept');
    expect(rules.match(/daddr.*/g)).toEqual([
      'daddr 198.51.100.20 tcp dport { 80, 443 } accept',
      'daddr 198.51.100.21 tcp dport 8443 accept',
    ]);
    expect(buildGateRules([{ ...route, ports: 'all' }])).toContain('tcp dport 1-65535 accept');
  });

  it('refuses anything that is not an approved host, address or port', () => {
    for (const bad of [
      { ...route, host: '-u' },
      { ...route, host: 'a;b' },
      { ...route, address: '198.51.100.20 accept; policy accept' },
      { ...route, address: '::1' },
      { ...route, ports: [] },
      { ...route, ports: [0] },
    ]) {
      expect(() => buildGateRules([bad])).toThrow(GateError);
    }
    expect(() => buildGateRules([])).toThrow(GateError);
    expect(() => buildGateArgs({ runId: '../x', routes: [route], network: 'n' })).toThrow(
      GateError,
    );
  });

  it('gives the gate one right and the tool none', () => {
    const gate = buildGateArgs({ runId: 'run-1', routes: [route], network: 'bridge' });
    expect(gate.join(' ')).toBe(
      'run --detach --pull never --name auditdeck-scan-run-1-gate --label com.auditdeck.scan=true ' +
        '--network bridge --dns 127.0.0.1 --add-host app.example.com:198.51.100.20 ' +
        '--cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges --read-only ' +
        '--tmpfs /run:size=1m --memory 256m --pids-limit 64 --log-driver none ' +
        '--volume auditdeck-scan-run-1-work:/work auditdeck/scan-gate:local',
    );
    const tool = buildToolArgs('run-1', {
      image: 'img',
      args: ['-x'],
      memoryMb: 1024,
      homeMb: 64,
    }).join(' ');
    expect(tool).toContain('--network container:auditdeck-scan-run-1-gate --user 10001:10001');
    expect(tool).toContain('--cap-drop ALL --security-opt no-new-privileges --read-only');
    expect(tool).toContain('--memory 1024m --memory-swap 1024m --cpus 2 --pids-limit 512');
    expect(tool).not.toMatch(/cap-add|privileged |docker\.sock/);
    expect(tool.endsWith('img -x')).toBe(true);
  });
});

describe('nuclei', () => {
  it('uses exactly these arguments', () => {
    expect(buildNucleiArgs(contextFor(job))).toEqual([
      ...['-u', 'https://app.example.com', '-u', 'http://app.example.com:8080'],
      ...['-t', '/templates/http', '-t', '/templates/ssl', '-pt', 'http,ssl'],
      '-etags',
      'dos,fuzz,bruteforce,brute-force,intrusive,default-login,oast,local,txt-service',
      ...['-ni', '-duc', '-dr', '-or', '-rl', '7', '-c', '5'],
      ...['-H', 'X-AuditDeck-Scan: run-1'],
      ...['-jsonl', '-o', '/work/results.jsonl', '-nc'],
      ...['-stats', '-stats-json', '-stats-interval', '5'],
    ]);
  });
  it('gets 70 percent of the signed speed, rounded down, and at least 1', () => {
    expect([1, 2, 3, 10, 15, 50].map(nucleiRateLimit)).toEqual([1, 1, 2, 7, 10, 35]);
  });
  it('refuses a host or address that was not approved', () => {
    const [host] = job.plan.hosts;
    for (const urls of [
      ['-u'],
      ['https://a;b/'],
      ['https://other.example.com/'],
      ['https://app.example.com:9999/'],
      ['https://user:pw@app.example.com/'],
      ['file:///etc/passwd'],
      [],
    ]) {
      const bad = { ...job, plan: { ...job.plan, hosts: [{ ...host!, urls }] } };
      expect(() => buildNucleiArgs(contextFor(bad)), urls.join()).toThrow();
    }
  });
  it('removes request copies and a cut-off last line', () => {
    const raw = `{"template-id":"a","curl-command":"curl -H secret","request":"r","response":"r"}\n\n[1]\n{"template-id":"b`;
    expect(cleanNucleiOutput(raw)).toBe('{"template-id":"a"}');
  });
  it('reads the request count from the progress line', () => {
    expect(readNucleiRequestCount('{"duration":"0:00:05","requests":"303","rps":"57"}')).toBe(303);
    expect(readNucleiRequestCount('[INF] requests":"1"')).toBeNull();
  });
  it('names the versions that the image holds', () => {
    const dockerfile = readFileSync(path.join(images, 'nuclei/Dockerfile'), 'utf8');
    expect(dockerfile).toContain(`projectdiscovery/nuclei:v${NUCLEI_VERSION}@sha256:`);
    expect(dockerfile).toContain(`refs/tags/v${NUCLEI_TEMPLATES_VERSION} `);
    expect(dockerfile).toMatch(/ADD --checksum=sha256:[0-9a-f]{64}/);
  });
});

describe('zap', () => {
  interface PlanJob {
    readonly type: string;
    readonly parameters: Record<string, unknown>;
  }
  const planOf = (active: boolean) =>
    parse(buildZapPlan(contextFor(job), active)) as {
      env: {
        contexts: { urls: string[]; includePaths: string[]; excludePaths: string[] }[];
        configs: Record<string, unknown>;
      };
      jobs: PlanJob[];
    };

  it('crawls without forms and sends no attack in a passive scan', () => {
    const plan = planOf(false);
    expect(plan.jobs.map((step) => step.type)).toEqual([
      'passiveScan-config',
      'replacer',
      'spider',
      'passiveScan-wait',
      'report',
    ]);
    expect(plan.jobs[2]!.parameters).toMatchObject({ postForm: false, processForm: false });
    expect(plan.env.contexts[0]!.urls).toEqual(job.plan.hosts[0]!.urls);
  });

  it('submits forms and attacks only in an active scan, with two threads and a time limit', () => {
    const steps = planOf(true).jobs;
    const attack = steps.find((step) => step.type === 'activeScan')!;
    expect(attack.parameters).toMatchObject({ threadPerHost: 2, maxRuleDurationInMins: 10 });
    expect(
      steps.filter((step) => step.type === 'spider').map((s) => s.parameters['postForm']),
    ).toEqual([false, true]);
    expect(steps.at(-1)!.parameters).toMatchObject({ template: 'traditional-json' });
  });

  it('writes no YAML alias, which ZAP cannot read', () => {
    expect(buildZapPlan(contextFor(job), true)).not.toMatch(/[&*]a\d/);
  });

  it('sets the speed limit under the keys that ZAP reads', () => {
    const { configs } = planOf(false).env;
    expect(configs['network.ratelimit.rules.rule.reqsPerSec']).toBe(9);
    expect(configs['network.ratelimit.rules.rule.enabled']).toBe(true);
    expect([1, 2, 50].map(zapRateLimit)).toEqual([1, 1, 49]);
  });

  it('limits the crawl to the exact scheme, host and port', () => {
    const secure = new RegExp(originPattern('https://app.example.com'));
    const other = new RegExp(originPattern('http://app.example.com:8080'));
    for (const url of ['https://app.example.com/', 'https://app.example.com:443/a?b=1']) {
      expect(secure.test(url), url).toBe(true);
    }
    for (const url of [
      'http://app.example.com/',
      'https://appXexample.com/',
      'https://app.example.com.evil.example/',
      'https://app.example.com:8443/',
      'https://app.example.com@evil.example/',
      'https://evil.example/https://app.example.com/',
    ]) {
      expect(secure.test(url), url).toBe(false);
    }
    expect(other.test('http://app.example.com:8080/x')).toBe(true);
    expect(other.test('http://app.example.com/x')).toBe(false);
  });

  it('escapes every regex character', () => {
    const text = 'a.b*c+d?e^f$g{h}i(j)k|l[m]n\\o/p-q';
    expect(new RegExp(`^${escapeRegex(text)}$`).test(text)).toBe(true);
    expect(new RegExp(`^${escapeRegex('a.b')}$`).test('axb')).toBe(false);
  });

  it('never opens an address that signs out, deletes or unsubscribes', () => {
    const avoided = new RegExp(AVOIDED_PATTERN.replace('(?i)', ''), 'i');
    for (const path of ['logout', 'user/Sign-Out', 'item/3/delete', 'news?action=unsubscribe']) {
      expect(avoided.test(`https://app.example.com/${path}`), path).toBe(true);
    }
    for (const path of ['', 'products', 'blog/login-tips']) {
      expect(avoided.test(`https://app.example.com/${path}`), path).toBe(false);
    }
    // A host name with such a word is still a site to scan.
    expect(avoided.test('https://delete.example.com/')).toBe(false);
  });

  it('ends every step before the deadline', () => {
    const now = new Date('2026-06-10T10:00:00Z');
    for (const minutes of [30, 60, 240]) {
      const deadline = new Date(now.getTime() + minutes * 60_000);
      const active = zapMinutes({ now, deadline }, true);
      const total = active.crawl + active.formCrawl + active.attack + 3 * active.wait;
      expect(total).toBeLessThanOrEqual(minutes - 5);
      const passive = zapMinutes({ now, deadline }, false);
      expect(passive.crawl + passive.wait).toBeLessThanOrEqual(minutes - 5);
    }
  });

  it('notices that a step was cut off by its time limit', () => {
    const minutes = { total: 100, crawl: 10, formCrawl: 10, attack: 70, wait: 3 };
    const ended = (text: string) => zapReachedLimit(text, minutes);
    expect(ended('Job activeScan finished, time taken: 01:10:00')).toBe(true);
    expect(ended('Job activeScan finished, time taken: 01:09:59')).toBe(false);
    expect(ended('Job spider finished, time taken: 00:10:02')).toBe(true);
    expect(
      ended('Job spider requesting URL http://x/ Job spider finished, time taken: 09:00:00'),
    ).toBe(false);
  });

  it('starts ZAP without an API, updates or telemetry, and keeps the crawl off this server', () => {
    for (const tool of [zapPassiveTool, zapActiveTool]) {
      const container = tool.container(contextFor(job));
      expect(container.args).toEqual(expect.arrayContaining(['-cmd', '-silent', '-autorun']));
      expect(container.args.join(' ')).not.toMatch(/-daemon|-port|api\./);
      expect(container).toMatchObject({ memoryMb: 2048, diskDir: '/session' });
      expect(tool.successExitCodes).toEqual([0, 2]);
    }
  });
});

describe('naabu', () => {
  const twoHosts = makeJob({
    runId: 'run-2',
    kind: 'OPEN_PORTS',
    urls: ['https://app.example.com/', 'https://www.example.com/'],
    inScope: ['app.example.com', 'www.example.com'],
  });
  const context = contextFor(twoHosts);

  it('scans one address once, with ordinary connections and no third party', () => {
    const args = buildNaabuArgs(context);
    expect(args.slice(0, 2)).toEqual(['-host', '198.51.100.20']);
    expect(args.join(' ')).toContain('-s c -Pn -tp 1000 -p 23,445,2375,6379,');
    expect(args).toEqual(expect.arrayContaining(['-ec', '-duc', '-json']));
    for (const forbidden of [
      '-nmap',
      '-nmap-cli',
      '-passive',
      '-dashboard',
      '-pd',
      '-sV',
      '-auth',
    ]) {
      expect(args).not.toContain(forbidden);
    }
    expect(args.join(' ')).toContain('-rate 9 -mrt');
    expect([1, 2, 10, 50].map(naabuRateLimit)).toEqual([1, 1, 9, 45]);
  });

  it('opens every port of the approved addresses, for this kind only', () => {
    expect(naabuTool.routes(context).map((route) => route.ports)).toEqual(['all', 'all']);
    expect(nucleiTool.routes(contextFor(job)).every((route) => route.ports !== 'all')).toBe(true);
  });

  it('puts the host names back and drops every address that was not approved', () => {
    const raw = [
      '{"ip":"198.51.100.20","port":443,"mac_address":"1a:1c:5a:12:8d:92"}',
      '{"ip":"198.51.100.20","port":443}',
      '{"ip":"203.0.113.9","port":22}',
      'null',
      '{"ip":"198.51.100.20","po',
    ].join('\n');
    expect(
      cleanNaabuOutput(raw, context)
        .split('\n')
        .map((line) => JSON.parse(line)),
    ).toEqual([
      {
        hosts: ['app.example.com', 'www.example.com'],
        ip: '198.51.100.20',
        port: 443,
        protocol: 'tcp',
      },
    ]);
  });
});

describe('the second check', () => {
  const now = new Date();
  it('lets a good job through and stops a changed or late one', () => {
    expect(reasonToStop(job, SOURCE_IP, now)).toBeNull();
    expect(reasonToStop(job, '203.0.113.99', now)).toBe('terms_changed');
    const outOfScope = {
      ...job,
      terms: { ...job.terms, scope: { ...job.terms.scope, inScope: ['other.example.com'] } },
    };
    expect(reasonToStop(outOfScope, SOURCE_IP, now)).toBe('terms_changed');
    const faster = { ...job, plan: { ...job.plan, requestsPerSecond: 50 } };
    expect(reasonToStop(faster, SOURCE_IP, now)).toBe('terms_changed');
    const morePorts = {
      ...job,
      plan: { ...job.plan, hosts: [{ ...job.plan.hosts[0]!, ports: [22, 80, 443, 8080] }] },
    };
    expect(reasonToStop(morePorts, SOURCE_IP, now)).toBe('terms_changed');
    expect(reasonToStop(job, SOURCE_IP, new Date(now.getTime() + 4 * 3_600_000 + 1000))).toBe(
      'time_limit',
    );
    expect(reasonToStop(job, SOURCE_IP, new Date(now.getTime() + 9 * 86_400_000))).toBe(
      'window_closed',
    );
  });

  function fakes(lookup: string[]) {
    const started: string[][] = [];
    const docker = {
      run: vi.fn(async (args: readonly string[]) => {
        started.push([...args]);
        return '';
      }),
      startAttached: vi.fn(),
      kill: vi.fn(async () => undefined),
    };
    const api = {
      heartbeat: vi.fn(async () => ({ action: 'continue' as const })),
      result: vi.fn(async () => undefined),
    };
    const deps: RunDependencies = {
      api,
      docker: docker as unknown as Docker,
      resolver: new AddressResolver({ sourceIp: SOURCE_IP, lookup: async () => lookup }),
      tools: { KNOWN_VULNERABILITIES: nucleiTool },
      sourceIp: SOURCE_IP,
      network: 'bridge',
      log: () => undefined,
    };
    const createdSomething = () => started.some((args) => ['run', 'create'].includes(args[0]!));
    return { api, docker, deps, createdSomething };
  }

  it('starts nothing for a refused address', async () => {
    const { api, deps, createdSomething } = fakes(['10.0.0.5']);
    await runJob(job, deps);
    expect(createdSomething()).toBe(false);
    expect(api.result).toHaveBeenCalledExactlyOnceWith(
      job,
      expect.objectContaining({ reason: 'address_refused', output: null, resolvedAddresses: {} }),
    );
  });

  it('starts nothing when the terms do not match, or the kind has no tool', async () => {
    const changed = fakes(['93.184.216.34']);
    await runJob({ ...job, terms: { ...job.terms, sourceIps: ['192.0.2.1'] } }, changed.deps);
    expect(changed.api.result.mock.calls[0]?.at(1)).toMatchObject({ reason: 'terms_changed' });
    expect(changed.createdSomething()).toBe(false);

    const noTool = fakes(['93.184.216.34']);
    await runJob(job, { ...noTool.deps, tools: {} });
    expect(noTool.api.result.mock.calls[0]?.at(1)).toMatchObject({ reason: 'scanner_error' });
    expect(noTool.createdSomething()).toBe(false);
  });
});
