import { randomUUID } from 'node:crypto';

import { type Docker } from '../src/docker.js';

/** Test sites on a private Docker network. No test sends anything to the internet (safety rule 8). */
const NODE_IMAGE = 'node:22-bookworm-slim';
const TEST_LABEL = 'com.auditdeck.scan-test=true';

/**
 * A site that logs every request and every connection with its time. `OTHER_*` name the second,
 * out-of-scope site, which the pages link and redirect to.
 */
const SITE_PROGRAM = `
const http = require('node:http');
const net = require('node:net');
const { OTHER_NAME, OTHER_IP, PORTS } = process.env;
let healthy = true;
let signedIn = true;
const log = (kind, extra) => console.log(JSON.stringify({ kind, at: Date.now(), ...extra }));
const page = (res, body, status = 200, headers = {}) => {
  res.writeHead(status, { 'Content-Type': 'text/html', ...headers });
  res.end('<!doctype html><title>Test site</title>' + body);
};
const handle = (req, res) => {
  const url = new URL(req.url, 'http://site');
  if (req.headers['x-test-control'] === 'yes') {
    if (url.pathname === '/break') healthy = false;
    if (url.pathname === '/sign-out') signedIn = false;
    return res.end('ok');
  }
  let body = '';
  req.on('data', (chunk) => { body += chunk; });
  req.on('end', () => {
    log('request', {
      method: req.method, path: req.url, body,
      scan: req.headers['x-auditdeck-scan'] ?? null,
      auth: req.headers.authorization ?? null,
    });
    if (!healthy) return page(res, 'down', 503);
    const signed = signedIn && req.headers.authorization === 'Bearer test-account-token-123';
    switch (url.pathname) {
      case '/':
        return page(res, '<a href="/about">About</a><a href="/search?q=hello">Search</a>' +
          '<a href="/to-name">Name</a><a href="/to-ip">Address</a><a href="/logout">Log out</a>' +
          '<a href="/account">Account</a>' +
          '<a href="http://' + OTHER_NAME + '/x">Other</a><a href="http://' + OTHER_IP + '/y">Other</a>' +
          '<img src="http://' + OTHER_NAME + '/pixel.png"><form action="/contact" method="post">' +
          '<input name="message" value="hello"><button>Send</button></form>');
      case '/about': return page(res, 'About us');
      case '/search': return page(res, 'You searched for ' + url.searchParams.get('q'));
      case '/to-name': return page(res, '', 302, { Location: 'http://' + OTHER_NAME + '/landed' });
      case '/to-ip': return page(res, '', 302, { Location: 'http://' + OTHER_IP + '/landed' });
      case '/probe':
      case '/landed': return page(res, 'Reached');
      case '/contact': return page(res, 'Thanks');
      case '/account':
        return signed ? page(res, 'Welcome back. <a href="/account/orders">Orders</a>')
          : page(res, 'Please sign in', 401);
      case '/account/orders': return signed ? page(res, 'Your orders') : page(res, 'Please sign in', 401);
      case '/.git/config':
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        return res.end('[core]\\n\\trepositoryformatversion = 0\\n\\tbare = false\\n');
      default: return page(res, 'Not found', 404);
    }
  });
};
for (const port of PORTS.split(',')) {
  const server = http.createServer(handle);
  server.on('connection', () => log('connection', { port: Number(port) }));
  server.listen(Number(port), '0.0.0.0', () => log('listening', { port: Number(port) }));
}
`;

export interface SiteLogEntry {
  readonly kind: 'request' | 'connection' | 'listening';
  readonly at: number;
  readonly method?: string;
  readonly path?: string;
  readonly body?: string;
  readonly scan?: string | null;
  readonly auth?: string | null;
  readonly port?: number;
}

export interface TestSite {
  readonly name: string;
  readonly address: string;
  log(): Promise<readonly SiteLogEntry[]>;
  requests(): Promise<readonly SiteLogEntry[]>;
  control(action: 'break' | 'sign-out'): Promise<void>;
}

export class TestNetwork {
  private readonly containers: string[] = [];

  private constructor(
    private readonly docker: Docker,
    public readonly name: string,
    public readonly hostAddress: string,
  ) {}

  public static async create(docker: Docker): Promise<TestNetwork> {
    const name = `scan-test-${randomUUID().slice(0, 8)}`;
    await docker.run(['network', 'create', '--label', TEST_LABEL, name]);
    const gateway = await docker.run([
      ...['network', 'inspect', name, '--format'],
      '{{(index .IPAM.Config 0).Gateway}}',
    ]);
    return new TestNetwork(docker, name, gateway.trim());
  }

  public async startSite(options: {
    readonly ports?: readonly number[];
    readonly other?: TestSite;
    readonly otherName?: string;
  }): Promise<TestSite> {
    const name = `${this.name}-site-${this.containers.length}`;
    const ports = options.ports ?? [80];
    await this.docker.run(
      [
        ...['run', '--detach', '--name', name, '--label', TEST_LABEL, '--network', this.name],
        ...['--env', `OTHER_NAME=${options.otherName ?? 'nowhere.scan.example'}`],
        ...['--env', `OTHER_IP=${options.other?.address ?? '192.0.2.1'}`],
        ...['--env', `PORTS=${ports.join(',')}`],
        ...[NODE_IMAGE, 'node', '-e', SITE_PROGRAM],
      ],
      { timeoutMs: 60_000 },
    );
    this.containers.push(name);
    const address = (
      await this.docker.run([
        ...['inspect', name, '--format'],
        '{{range .NetworkSettings.Networks}}{{.IPAddress}}{{end}}',
      ])
    ).trim();
    const readLog = async () =>
      (await this.docker.run(['logs', name], { maxBytes: 200_000_000 }))
        .split('\n')
        .filter((line) => line.startsWith('{'))
        .map((line) => JSON.parse(line) as SiteLogEntry);
    const site: TestSite = {
      name,
      address,
      log: readLog,
      requests: async () => (await readLog()).filter((entry) => entry.kind === 'request'),
      control: async (action) => {
        await fetch(`http://${address}:${ports[0]!}/${action}`, {
          headers: { 'x-test-control': 'yes' },
        });
      },
    };
    for (let i = 0; i < 100; i += 1) {
      if ((await readLog()).filter((entry) => entry.kind === 'listening').length === ports.length) {
        return site;
      }
      await new Promise((resolve) => setTimeout(resolve, 100));
    }
    throw new Error('The test site did not start');
  }

  public async remove(): Promise<void> {
    for (const name of this.containers) {
      await this.docker.run(['rm', '--force', name]);
    }
    await this.docker.run(['network', 'rm', this.name]);
  }
}

/** The most requests in any 10 seconds. */
export function busiestTenSeconds(entries: readonly SiteLogEntry[]): number {
  const times = entries.map((entry) => entry.at).sort((a, b) => a - b);
  let most = 0;
  let first = 0;
  times.forEach((time, last) => {
    while (time - times[first]! >= 10_000) {
      first += 1;
    }
    most = Math.max(most, last - first + 1);
  });
  return most;
}
