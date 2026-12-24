import { generateKeyPairSync } from 'node:crypto';
import { createServer } from 'node:http';

import { describe, expect, it, vi } from 'vitest';
import { parse } from 'yaml';

import { AddressResolver } from '../src/addresses.js';
import { type Docker } from '../src/docker.js';
import { runJob } from '../src/run.js';
import { readSettings } from '../src/settings.js';
import {
  checkSignIn,
  openSignedInHeader,
  readPrivateKey,
  redactHeaderValue,
  SealedHeaderError,
} from '../src/signed-in.js';
import { buildZapPlan, zapPassiveTool } from '../src/tools/zap.js';
import { SOURCE_IP } from './job.js';
import { makeSignedInJob, privateKey } from './seal.js';

import type { AddressInfo } from 'node:net';

const VALUE = 'Bearer test-account-token-123';
const job = makeSignedInJob({
  kind: 'WEBSITE_ACTIVE',
  urls: ['https://app.example.com/', 'https://api.example.com/'],
  inScope: ['app.example.com', 'api.example.com'],
  headerName: 'Authorization',
  headerValue: VALUE,
  checkUrl: 'https://app.example.com/account',
  checkText: 'Welcome back',
});

describe('the sealed header (FR-126)', () => {
  it('opens for its own run only', () => {
    expect(openSignedInHeader(job, privateKey)).toEqual({
      name: 'Authorization',
      value: VALUE,
      origin: 'https://app.example.com',
    });
    const stranger = generateKeyPairSync('rsa', { modulusLength: 2048 }).privateKey;
    const signedIn = job.signedIn!;
    const flipped = Buffer.from(signedIn.sealedHeader.ciphertext, 'base64');
    flipped[0]! ^= 1;
    for (const [changed, key] of [
      [job, null],
      [job, stranger],
      [{ ...job, runId: 'another-run' }, privateKey],
      [{ ...job, signedIn: { ...signedIn, headerName: 'Cookie' } }, privateKey],
      [{ ...job, signedIn: { ...signedIn, checkUrl: 'https://evil.example/' } }, privateKey],
      [{ ...job, plan: { ...job.plan, hosts: job.plan.hosts.slice(0, 1) } }, privateKey],
      [
        {
          ...job,
          signedIn: {
            ...signedIn,
            sealedHeader: { ...signedIn.sealedHeader, ciphertext: flipped.toString('base64') },
          },
        },
        privateKey,
      ],
    ] as const) {
      expect(() => openSignedInHeader(changed, key)).toThrow(SealedHeaderError);
    }
  });

  it('refuses a value with a line break, which could add another header', () => {
    const split = makeSignedInJob({
      kind: 'WEBSITE_PASSIVE',
      urls: ['https://app.example.com/'],
      inScope: ['app.example.com'],
      headerName: 'Cookie',
      headerValue: 'a=b\r\nHost: evil.example',
      checkUrl: 'https://app.example.com/',
      checkText: 'Hello',
    });
    expect(() => openSignedInHeader(split, privateKey)).toThrow(SealedHeaderError);
  });

  it('reads the private key as one line or as PEM, and never repeats it in an error', () => {
    const der = privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64');
    const pem = privateKey.export({ type: 'pkcs8', format: 'pem' }).toString();
    const env = {
      AUDITDECK_URL: 'https://audits.example.com',
      SCAN_WORKER_TOKEN: 'a1'.repeat(32),
      SCAN_SOURCE_IP: SOURCE_IP,
    };
    expect(readSettings(env).privateKey).toBeNull();
    for (const text of [der, pem, pem.replaceAll('\n', '\\n')]) {
      expect(readSettings({ ...env, SCAN_WORKER_PRIVATE_KEY: text }).privateKey).toBeTruthy();
    }
    const small = generateKeyPairSync('rsa', { modulusLength: 1024 }).privateKey;
    const smallPem = small.export({ type: 'pkcs8', format: 'pem' }).toString();
    expect(() => readPrivateKey(smallPem)).toThrow(/2048/);
    expect(() => readSettings({ ...env, SCAN_WORKER_PRIVATE_KEY: 'hunter2' })).toThrow(
      /^SCAN_WORKER_PRIVATE_KEY is not an RSA private key of 2048 bits$/,
    );
  });
});

describe('the header in the ZAP plan', () => {
  it('goes to the origin of the checked page and to no other approved host', () => {
    const context = {
      job,
      addresses: new Map(),
      now: new Date(),
      deadline: new Date(job.plan.deadline),
      signedIn: openSignedInHeader(job, privateKey),
    };
    const plan = parse(buildZapPlan(context, true)) as {
      env: { contexts: { urls: string[] }[] };
      jobs: { type: string; rules?: Record<string, unknown>[] }[];
    };
    const rule = plan.jobs.find((entry) => entry.type === 'replacer')!.rules![1]!;
    expect(rule).toMatchObject({ matchString: 'Authorization', replacementString: VALUE });
    const pattern = new RegExp(rule.url as string);
    expect(pattern.test('https://app.example.com/account')).toBe(true);
    for (const url of [
      'https://api.example.com/',
      'http://app.example.com/',
      'https://app.example.com.evil.example/',
      'https://evil.example/?u=https://app.example.com/',
    ]) {
      expect(pattern.test(url), url).toBe(false);
    }
    expect(plan.env.contexts[0]!.urls).toContain('https://app.example.com/account');
    expect(buildZapPlan({ ...context, signedIn: null }, true)).not.toContain(VALUE);
  });
});

describe('redaction', () => {
  const clean = (text: string, value: string) => redactHeaderValue(text, value);

  it('removes a bearer token with and without its scheme', () => {
    const text = `{"a":"${VALUE}","b":"x test-account-token-123 y","c":"Bearer other"}`;
    expect(clean(text, VALUE)).toBe('{"a":"[redacted]","b":"x [redacted] y","c":"Bearer other"}');
  });

  it('removes every cookie by itself, and short values only with their name', () => {
    const cookie = 'session=s3cr3t-value; lang=en; remember="abc/def+ghi="';
    const text = 'Set s3cr3t-value then lang=en in open text, and abc/def+ghi= last; lang=english';
    expect(clean(text, cookie)).toBe(
      'Set [redacted] then lang=[redacted] in open text, and [redacted] last; lang=english',
    );
    expect(clean('remember="abc/def+ghi="; session=s3cr3t-value', cookie)).not.toMatch(
      /abc|s3cr3t/,
    );
  });

  it('knows a padded token from a name with a value', () => {
    expect(clean('x dGVzdHRva2Vu== y', 'Bearer dGVzdHRva2Vu==')).toBe('x [redacted] y');
    expect(clean('x dGVzdHRva2Vu== y', 'dGVzdHRva2Vu==')).toBe('x [redacted] y');
    expect(clean('x k3y-v4lue y', 'Token token="k3y-v4lue"')).toBe('x [redacted] y');
  });

  it('removes URL-encoded, HTML and JSON spellings, also mixed and encoded twice', () => {
    const value = 'token=ab+c/d"e&f==';
    const secret = 'ab+c/d"e&f==';
    for (const spelling of [
      secret,
      encodeURIComponent(secret),
      encodeURIComponent(secret).toLowerCase(),
      encodeURIComponent(encodeURIComponent(secret)),
      'ab%2Bc/d%22e%26f==',
      'ab+c/d&quot;e&amp;f&#x3d;&#61;',
      JSON.stringify(secret).slice(1, -1),
      'ab+c\\/d\\u0022e\\u0026f==',
    ]) {
      expect(clean(`<${spelling}>`, value), spelling).toBe('<[redacted]>');
    }
    // The cookie itself is often URL-encoded already.
    expect(clean('user a:b@c.example here', 'user=a%3Ab%40c.example')).toBe('user [redacted] here');
  });

  it('removes the password of basic authentication and the parts of a signed token', () => {
    const basic = `Basic ${Buffer.from('tester:correct horse').toString('base64')}`;
    expect(clean('tester:correct horse, correct+horse', basic)).toBe('[redacted], [redacted]');
    const parts = ['eyJhbGciOiJIUzI1NiJ9', 'eyJzdWIiOiIxMjM0NTYifQ', 'c2lnbmF0dXJlLXNpZ25hdHVyZQ'];
    expect(clean(`only ${parts[2]} here`, `Bearer ${parts.join('.')}`)).toBe(
      'only [redacted] here',
    );
  });

  it('keeps a report valid JSON and stays fast on a large one', () => {
    const secret = 'x"y\\z+0123456789abcdef'.repeat(30);
    const report = JSON.stringify({ rows: Array(5000).fill({ evidence: secret, note: 'ok' }) });
    const before = Date.now();
    const output = clean(report, `session=${secret}`);
    expect(Date.now() - before).toBeLessThan(5000);
    const { rows } = JSON.parse(output) as { rows: unknown[] };
    expect(rows).toHaveLength(5000);
    expect(new Set(rows.map((row) => JSON.stringify(row)))).toEqual(
      new Set(['{"evidence":"[redacted]","note":"ok"}']),
    );
  });
});

describe('the sign-in check', () => {
  async function withSite(
    answer: (authorization: string | undefined) => { status: number; body: string },
    use: (port: number) => Promise<void>,
  ): Promise<void> {
    const server = createServer((req, res) => {
      const { status, body } = answer(req.headers.authorization);
      res.writeHead(status).end(body);
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      await use((server.address() as AddressInfo).port);
    } finally {
      server.close();
    }
  }
  const localJob = (port: number, checkText: string) =>
    makeSignedInJob({
      kind: 'WEBSITE_PASSIVE',
      urls: [`http://app.example.com:${port}/`],
      inScope: [`app.example.com:${port}`],
      headerName: 'Authorization',
      headerValue: VALUE,
      checkUrl: `http://app.example.com:${port}/account`,
      checkText,
    });

  it('tells signed in, signed out and a failing site apart', async () => {
    let status = 200;
    await withSite(
      (auth) => ({ status, body: auth === VALUE ? 'Welcome back' : 'Please sign in' }),
      async (port) => {
        const check = (local: ReturnType<typeof localJob>, value = VALUE) =>
          checkSignIn({
            job: local,
            header: { ...openSignedInHeader(local, privateKey)!, value },
            address: '127.0.0.1',
          });
        expect(await check(localJob(port, 'Welcome back'))).toBe('signed_in');
        expect(await check(localJob(port, 'Welcome back'), 'Bearer old')).toBe('signed_out');
        status = 503;
        expect(await check(localJob(port, 'Not there'))).toBe('unknown');
      },
    );
  });

  it('starts no scanner when the account is not signed in or the header cannot be opened', async () => {
    const docker = { run: vi.fn(async () => ''), kill: vi.fn() };
    await withSite(
      () => ({ status: 200, body: 'Please sign in' }),
      async (port) => {
        const run = async (key: typeof privateKey | null) => {
          const result = vi.fn(async () => undefined);
          const logged: string[] = [];
          await runJob(localJob(port, 'Welcome back'), {
            api: { heartbeat: async () => ({ action: 'continue' }), result },
            docker: docker as unknown as Docker,
            resolver: new AddressResolver({
              sourceIp: SOURCE_IP,
              lookup: async () => ['127.0.0.1'],
              allowPrivateAddresses: true,
            }),
            tools: { WEBSITE_PASSIVE: zapPassiveTool },
            sourceIp: SOURCE_IP,
            privateKey: key,
            network: 'none',
            log: (event, values) => logged.push(JSON.stringify([event, values])),
          });
          expect(logged.join()).not.toMatch(/token|account|Welcome/);
          return result.mock.calls;
        };
        expect(await run(privateKey)).toMatchObject([[{}, { reason: 'signed_out', output: null }]]);
        expect(await run(null)).toMatchObject([[{}, { reason: 'scanner_error', output: null }]]);
      },
    );
    expect(docker.run.mock.calls.flat(2)).not.toContain('create');
  });
});
