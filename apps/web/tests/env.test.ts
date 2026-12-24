import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import { EnvValidationError, envKeys, parseEnv } from '../src/env';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');

function readDotEnvFile(filePath: string): Record<string, string> {
  const content = readFileSync(filePath, 'utf8');
  const entries: Record<string, string> = {};

  for (const rawLine of content.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#')) {
      continue;
    }
    const separatorIndex = line.indexOf('=');
    if (separatorIndex === -1) {
      throw new Error(`Malformed line in ${filePath}: ${rawLine}`);
    }
    const key = line.slice(0, separatorIndex).trim();
    const value = line.slice(separatorIndex + 1).trim();
    entries[key] = value;
  }

  return entries;
}

describe('apps/web/src/env.ts and .env.example', () => {
  const exampleEnv = readDotEnvFile(path.join(repoRoot, '.env.example'));

  it('lists every schema variable in .env.example and parses cleanly', () => {
    expect(Object.keys(exampleEnv).sort()).toEqual([...envKeys].sort());

    const parsed = parseEnv(exampleEnv);
    expect(parsed.NODE_ENV).toBe('development');
    expect(parsed.APP_NAME).toBe('AuditDeck');
    expect(parsed.APP_URL).toBe('http://localhost:3000');
    expect(parsed.S3_BUCKET).toBe('evidence');
    expect(parsed.S3_FORCE_PATH_STYLE).toBe(true);
    expect(parsed.SMTP_PORT).toBe(1025);
    expect(parsed.SMTP_USER).toBeUndefined();
    expect(parsed.SMTP_PASSWORD).toBeUndefined();
  });

  it('fails fast with EnvValidationError when required variables are missing', () => {
    const requiredKeys = [
      'APP_URL',
      'DATABASE_URL',
      'BETTER_AUTH_SECRET',
      'BETTER_AUTH_URL',
      'S3_ENDPOINT',
      'S3_BUCKET',
      'S3_ACCESS_KEY_ID',
      'S3_SECRET_ACCESS_KEY',
      'SMTP_HOST',
      'SMTP_PORT',
      'EMAIL_FROM',
    ] as const;

    for (const key of requiredKeys) {
      const candidate: Record<string, string | undefined> = { ...exampleEnv };
      delete candidate[key];

      expect(() => parseEnv(candidate), `Expected missing ${key} to fail`).toThrowError(
        EnvValidationError,
      );
      try {
        parseEnv(candidate);
      } catch (err) {
        expect(err).toBeInstanceOf(EnvValidationError);
        expect((err as EnvValidationError).fields[key]).toBeDefined();
      }
    }
  });

  it('never leaks raw secret values in validation error messages', () => {
    const leakedCandidate = 'too-short-secret-canary-998877';

    expect(() =>
      parseEnv({
        ...exampleEnv,
        BETTER_AUTH_SECRET: leakedCandidate,
      }),
    ).toThrowError(EnvValidationError);

    try {
      parseEnv({
        ...exampleEnv,
        BETTER_AUTH_SECRET: leakedCandidate,
      });
    } catch (err) {
      expect((err as Error).message).not.toContain(leakedCandidate);
      expect((err as EnvValidationError).fields['BETTER_AUTH_SECRET']).toBeDefined();
    }
  });

  it('rejects invalid URLs, database schemes, secret lengths, ports, and email addresses', () => {
    expect(() =>
      parseEnv({ ...exampleEnv, DATABASE_URL: 'mysql://user:pass@localhost:3306/db' }),
    ).toThrowError(EnvValidationError);

    expect(() => parseEnv({ ...exampleEnv, BETTER_AUTH_SECRET: 'a'.repeat(31) })).toThrowError(
      EnvValidationError,
    );

    expect(() => parseEnv({ ...exampleEnv, SMTP_PORT: '70000' })).toThrowError(EnvValidationError);
    expect(() => parseEnv({ ...exampleEnv, SMTP_PORT: '1025abc' })).toThrowError(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...exampleEnv, EMAIL_FROM: 'not-an-email' })).toThrowError(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...exampleEnv, S3_FORCE_PATH_STYLE: 'yes' })).toThrowError(
      EnvValidationError,
    );
  });

  it('rejects local development placeholder credentials when NODE_ENV is production', () => {
    try {
      parseEnv({
        ...exampleEnv,
        NODE_ENV: 'production',
      });
      expect.unreachable('Expected production validation to reject dev placeholders');
    } catch (err) {
      expect(err).toBeInstanceOf(EnvValidationError);
      const fields = (err as EnvValidationError).fields;
      expect(fields['BETTER_AUTH_SECRET']).toBeDefined();
      expect(fields['S3_SECRET_ACCESS_KEY']).toBeDefined();
      expect(fields['DATABASE_URL']).toBeDefined();
    }

    const prodParsed = parseEnv({
      ...exampleEnv,
      NODE_ENV: 'production',
      APP_URL: 'https://audit.example.com',
      BETTER_AUTH_URL: 'https://audit.example.com',
      BETTER_AUTH_SECRET: 's'.repeat(48),
      DATABASE_URL: 'postgresql://prod_user:prod_pwd@db.internal:5432/auditdeck',
      S3_ENDPOINT: 'https://s3.eu-west-1.amazonaws.com',
      S3_ACCESS_KEY_ID: 'AKIAEXAMPLE',
      S3_SECRET_ACCESS_KEY: 'p'.repeat(24),
      S3_FORCE_PATH_STYLE: 'false',
    });

    expect(prodParsed.NODE_ENV).toBe('production');
    expect(prodParsed.S3_FORCE_PATH_STYLE).toBe(false);
  });

  it('keeps README Getting started within 6 commands', () => {
    const readme = readFileSync(path.join(repoRoot, 'README.md'), 'utf8');
    const match = readme.match(/## Getting started[\s\S]*?```bash\r?\n([\s\S]*?)```/);
    expect(match?.[1]).toBeDefined();

    const commands = (match?.[1] ?? '')
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0 && !line.startsWith('#'));

    expect(commands.length).toBeGreaterThan(0);
    expect(commands.length).toBeLessThanOrEqual(6);
  });

  it('parses the PDF rendering mode and render origin used by the deployment paths (PLAN 7.2)', () => {
    const defaults = parseEnv({
      ...exampleEnv,
      REPORT_PDF_MODE: undefined,
      REPORT_RENDER_BASE_URL: undefined,
    });
    expect(defaults.REPORT_PDF_MODE).toBe('inline');
    expect(defaults.REPORT_RENDER_BASE_URL).toBeUndefined();

    const worker = parseEnv({
      ...exampleEnv,
      REPORT_PDF_MODE: 'worker',
      REPORT_RENDER_BASE_URL: 'http://127.0.0.1:3000',
    });
    expect(worker.REPORT_PDF_MODE).toBe('worker');
    expect(worker.REPORT_RENDER_BASE_URL).toBe('http://127.0.0.1:3000');

    expect(parseEnv({ ...exampleEnv, REPORT_PDF_MODE: 'deferred' }).REPORT_PDF_MODE).toBe(
      'deferred',
    );
    expect(() => parseEnv({ ...exampleEnv, REPORT_PDF_MODE: 'lambda' })).toThrow(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...exampleEnv, REPORT_RENDER_BASE_URL: 'not a url' })).toThrow(
      EnvValidationError,
    );
  });

  it('passes every envSchema variable through Turborepo strict mode for dev and test:e2e', () => {
    const turboConfig = JSON.parse(readFileSync(path.join(repoRoot, 'turbo.json'), 'utf8')) as {
      tasks?: Record<string, { passThroughEnv?: string[] }>;
    };
    const devPassThrough = turboConfig.tasks?.['dev']?.passThroughEnv ?? [];
    const e2ePassThrough = turboConfig.tasks?.['test:e2e']?.passThroughEnv ?? [];

    for (const key of envKeys) {
      expect(devPassThrough, `turbo.json dev.passThroughEnv missing ${key}`).toContain(key);
      expect(e2ePassThrough, `turbo.json test:e2e.passThroughEnv missing ${key}`).toContain(key);
    }
  });

  it('keeps the scan server settings off by default and refuses a short token (FR-121)', () => {
    const off = parseEnv({ ...exampleEnv, SCAN_WORKER_TOKEN: '', SCAN_ORG_IDS: '' });
    expect(off.SCAN_WORKER_TOKEN).toBeUndefined();
    expect(off.SCAN_ORG_IDS).toEqual([]);

    const on = parseEnv({
      ...exampleEnv,
      SCAN_WORKER_TOKEN: 'a1'.repeat(32),
      SCAN_ORG_IDS: ' org-1, org-2 ,,',
    });
    expect(on.SCAN_WORKER_TOKEN).toBe('a1'.repeat(32));
    expect(on.SCAN_ORG_IDS).toEqual(['org-1', 'org-2']);

    expect(() => parseEnv({ ...exampleEnv, SCAN_WORKER_TOKEN: 'too-short' })).toThrow(
      EnvValidationError,
    );
  });

  it('treats SCAN_WORKER_PUBLIC_KEY as optional and refuses a private key (FR-126)', () => {
    const read = (value: string) => parseEnv({ ...exampleEnv, SCAN_WORKER_PUBLIC_KEY: value });
    expect(read(' ').SCAN_WORKER_PUBLIC_KEY).toBeUndefined();
    expect(read('A'.repeat(392)).SCAN_WORKER_PUBLIC_KEY).toBe('A'.repeat(392));
    for (const wrong of ['short', `-----BEGIN PRIVATE KEY-----${'A'.repeat(400)}`]) {
      expect(() => read(wrong)).toThrow('SCAN_WORKER_PUBLIC_KEY');
    }
  });

  it('treats SCAN_SOURCE_IP as optional and validates IPv4 syntax when set (FR-120)', () => {
    expect(parseEnv({ ...exampleEnv, SCAN_SOURCE_IP: undefined }).SCAN_SOURCE_IP).toBeUndefined();
    expect(parseEnv({ ...exampleEnv, SCAN_SOURCE_IP: '   ' }).SCAN_SOURCE_IP).toBeUndefined();
    expect(parseEnv({ ...exampleEnv, SCAN_SOURCE_IP: '203.0.113.42' }).SCAN_SOURCE_IP).toBe(
      '203.0.113.42',
    );

    expect(() => parseEnv({ ...exampleEnv, SCAN_SOURCE_IP: '999.0.0.1' })).toThrow(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...exampleEnv, SCAN_SOURCE_IP: 'scan.example.com' })).toThrow(
      EnvValidationError,
    );
    expect(() => parseEnv({ ...exampleEnv, SCAN_SOURCE_IP: '2001:db8::1' })).toThrow(
      EnvValidationError,
    );
  });
});
