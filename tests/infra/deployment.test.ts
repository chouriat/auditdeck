import { readFileSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

interface ComposeService {
  image?: string;
  ports?: string[];
  environment?: Record<string, string>;
  command?: string[];
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (rel: string) => readFileSync(path.join(repoRoot, rel), 'utf8');

describe('deployment assets (PLAN 7.2)', () => {
  const compose = parse(read('deploy/vps/docker-compose.yml'), { merge: true }) as {
    name: string;
    services: Record<string, ComposeService>;
  };
  const services = compose.services;

  it('bases the image on the Playwright image matching the locked playwright-core version', () => {
    const lockVersion = /\n {2}playwright-core@(\d+\.\d+\.\d+):/.exec(read('pnpm-lock.yaml'))?.[1];
    expect(lockVersion).toBeDefined();
    const dockerfile = read('Dockerfile');
    expect(dockerfile).toContain(
      `FROM mcr.microsoft.com/playwright:v${lockVersion!}-noble AS base`,
    );
    expect(dockerfile).toMatch(/^USER pwuser$/m);
    expect(dockerfile).toContain('pnpm install --frozen-lockfile');
    // The Expo app ships through EAS: its native toolchain must stay out of the server image.
    expect(dockerfile).toContain("--filter '!@auditdeck/mobile'");
  });

  it('keeps secrets and local state out of the Docker build context', () => {
    const ignore = read('.dockerignore').split(/\r?\n/);
    for (const entry of ['**/node_modules', '.env', '.env.*', '.git', 'deploy/vps/backups']) {
      expect(ignore).toContain(entry);
    }
  });

  it('publishes ports only on Caddy and pins every third-party image', () => {
    for (const [name, svc] of Object.entries(services)) {
      if (name === 'caddy') {
        expect(svc.ports).toEqual(['80:80', '443:443', '443:443/udp']);
      } else {
        expect(svc.ports, `${name} must not publish ports`).toBeUndefined();
      }
      if (svc.image && !svc.image.startsWith('auditdeck:')) {
        expect(svc.image, `${name} image must be pinned`).toMatch(/:[^:]+$/);
        expect(svc.image.endsWith(':latest')).toBe(false);
      }
    }
  });

  it('keeps Chromium out of the public web tier and renders PDFs in the worker over loopback', () => {
    expect(services['web']?.environment?.['REPORT_PDF_MODE']).toBe('deferred');
    expect(services['pdf-worker']?.environment?.['REPORT_PDF_MODE']).toBe('worker');
    expect(services['pdf-worker']?.environment?.['REPORT_RENDER_BASE_URL']).toBe(
      'http://127.0.0.1:3000',
    );
    expect(services['migrate']?.command).toEqual(['node_modules/.bin/prisma', 'migrate', 'deploy']);
    for (const name of ['web', 'pdf-worker']) {
      const env = services[name]?.environment ?? {};
      expect(env['NODE_ENV']).toBe('production');
      expect(env['APP_URL']).toMatch(/^https:\/\//);
      expect(env['S3_ENDPOINT']).toMatch(/^https:\/\//);
      expect(env['TRUSTED_PROXY_HOPS']).toBe('1');
    }
  });

  it('requires every secret from the env file (no defaults) and documents each one', () => {
    const raw = read('deploy/vps/docker-compose.yml');
    const required = [...raw.matchAll(/\$\{([A-Z0-9_]+):\?/g)].map((m) => m[1]!);
    expect(new Set(required)).toEqual(
      new Set([
        'APP_DOMAIN',
        'BETTER_AUTH_SECRET',
        'POSTGRES_USER',
        'POSTGRES_PASSWORD',
        'FILES_DOMAIN',
        'S3_ACCESS_KEY_ID',
        'S3_SECRET_ACCESS_KEY',
        'SMTP_HOST',
        'EMAIL_FROM',
        'ACME_EMAIL',
      ]),
    );
    const example = read('deploy/vps/production.env.example');
    for (const key of required) {
      expect(example, `production.env.example must document ${key}`).toMatch(
        new RegExp(`^${key}=`, 'm'),
      );
    }
    expect(example).toMatch(/^BETTER_AUTH_SECRET=$/m);
    expect(example).toMatch(/^POSTGRES_PASSWORD=$/m);
    expect(example).toMatch(/^S3_SECRET_ACCESS_KEY=$/m);
  });

  it('ships executable, fail-fast backup and restore scripts', () => {
    for (const script of ['backup.sh', 'restore.sh', 'restore-test.sh']) {
      const rel = `deploy/vps/${script}`;
      expect(
        statSync(path.join(repoRoot, rel)).mode & 0o111,
        `${script} must be executable`,
      ).not.toBe(0);
      expect(read(rel)).toContain('set -euo pipefail');
    }
    const backup = read('deploy/vps/backup.sh');
    expect(backup).toContain('pg_dump --format=custom');
    expect(backup).toContain('pg_restore --list');
    expect(backup).toContain('mc mirror');
    expect(read('deploy/vps/restore.sh')).toContain('Type RESTORE to continue');
    // A distinct project name keeps the production stack apart from the dev docker-compose.yml.
    expect(compose.name).toBe('auditdeck-prod');
    for (const script of ['backup.sh', 'restore.sh']) {
      expect(read(`deploy/vps/${script}`)).toContain('auditdeck-prod_default');
    }
  });
});
