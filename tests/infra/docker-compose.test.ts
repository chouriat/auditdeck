import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

interface ComposeService {
  image?: string;
  ports?: string[];
  volumes?: string[];
  restart?: string;
  entrypoint?: string | string[];
  command?: string | string[];
  depends_on?: Record<string, { condition?: string }>;
  healthcheck?: {
    test?: string[];
  };
}

interface ComposeFile {
  services?: Record<string, ComposeService>;
  volumes?: Record<string, unknown>;
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');

describe('docker-compose.yml local infrastructure (Task 0.2)', () => {
  const raw = readFileSync(path.join(repoRoot, 'docker-compose.yml'), 'utf8');
  const compose = parse(raw) as ComposeFile;

  it('pins explicit non-latest image tags on every service', () => {
    const services = compose.services ?? {};
    expect(Object.keys(services).sort()).toEqual(['mailpit', 'minio', 'minio-init', 'postgres']);

    for (const [serviceName, svc] of Object.entries(services)) {
      expect(svc.image, `${serviceName} must declare an image`).toBeDefined();
      expect(svc.image, `${serviceName} image must include an explicit tag`).toContain(':');
      expect(
        svc.image?.endsWith(':latest'),
        `${serviceName} must not use :latest (${svc.image})`,
      ).toBe(false);
    }
  });

  it('defines postgres 16+, pgsty/silo, and pinned mailpit services with healthchecks and volumes', () => {
    const services = compose.services ?? {};

    expect(services['postgres']?.image).toMatch(/^postgres:(1[6-9]|[2-9]\d)\b/);
    expect(services['postgres']?.healthcheck?.test?.join(' ')).toContain('pg_isready');

    expect(services['minio']?.image).toMatch(/^pgsty\/silo:RELEASE\./);
    expect(services['minio']?.image).not.toContain('-distroless');
    expect(services['minio']?.healthcheck?.test).toEqual([
      'CMD',
      'curl',
      '-f',
      'http://localhost:9000/minio/health/live',
    ]);

    expect(services['mailpit']?.image).toMatch(/^axllent\/mailpit:v\d+\.\d+\.\d+$/);
    expect(services['mailpit']?.healthcheck?.test).toBeDefined();

    expect(Object.keys(compose.volumes ?? {}).sort()).toEqual([
      'mailpit_data',
      'minio_data',
      'postgres_data',
    ]);
  });

  it('configures minio-init with /bin/sh -c entrypoint to create a private evidence bucket after minio is healthy', () => {
    const init = compose.services?.['minio-init'];
    expect(init?.image).toMatch(/^pgsty\/silo:RELEASE\./);
    expect(init?.image).not.toContain('-distroless');
    expect(init?.restart).toBe('no');
    expect(init?.depends_on?.['minio']?.condition).toBe('service_healthy');
    expect(init?.entrypoint).toEqual(['/bin/sh', '-c']);
    expect(Array.isArray(init?.command)).toBe(true);
    expect((init?.command as string[]).length).toBe(1);

    const script = (init?.command as string[])[0] ?? '';
    expect(script).toContain('mc alias set local http://minio:9000');
    expect(script).toContain('mc mb --ignore-existing');
    expect(script).toContain('mc anonymous set none');
    expect(script).toContain('mc ilm rule add --prefix "uploads/" --expire-days 1');
  });

  it('binds all published host ports strictly to 127.0.0.1', () => {
    const services = compose.services ?? {};
    const allPorts = Object.values(services).flatMap((svc) => svc.ports ?? []);
    expect(allPorts.length).toBeGreaterThanOrEqual(5);

    for (const mapping of allPorts) {
      expect(mapping.startsWith('127.0.0.1:'), `Port must bind 127.0.0.1: ${mapping}`).toBe(true);
    }
  });
});
