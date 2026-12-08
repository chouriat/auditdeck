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
  entrypoint?: string;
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

  it('defines postgres 16+, minio, minio-init, and mailpit services with named volumes', () => {
    const services = compose.services ?? {};
    expect(Object.keys(services).sort()).toEqual(['mailpit', 'minio', 'minio-init', 'postgres']);

    expect(services['postgres']?.image).toMatch(/^postgres:(1[6-9]|[2-9]\d)\b/);
    expect(services['postgres']?.healthcheck?.test?.join(' ')).toContain('pg_isready');

    expect(services['minio']?.image).toMatch(/^minio\/minio:/);
    expect(services['minio']?.healthcheck?.test).toBeDefined();

    expect(services['mailpit']?.image).toMatch(/^axllent\/mailpit:/);
    expect(services['mailpit']?.healthcheck?.test).toBeDefined();

    expect(Object.keys(compose.volumes ?? {}).sort()).toEqual([
      'mailpit_data',
      'minio_data',
      'postgres_data',
    ]);
  });

  it('configures minio-init to wait for healthy minio and create a private evidence bucket', () => {
    const init = compose.services?.['minio-init'];
    expect(init?.image).toMatch(/^minio\/mc:/);
    expect(init?.restart).toBe('no');
    expect(init?.depends_on?.['minio']?.condition).toBe('service_healthy');
    expect(init?.entrypoint).toContain('mc mb --ignore-existing');
    expect(init?.entrypoint).toContain('mc anonymous set none');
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
