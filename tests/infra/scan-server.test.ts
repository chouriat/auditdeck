import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';
import { parse } from 'yaml';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const read = (rel: string) => readFileSync(path.join(repoRoot, rel), 'utf8');

interface Service {
  image?: string;
  ports?: string[];
  profiles?: string[];
  environment?: Record<string, string>;
}

describe('scan server assets (SCANNING-SPEC 11.3)', () => {
  const compose = parse(read('deploy/scan-server/docker-compose.yml')) as {
    services: Record<string, Service>;
  };
  const example = read('deploy/scan-server/scan-server.env.example');

  it('gives the scan program its own settings and no keys to customer data', () => {
    const settings = Object.keys(compose.services['worker']?.environment ?? {});
    for (const name of ['AUDITDECK_URL', 'SCAN_WORKER_TOKEN', 'SCAN_SOURCE_IP']) {
      expect(settings).toContain(name);
    }
    for (const name of settings) {
      expect(name).not.toMatch(/DATABASE|S3_|BETTER_AUTH|SMTP|POSTGRES/);
      expect(example, `${name} must be in the example file`).toMatch(new RegExp(`^${name}=`, 'm'));
    }
    expect(example).toMatch(/^SCAN_WORKER_TOKEN=$/m);
    expect(example).toMatch(/^SCAN_WORKER_PRIVATE_KEY=$/m);
  });

  it('keeps the private key away from AuditDeck', () => {
    for (const file of [
      '.env.example',
      'turbo.json',
      'docker-compose.coolify.yml',
      'deploy/vps/docker-compose.yml',
      'deploy/vps/production.env.example',
    ]) {
      expect(read(file), file).toContain('SCAN_WORKER_PUBLIC_KEY');
      expect(read(file), file).not.toContain('SCAN_WORKER_PRIVATE_KEY');
    }
  });

  it('opens no port, and starts only the scan program by itself', () => {
    for (const [name, service] of Object.entries(compose.services)) {
      expect(service.ports, `${name} must not publish ports`).toBeUndefined();
      expect(service.profiles).toEqual(name === 'worker' ? undefined : ['tools']);
    }
  });

  it('pins every image by digest and never copies its settings into an image', () => {
    const files = [
      'worker.Dockerfile',
      ...['gate', 'nuclei', 'zap', 'naabu'].map((name) => `images/${name}/Dockerfile`),
    ];
    for (const file of files) {
      const bases = read(`deploy/scan-server/${file}`).match(/^FROM .+$/gm) ?? [];
      expect(bases.length).toBeGreaterThan(0);
      for (const base of bases) {
        expect(base, file).toMatch(/@sha256:[0-9a-f]{64}/);
      }
    }
    expect(read('.dockerignore').split(/\r?\n/)).toContain('deploy/scan-server/.env');
  });
});
