import { execFileSync } from 'node:child_process';
import { randomUUID } from 'node:crypto';
import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { PostgreSqlContainer, type StartedPostgreSqlContainer } from '@testcontainers/postgresql';
import pg from 'pg';

import { createPrismaClient, type PrismaClientHandle } from '../../src/client.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const dbPackageRoot = path.resolve(currentDir, '../..');
const prismaCliPath = path.join(dbPackageRoot, 'node_modules/prisma/build/index.js');

export interface IsolatedTestDatabase {
  readonly connectionString: string;
  readonly handle: PrismaClientHandle;
  readonly usingTestcontainers: boolean;
  cleanup(): Promise<void>;
}

export function canRunDatabaseIntegrationTests(): boolean {
  if (Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL)) {
    return true;
  }
  const dockerSockets = [
    '/var/run/docker.sock',
    path.join(process.env.HOME ?? '', '.docker/run/docker.sock'),
    path.join(process.env.HOME ?? '', '.colima/default/docker.sock'),
  ];
  return dockerSockets.some((sock) => sock.length > 0 && existsSync(sock));
}

function withSchemaParam(baseUrl: string, schemaName: string): string {
  const url = new URL(baseUrl);
  url.searchParams.set('schema', schemaName);
  return url.toString();
}

function runPrismaMigrateDeploy(databaseUrl: string): void {
  execFileSync(
    process.execPath,
    [prismaCliPath, 'migrate', 'deploy', '--config', 'prisma.config.ts'],
    {
      cwd: dbPackageRoot,
      env: {
        ...process.env,
        DATABASE_URL: databaseUrl,
      },
      stdio: 'pipe',
    },
  );
}

/**
 * Provides an isolated, freshly migrated PostgreSQL 16 database for integration tests:
 * - When `DATABASE_URL` is set (e.g. CI `postgres:16-alpine` service container or local Postgres)
 *   and `USE_TESTCONTAINERS !== '1'`, creates a dedicated isolated Postgres schema on that instance
 *   and runs `prisma migrate deploy` into it.
 * - Otherwise, boots an ephemeral `postgres:16-alpine` container via `@testcontainers/postgresql`
 *   and runs `prisma migrate deploy` against it.
 */
export async function startIsolatedTestDatabase(): Promise<IsolatedTestDatabase> {
  const envUrl = process.env.DATABASE_URL;
  const forceTestcontainers = process.env.USE_TESTCONTAINERS === '1';

  if (envUrl && !forceTestcontainers) {
    const schemaName = `test_${randomUUID().replace(/-/g, '')}`;
    const adminClient = new pg.Client({ connectionString: envUrl });
    await adminClient.connect();
    await adminClient.query(`CREATE SCHEMA "${schemaName}"`);
    await adminClient.end();

    const scopedUrl = withSchemaParam(envUrl, schemaName);
    runPrismaMigrateDeploy(scopedUrl);
    const handle = createPrismaClient(scopedUrl, { schema: schemaName });

    return {
      connectionString: scopedUrl,
      handle,
      usingTestcontainers: false,
      async cleanup(): Promise<void> {
        await handle.disconnect();
        const dropClient = new pg.Client({ connectionString: envUrl });
        await dropClient.connect();
        await dropClient.query(`DROP SCHEMA IF EXISTS "${schemaName}" CASCADE`);
        await dropClient.end();
      },
    };
  }

  let container: StartedPostgreSqlContainer | null = null;
  container = await new PostgreSqlContainer('postgres:16-alpine')
    .withDatabase('auditdeck_tc')
    .withUsername('auditdeck')
    .withPassword('auditdeck_tc_only')
    .start();

  const tcUrl = withSchemaParam(container.getConnectionUri(), 'public');
  runPrismaMigrateDeploy(tcUrl);
  const handle = createPrismaClient(tcUrl, { schema: 'public' });

  return {
    connectionString: tcUrl,
    handle,
    usingTestcontainers: true,
    async cleanup(): Promise<void> {
      await handle.disconnect();
      if (container) {
        await container.stop();
      }
    },
  };
}
