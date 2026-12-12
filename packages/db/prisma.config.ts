import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'prisma/config';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

if (!process.env.DATABASE_URL && typeof process.loadEnvFile === 'function') {
  for (const candidate of [path.join(currentDir, '.env'), path.resolve(currentDir, '../../.env')]) {
    if (existsSync(candidate)) {
      process.loadEnvFile(candidate);
      if (process.env.DATABASE_URL) {
        break;
      }
    }
  }
}

const migrateIdx = process.argv.indexOf('migrate');
const migrateSubcommand = migrateIdx >= 0 ? process.argv[migrateIdx + 1] : undefined;
const requiresLiveDatabase =
  migrateIdx >= 0 &&
  migrateSubcommand !== undefined &&
  ['deploy', 'dev', 'reset', 'status', 'resolve'].includes(migrateSubcommand);

if (requiresLiveDatabase && !process.env.DATABASE_URL) {
  throw new Error('DATABASE_URL environment variable is required to run Prisma migrations.');
}

export default defineConfig({
  schema: 'prisma/schema.prisma',
  migrations: {
    path: 'prisma/migrations',
  },
  datasource: {
    // Allow `prisma validate` and `prisma generate` in secretless CI build jobs while
    // `prisma migrate` enforces an explicit DATABASE_URL above.
    url: process.env.DATABASE_URL ?? 'postgresql://localhost:5432/auditdeck?schema=public',
  },
});
