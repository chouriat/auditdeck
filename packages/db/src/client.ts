import { PrismaPg } from '@prisma/adapter-pg';
import pg from 'pg';

import { PrismaClient } from './generated/prisma/client.js';

export interface PrismaClientHandle {
  readonly prisma: PrismaClient;
  readonly pool: pg.Pool;
  disconnect(): Promise<void>;
}

/**
 * Internal factory for creating a PostgreSQL-backed `PrismaClient` inside `@auditdeck/db`.
 * Intentionally NOT exported from `packages/db/src/index.ts` so callers outside `@auditdeck/db`
 * cannot run unscoped queries (SPEC §7.2 / NFR-2).
 */
export function createPrismaClient(
  connectionString: string | undefined = process.env.DATABASE_URL,
  options?: { readonly schema?: string },
): PrismaClientHandle {
  if (!connectionString || connectionString.trim().length === 0) {
    throw new Error('DATABASE_URL is required to initialize PrismaClient');
  }

  const pool = new pg.Pool({ connectionString });
  const adapter = options?.schema
    ? new PrismaPg(pool, { schema: options.schema })
    : new PrismaPg(pool);
  const prisma = new PrismaClient({ adapter });

  return {
    prisma,
    pool,
    async disconnect(): Promise<void> {
      await prisma.$disconnect();
      await pool.end();
    },
  };
}
