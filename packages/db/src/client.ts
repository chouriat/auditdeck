import { PrismaPg } from '@prisma/adapter-pg';
import pg from 'pg';

import { PrismaClient } from './generated/prisma/client.js';

export interface PrismaClientHandle {
  readonly prisma: PrismaClient;
  readonly pool: pg.Pool;
  disconnect(): Promise<void>;
}

const POSTGRES_SCHEMA_IDENTIFIER_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

function extractSchemaFromUrl(connectionString: string): string | undefined {
  try {
    const parsed = new URL(connectionString);
    const schema = parsed.searchParams.get('schema')?.trim();
    return schema && schema.length > 0 ? schema : undefined;
  } catch {
    return undefined;
  }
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

  const resolvedSchema = options?.schema ?? extractSchemaFromUrl(connectionString);
  if (resolvedSchema !== undefined && !POSTGRES_SCHEMA_IDENTIFIER_RE.test(resolvedSchema)) {
    throw new Error(`Invalid PostgreSQL schema identifier: ${resolvedSchema}`);
  }

  // `PrismaPg` only prefixes `schema` on Prisma-generated ORM queries, not on `$queryRaw` /
  // `$executeRaw` (such as `SELECT ... FOR UPDATE`). Setting `-c search_path=<schema>` on the
  // underlying `pg.Pool` ensures raw row-locking SQL and generated queries target the exact same
  // PostgreSQL schema across multi-schema deployments and isolated test suites.
  const pool = new pg.Pool({
    connectionString,
    ...(resolvedSchema ? { options: `-c search_path=${resolvedSchema}` } : {}),
  });
  const adapter = resolvedSchema
    ? new PrismaPg(pool, { schema: resolvedSchema })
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

let sharedHandle: PrismaClientHandle | null = null;
let sharedConnectionString: string | null = null;
const resetListeners = new Set<() => void>();

export function onSharedPrismaReset(listener: () => void): void {
  resetListeners.add(listener);
}

/**
 * Internal singleton `PrismaClientHandle` shared by `getRepositories()` and Better Auth's
 * Prisma adapter inside `@auditdeck/db`. Automatically reconnects if `process.env.DATABASE_URL`
 * changes between isolated test suites.
 */
export function getSharedPrismaHandle(): PrismaClientHandle {
  const currentUrl = process.env.DATABASE_URL ?? '';
  if (sharedHandle !== null && sharedConnectionString === currentUrl) {
    return sharedHandle;
  }
  if (sharedHandle !== null) {
    const stale = sharedHandle;
    sharedHandle = null;
    sharedConnectionString = null;
    for (const listener of resetListeners) {
      listener();
    }
    void stale.disconnect().catch(() => undefined);
  }
  sharedHandle = createPrismaClient(currentUrl);
  sharedConnectionString = currentUrl;
  return sharedHandle;
}

export async function disconnectSharedPrismaHandle(): Promise<void> {
  const active = sharedHandle;
  sharedHandle = null;
  sharedConnectionString = null;
  for (const listener of resetListeners) {
    listener();
  }
  if (active !== null) {
    await active.disconnect();
  }
}
