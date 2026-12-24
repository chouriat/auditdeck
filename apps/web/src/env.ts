import 'server-only';

import { z } from 'zod';

import { APP_NAME as DEFAULT_APP_NAME, parseIpv4 } from '@auditdeck/core';

const optionalNonEmptyString = z
  .string()
  .optional()
  .transform((val) => {
    const trimmed = val?.trim();
    return trimmed && trimmed.length > 0 ? trimmed : undefined;
  });

const baseEnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  APP_NAME: z.string().trim().min(1, 'APP_NAME cannot be empty').default(DEFAULT_APP_NAME),
  APP_URL: z.url({ error: 'APP_URL must be a valid URL' }),
  /** Reverse proxies that append to X-Forwarded-For (0 = none); read by `server/rate-limit.ts`. */
  TRUSTED_PROXY_HOPS: z
    .string()
    .trim()
    .regex(/^\d+$/, 'TRUSTED_PROXY_HOPS must be an integer between 0 and 10')
    .default('1')
    .transform((val) => Number(val))
    .pipe(z.number().int().min(0).max(10)),

  DATABASE_URL: z
    .string({ error: 'DATABASE_URL is required' })
    .trim()
    .min(1, 'DATABASE_URL is required')
    .refine(
      (val) => {
        try {
          const parsed = new URL(val);
          return parsed.protocol === 'postgresql:' || parsed.protocol === 'postgres:';
        } catch {
          return false;
        }
      },
      { message: 'DATABASE_URL must be a valid postgresql:// or postgres:// URL' },
    ),

  BETTER_AUTH_SECRET: z
    .string({ error: 'BETTER_AUTH_SECRET is required' })
    .min(32, 'BETTER_AUTH_SECRET must be at least 32 characters'),
  BETTER_AUTH_URL: z.url({ error: 'BETTER_AUTH_URL must be a valid URL' }),

  S3_ENDPOINT: z.url({ error: 'S3_ENDPOINT must be a valid URL' }),
  S3_REGION: z.string().trim().min(1, 'S3_REGION cannot be empty').default('us-east-1'),
  S3_BUCKET: z.string({ error: 'S3_BUCKET is required' }).trim().min(1, 'S3_BUCKET is required'),
  S3_ACCESS_KEY_ID: z
    .string({ error: 'S3_ACCESS_KEY_ID is required' })
    .trim()
    .min(1, 'S3_ACCESS_KEY_ID is required'),
  S3_SECRET_ACCESS_KEY: z
    .string({ error: 'S3_SECRET_ACCESS_KEY is required' })
    .min(8, 'S3_SECRET_ACCESS_KEY must be at least 8 characters'),
  S3_FORCE_PATH_STYLE: z
    .enum(['true', 'false'])
    .default('false')
    .transform((val) => val === 'true'),

  SMTP_HOST: z.string({ error: 'SMTP_HOST is required' }).trim().min(1, 'SMTP_HOST is required'),
  SMTP_PORT: z
    .string({ error: 'SMTP_PORT is required' })
    .trim()
    .regex(/^\d+$/, 'SMTP_PORT must be an integer between 1 and 65535')
    .transform((val) => Number(val))
    .pipe(z.number().int().min(1).max(65535)),
  SMTP_USER: optionalNonEmptyString,
  SMTP_PASSWORD: optionalNonEmptyString,
  EMAIL_FROM: z.email({ error: 'EMAIL_FROM must be a valid email address' }),

  /**
   * Where report PDFs are rendered (docs/DEPLOYMENT.md):
   * - `inline`: the web process launches Chromium on publish and on first download (default).
   * - `deferred`: the web process never launches Chromium; a separate worker renders PDFs and
   *   downloads answer 503 + Retry-After until the file exists (serverless hosts such as Vercel).
   * - `worker`: like `inline`, and also sweeps the database for published reports without a PDF.
   */
  REPORT_PDF_MODE: z.enum(['inline', 'deferred', 'worker']).default('inline'),
  /**
   * Origin the PDF renderer loads `/api/v1/reports/:id/html` from. Defaults to APP_URL; a worker
   * sets it to its own loopback address (e.g. http://127.0.0.1:3000) so it renders locally.
   */
  REPORT_RENDER_BASE_URL: optionalNonEmptyString.pipe(
    z.url({ error: 'REPORT_RENDER_BASE_URL must be a valid URL' }).optional(),
  ),

  /**
   * AI assist (FR-82). `none` (default) turns it off for every org; `anthropic` sends finding text
   * (never evidence) to the Claude API for orgs that switch AI assist on in their settings.
   */
  AI_PROVIDER: z.enum(['none', 'anthropic']).default('none'),
  ANTHROPIC_API_KEY: optionalNonEmptyString,
  /** Model id for AI assist drafts. Defaults to the provider's default model. */
  AI_MODEL: optionalNonEmptyString,

  /**
   * Fixed outbound IPv4 address of the separate built-in scan server (FR-120 / docs/DEPLOYMENT.md).
   * Optional; when set, enabling automated scanning offers to add this IP to Rules of Engagement source IPs.
   */
  SCAN_SOURCE_IP: optionalNonEmptyString.refine(
    (val) => val === undefined || parseIpv4(val) !== null,
    {
      message: 'SCAN_SOURCE_IP must be a valid IPv4 address',
    },
  ),
  /**
   * Shared secret of the scan server (FR-121). Without it the `/api/v1/scan-worker` routes answer
   * 404 and nobody can scan.
   */
  SCAN_WORKER_TOKEN: optionalNonEmptyString.refine((val) => val === undefined || val.length >= 43, {
    message: 'SCAN_WORKER_TOKEN must hold at least 32 random bytes (openssl rand -hex 32)',
  }),
  /**
   * RSA public key of the scan server (FR-126). Without it nobody can scan behind a login. The
   * private key exists only on the scan server.
   */
  SCAN_WORKER_PUBLIC_KEY: optionalNonEmptyString.refine(
    (val) => val === undefined || (val.length >= 300 && !val.includes('PRIVATE')),
    {
      message:
        'SCAN_WORKER_PUBLIC_KEY must hold the RSA public key of the scan server (docs/DEPLOYMENT.md)',
    },
  ),
  /**
   * Comma-separated ids of the organizations that may scan (FR-121). Empty by default, because
   * anyone can sign up. Nothing in the app can change it.
   */
  SCAN_ORG_IDS: optionalNonEmptyString.transform((val): readonly string[] =>
    (val ?? '')
      .split(',')
      .map((id) => id.trim())
      .filter((id) => id.length > 0),
  ),
});

export const envKeys = Object.keys(baseEnvSchema.shape) as ReadonlyArray<
  keyof z.infer<typeof baseEnvSchema>
>;

export const envSchema = baseEnvSchema.superRefine((data, ctx) => {
  if (data.AI_PROVIDER === 'anthropic' && data.ANTHROPIC_API_KEY === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['ANTHROPIC_API_KEY'],
      message: 'ANTHROPIC_API_KEY is required when AI_PROVIDER is anthropic',
    });
  }

  if (data.NODE_ENV !== 'production') {
    return;
  }

  const lowerSecret = data.BETTER_AUTH_SECRET.toLowerCase();
  if (lowerSecret.includes('change-me') || lowerSecret.includes('local-dev')) {
    ctx.addIssue({
      code: 'custom',
      path: ['BETTER_AUTH_SECRET'],
      message: 'BETTER_AUTH_SECRET cannot use a development placeholder in production',
    });
  }

  if (data.S3_ACCESS_KEY_ID === 'minioadmin' || data.S3_SECRET_ACCESS_KEY === 'minioadmin') {
    ctx.addIssue({
      code: 'custom',
      path: ['S3_SECRET_ACCESS_KEY'],
      message: 'Default MinIO development credentials cannot be used in production',
    });
  }

  if (data.DATABASE_URL.includes('auditdeck:auditdeck@')) {
    ctx.addIssue({
      code: 'custom',
      path: ['DATABASE_URL'],
      message: 'Default local development database credentials cannot be used in production',
    });
  }
});

export type Env = Readonly<z.infer<typeof envSchema>>;

export class EnvValidationError extends Error {
  public readonly fields: Readonly<Record<string, readonly string[]>>;

  constructor(fields: Record<string, string[]>) {
    const lines = Object.entries(fields).map(
      ([key, messages]) => `  - ${key}: ${messages.join('; ')}`,
    );
    super(`Invalid environment configuration:\n${lines.join('\n')}`);
    this.name = 'EnvValidationError';
    this.fields = fields;
  }
}

export function parseEnv(raw: Record<string, string | undefined>): Env {
  if (typeof window !== 'undefined') {
    throw new Error('Server environment configuration cannot be accessed in browser bundles.');
  }

  const result = envSchema.safeParse(raw);
  if (!result.success) {
    const fields: Record<string, string[]> = {};
    for (const issue of result.error.issues) {
      const key = issue.path.length > 0 ? issue.path.join('.') : '_root';
      const existing = fields[key] ?? [];
      existing.push(issue.message);
      fields[key] = existing;
    }
    throw new EnvValidationError(fields);
  }

  return Object.freeze(result.data);
}

let cachedEnv: Env | undefined;

export function getEnv(): Env {
  if (!cachedEnv) {
    cachedEnv = parseEnv(process.env);
  }
  return cachedEnv;
}

/** Drops the parsed env so the next read re-parses `process.env` (tests that switch modes). */
export function resetEnvCacheForTesting(): void {
  cachedEnv = undefined;
}

export const env: Env = new Proxy({} as Env, {
  get(_target, prop) {
    if (typeof prop === 'symbol') {
      return undefined;
    }
    return getEnv()[prop as keyof Env];
  },
  ownKeys() {
    return Reflect.ownKeys(getEnv());
  },
  getOwnPropertyDescriptor(_target, prop) {
    return Reflect.getOwnPropertyDescriptor(getEnv(), prop);
  },
});
