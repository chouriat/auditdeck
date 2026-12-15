import { z } from 'zod';

/** Maximum allowed lifetime of an expiring report share link in days (SPEC FR-62, PLAN 6.4). */
export const MAX_SHARE_LINK_EXPIRY_DAYS = 30;

/** Default lifetime in days when creating a report share link without explicit expiry. */
export const DEFAULT_SHARE_LINK_EXPIRY_DAYS = 7;

/** Byte length of the random share-link bearer token (PLAN 6.4: random 32-byte token). */
export const SHARE_LINK_TOKEN_BYTES = 32;

/** Hex string length of a 32-byte random share-link token (64 hex characters). */
export const SHARE_LINK_TOKEN_HEX_LENGTH = SHARE_LINK_TOKEN_BYTES * 2;

const MS_PER_DAY = 86_400_000;
const SHARE_LINK_TOKEN_HEX_PATTERN = /^[0-9a-f]{64}$/i;

/**
 * Validates a 32-byte random share-link bearer token encoded as 64 hexadecimal characters (PLAN 6.4).
 */
export const ShareLinkTokenSchema = z
  .string()
  .trim()
  .regex(SHARE_LINK_TOKEN_HEX_PATTERN, 'Invalid share link token')
  .transform((token) => token.toLowerCase());

export const ShareLinkStatusValues = ['ACTIVE', 'EXPIRED', 'REVOKED'] as const;
export const ShareLinkStatusSchema = z.enum(ShareLinkStatusValues);
export type ShareLinkStatus = z.infer<typeof ShareLinkStatusSchema>;

/**
 * Request payload for `POST /api/v1/reports/:id/share-links` (SPEC FR-62, §10 & PLAN 6.4).
 * Callers may supply either `expiresInDays` (`1..30`) or an ISO-8601 `expiresAt` timestamp
 * (`> now` and `<= now + 30 days`), or omit both to use `DEFAULT_SHARE_LINK_EXPIRY_DAYS` (7 days).
 */
export const CreateShareLinkInputSchema = z
  .strictObject({
    expiresInDays: z
      .number()
      .int('Expiry days must be a whole number')
      .min(1, 'Expiry must be at least 1 day')
      .max(
        MAX_SHARE_LINK_EXPIRY_DAYS,
        `Share link expiry cannot exceed ${MAX_SHARE_LINK_EXPIRY_DAYS} days`,
      )
      .optional(),
    expiresAt: z
      .string()
      .trim()
      .datetime({ offset: true, message: 'expiresAt must be a valid ISO-8601 datetime' })
      .optional(),
  })
  .superRefine((val, ctx) => {
    if (val.expiresInDays !== undefined && val.expiresAt !== undefined) {
      ctx.addIssue({
        code: z.ZodIssueCode.custom,
        path: ['expiresAt'],
        message: 'Specify either expiresInDays or expiresAt, not both',
      });
    }
  });

export type CreateShareLinkRequestInput = z.infer<typeof CreateShareLinkInputSchema>;

/**
 * Request payload for `PUT /api/v1/audits/:id/viewers` granting or revoking organization `VIEWER`
 * member access to a published audit report and its Next Steps tracker (SPEC §2, FR-62 & PLAN 6.4).
 */
export const UpdateAuditViewersInputSchema = z.strictObject({
  viewerUserIds: z
    .array(z.string().trim().min(1, 'Viewer user ID must not be empty').max(128))
    .max(100, 'Cannot share with more than 100 Viewer members at once'),
});

export type UpdateAuditViewersInput = z.infer<typeof UpdateAuditViewersInputSchema>;

export type ResolvedShareLinkExpiry =
  | {
      readonly ok: true;
      readonly expiresAt: Date;
    }
  | {
      readonly ok: false;
      readonly field: 'expiresInDays' | 'expiresAt';
      readonly message: string;
    };

/**
 * Computes and validates the `expiresAt` timestamp for a new share link against `now`,
 * enforcing `0 < expiresAt - now <= 30 days` (SPEC FR-62 & PLAN 6.4).
 */
export function resolveShareLinkExpiresAt(
  input: CreateShareLinkRequestInput | undefined,
  now: Date = new Date(),
): ResolvedShareLinkExpiry {
  const nowMs = now.getTime();
  const maxAllowedMs = nowMs + MAX_SHARE_LINK_EXPIRY_DAYS * MS_PER_DAY;

  if (input?.expiresAt !== undefined) {
    const parsedMs = Date.parse(input.expiresAt);
    if (Number.isNaN(parsedMs)) {
      return {
        ok: false,
        field: 'expiresAt',
        message: 'expiresAt must be a valid ISO-8601 datetime',
      };
    }
    if (parsedMs <= nowMs) {
      return {
        ok: false,
        field: 'expiresAt',
        message: 'Share link expiry must be in the future',
      };
    }
    if (parsedMs > maxAllowedMs) {
      return {
        ok: false,
        field: 'expiresAt',
        message: `Share link expiry cannot exceed ${MAX_SHARE_LINK_EXPIRY_DAYS} days from now`,
      };
    }
    return {
      ok: true,
      expiresAt: new Date(parsedMs),
    };
  }

  const days = input?.expiresInDays ?? DEFAULT_SHARE_LINK_EXPIRY_DAYS;
  if (!Number.isInteger(days) || days < 1 || days > MAX_SHARE_LINK_EXPIRY_DAYS) {
    return {
      ok: false,
      field: 'expiresInDays',
      message: `Share link expiry must be between 1 and ${MAX_SHARE_LINK_EXPIRY_DAYS} days`,
    };
  }

  return {
    ok: true,
    expiresAt: new Date(nowMs + days * MS_PER_DAY),
  };
}

/**
 * Classifies a `ShareLink` row as `REVOKED`, `EXPIRED`, or `ACTIVE` at reference instant `now`.
 */
export function evaluateShareLinkStatus(
  link: {
    readonly expiresAt: Date | string;
    readonly revokedAt: Date | string | null | undefined;
  },
  now: Date = new Date(),
): ShareLinkStatus {
  if (link.revokedAt !== null && link.revokedAt !== undefined) {
    return 'REVOKED';
  }
  const expiresMs =
    link.expiresAt instanceof Date ? link.expiresAt.getTime() : Date.parse(link.expiresAt);
  if (Number.isNaN(expiresMs) || expiresMs <= now.getTime()) {
    return 'EXPIRED';
  }
  return 'ACTIVE';
}
