import 'server-only';

import { NextResponse } from 'next/server';
import { ZodError } from 'zod';

import { DbError } from '@auditdeck/db';

import {
  applySecurityHeaders,
  buildContentSecurityPolicy,
  generateCspNonce,
} from './security-headers';

export type ApiErrorCode =
  | 'BAD_REQUEST'
  | 'UNAUTHORIZED'
  | 'FORBIDDEN'
  | 'MFA_REQUIRED'
  | 'NOT_FOUND'
  | 'CONFLICT'
  | 'VALIDATION_ERROR'
  | 'RATE_LIMITED'
  | 'SERVICE_UNAVAILABLE'
  | 'INTERNAL_ERROR';

export interface ApiErrorBody {
  readonly error: {
    readonly code: ApiErrorCode;
    readonly message: string;
    readonly fields?: Readonly<Record<string, string>>;
  };
}

export class ApiError extends Error {
  public readonly code: ApiErrorCode;
  public readonly status: number;
  public readonly fields?: Readonly<Record<string, string>>;
  public readonly headers?: Readonly<Record<string, string>>;

  constructor(options: {
    readonly code: ApiErrorCode;
    readonly status: number;
    readonly message: string;
    readonly fields?: Readonly<Record<string, string>> | undefined;
    readonly headers?: Readonly<Record<string, string>> | undefined;
  }) {
    super(options.message);
    this.name = 'ApiError';
    this.code = options.code;
    this.status = options.status;
    if (options.fields !== undefined) {
      this.fields = Object.freeze({ ...options.fields });
    }
    if (options.headers !== undefined) {
      this.headers = Object.freeze({ ...options.headers });
    }
  }
}

export class BadRequestError extends ApiError {
  constructor(message = 'Malformed request') {
    super({ code: 'BAD_REQUEST', status: 400, message });
    this.name = 'BadRequestError';
  }
}

export class UnauthorizedError extends ApiError {
  constructor(message = 'Authentication required') {
    super({ code: 'UNAUTHORIZED', status: 401, message });
    this.name = 'UnauthorizedError';
  }
}

export class ForbiddenError extends ApiError {
  constructor(message = 'You do not have permission to perform this action') {
    super({ code: 'FORBIDDEN', status: 403, message });
    this.name = 'ForbiddenError';
  }
}

export class MfaRequiredError extends ApiError {
  constructor(
    message = 'Multi-factor authentication is required for Owner and Lead Auditor accounts',
  ) {
    super({ code: 'MFA_REQUIRED', status: 403, message });
    this.name = 'MfaRequiredError';
  }
}

export class RateLimitedError extends ApiError {
  public readonly retryAfterSeconds: number;

  constructor(
    retryAfterSeconds: number,
    message = 'Too many requests. Please wait before trying again.',
  ) {
    const cleanRetry = Math.max(1, Math.ceil(retryAfterSeconds));
    super({
      code: 'RATE_LIMITED',
      status: 429,
      message,
      headers: { 'Retry-After': String(cleanRetry) },
    });
    this.name = 'RateLimitedError';
    this.retryAfterSeconds = cleanRetry;
  }
}

export function zodErrorToFields(error: ZodError): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const issue of error.issues) {
    const pathKey = issue.path.length > 0 ? issue.path.map(String).join('.') : '_root';
    if (!Object.hasOwn(fields, pathKey)) {
      fields[pathKey] = issue.message;
    }
  }
  return fields;
}

function applyFallbackApiSecurityHeaders(headers: Headers): void {
  const nodeEnv = process.env.NODE_ENV ?? 'development';
  const appUrl = process.env.APP_URL ?? '';
  const existingCsp = headers.get('Content-Security-Policy');
  const csp =
    existingCsp && existingCsp.trim().length > 0
      ? existingCsp
      : buildContentSecurityPolicy({ nonce: generateCspNonce(), nodeEnv });

  applySecurityHeaders(headers, {
    nodeEnv,
    appUrl,
    csp,
  });
}

export function withNoStoreHeaders(response: NextResponse): NextResponse {
  response.headers.set('Cache-Control', 'no-store');
  applyFallbackApiSecurityHeaders(response.headers);
  return response;
}

export function createErrorResponse(
  status: number,
  code: ApiErrorCode,
  message: string,
  options?: {
    readonly fields?: Readonly<Record<string, string>> | undefined;
    readonly headers?: Readonly<Record<string, string>> | undefined;
  },
): NextResponse<ApiErrorBody> {
  const body: ApiErrorBody = {
    error: {
      code,
      message,
      ...(options?.fields && Object.keys(options.fields).length > 0
        ? { fields: options.fields }
        : {}),
    },
  };

  const response = NextResponse.json(body, { status });
  response.headers.set('Cache-Control', 'no-store');
  applyFallbackApiSecurityHeaders(response.headers);
  if (options?.headers) {
    for (const [headerName, headerValue] of Object.entries(options.headers)) {
      response.headers.set(headerName, headerValue);
    }
  }
  return response;
}

/**
 * Maps known domain, validation, and database errors into the SPEC §10 JSON error envelope
 * `{ error: { code, message, fields? } }` with `Cache-Control: no-store`.
 * Unknown errors return a generic 500 without leaking internal details.
 */
export function formatApiErrorResponse(err: unknown): NextResponse<ApiErrorBody> {
  if (err instanceof ApiError) {
    return createErrorResponse(err.status, err.code, err.message, {
      fields: err.fields,
      headers: err.headers,
    });
  }

  if (err instanceof ZodError) {
    return createErrorResponse(422, 'VALIDATION_ERROR', 'Request validation failed', {
      fields: zodErrorToFields(err),
    });
  }

  if (err instanceof DbError) {
    return createErrorResponse(err.status, err.code, err.message, {
      fields: err.fields,
    });
  }

  return createErrorResponse(500, 'INTERNAL_ERROR', 'An unexpected error occurred');
}
