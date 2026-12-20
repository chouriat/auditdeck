import 'server-only';

import { NextResponse } from 'next/server';

import { can, type PermissionAction, type PermissionContext, type Role } from '@auditdeck/core';

import { env } from '../env';
import {
  BadRequestError,
  ForbiddenError,
  formatApiErrorResponse,
  MfaRequiredError,
  UnauthorizedError,
  withNoStoreHeaders,
  zodErrorToFields,
} from './errors';
import { evaluateCookieCsrf } from './security-headers';
import { isMfaSetupRequired, resolveRequestActor, type AuthenticatedActor } from './session';

import type { z } from 'zod';

export type HandlerAuthMode = boolean | 'required' | 'optional' | 'none';

export type InputSource = 'auto' | 'body' | 'query';

export interface NextRouteContext<TParams extends Record<string, string> = Record<string, string>> {
  readonly params?: Promise<TParams> | TParams;
}

export type InferHandlerInput<TSchema extends z.ZodType | undefined> = TSchema extends z.ZodType
  ? z.output<TSchema>
  : undefined;

export type InferHandlerActor<TAuth extends HandlerAuthMode> = TAuth extends false | 'none'
  ? null
  : TAuth extends 'optional'
    ? AuthenticatedActor | null
    : AuthenticatedActor;

export interface DynamicPermissionRule<
  TParams extends Record<string, string> = Record<string, string>,
> {
  readonly action: PermissionAction;
  readonly getContext?: (args: {
    readonly actor: AuthenticatedActor;
    readonly params: TParams;
    readonly request: Request;
  }) => Promise<PermissionContext> | PermissionContext;
}

export interface HandlerOptions<
  TInputSchema extends z.ZodType | undefined = undefined,
  TAuth extends HandlerAuthMode = 'required',
  TParams extends Record<string, string> = Record<string, string>,
> {
  /**
   * Authentication requirement:
   * - `true` / `'required'` (default): requires valid session + active org membership (401 otherwise)
   * - `'optional'`: resolves actor if signed in, otherwise `actor` is `null`
   * - `false` / `'none'`: skips session lookup (`actor` is `null`)
   */
  readonly auth?: TAuth;
  /**
   * Declarative permission checked via `can(role, action, ctx)` from `@auditdeck/core`
   * before input parsing and service execution (403 `FORBIDDEN` if denied).
   */
  readonly permission?: PermissionAction | DynamicPermissionRule<TParams>;
  /**
   * Zod schema used to validate request input (query parameters on GET/HEAD, JSON body otherwise;
   * override via `inputSource`). Validation failures return 422 `VALIDATION_ERROR` with `fields`.
   */
  readonly input?: TInputSchema;
  readonly inputSource?: InputSource;
  /**
   * When `true`, skips the mandatory MFA gate for `OWNER` / `LEAD_AUDITOR` accounts.
   * Defaults to `false` so all `/api/v1/*` routes enforce FR-2 (`403 MFA_REQUIRED`).
   */
  readonly allowWithoutMfa?: boolean;
}

export interface HandlerContext<
  TInputSchema extends z.ZodType | undefined = undefined,
  TAuth extends HandlerAuthMode = 'required',
  TParams extends Record<string, string> = Record<string, string>,
> {
  readonly request: Request;
  readonly params: TParams;
  readonly actor: InferHandlerActor<TAuth>;
  readonly orgId: TAuth extends false | 'none' | 'optional' ? string | null : string;
  readonly userId: TAuth extends false | 'none' | 'optional' ? string | null : string;
  readonly role: TAuth extends false | 'none' | 'optional' ? Role | null : Role;
  readonly input: InferHandlerInput<TSchemaOrUndefined<TInputSchema>>;
  /**
   * Evaluates `can(role, action, ctx)` inside the handler once resource context is loaded;
   * throws `ForbiddenError` (HTTP 403) when denied.
   */
  authorize(action: PermissionAction, permissionCtx?: PermissionContext): void;
}

type TSchemaOrUndefined<T extends z.ZodType | undefined> = T;

function normalizeAuthMode(auth: HandlerAuthMode | undefined): 'required' | 'optional' | 'none' {
  if (auth === undefined || auth === true || auth === 'required') {
    return 'required';
  }
  if (auth === false || auth === 'none') {
    return 'none';
  }
  return 'optional';
}

function extractQueryRecord(urlString: string): Record<string, string | string[]> {
  const searchParams = new URL(urlString).searchParams;
  const record: Record<string, string | string[]> = {};
  for (const key of new Set(searchParams.keys())) {
    const allValues = searchParams.getAll(key);
    if (allValues.length === 1) {
      record[key] = allValues[0]!;
    } else if (allValues.length > 1) {
      record[key] = allValues;
    }
  }
  return record;
}

async function readRawInput(request: Request, source: InputSource): Promise<unknown> {
  const method = request.method.toUpperCase();
  const resolvedSource =
    source === 'auto' ? (method === 'GET' || method === 'HEAD' ? 'query' : 'body') : source;

  if (resolvedSource === 'query') {
    return extractQueryRecord(request.url);
  }

  const rawText = await request.text();
  if (rawText.trim().length === 0) {
    throw new BadRequestError('Request body must be valid JSON');
  }

  try {
    return JSON.parse(rawText) as unknown;
  } catch {
    throw new BadRequestError('Request body must be valid JSON');
  }
}

function ensureNoStoreOnResponse(result: unknown): NextResponse {
  if (result instanceof NextResponse) {
    return withNoStoreHeaders(result);
  }
  if (result instanceof Response) {
    const headers = new Headers(result.headers);
    const wrapped = new NextResponse(result.body, {
      status: result.status,
      statusText: result.statusText,
      headers,
    });
    return withNoStoreHeaders(wrapped);
  }
  const response = NextResponse.json(result, { status: 200 });
  return withNoStoreHeaders(response);
}

/**
 * Standard `/api/v1/*` route handler wrapper (PLAN 2.3, SPEC §7.2 & §10):
 * 1. Resolves session + active organization + membership (`401 UNAUTHORIZED`)
 * 2. Enforces mandatory MFA for `OWNER` and `LEAD_AUDITOR` (`403 MFA_REQUIRED`)
 * 3. Checks `can(role, permission, ctx)` from `@auditdeck/core` (`403 FORBIDDEN`)
 * 4. Validates input with Zod (`400 BAD_REQUEST` on malformed JSON, `422 VALIDATION_ERROR` with `fields`)
 * 5. Maps `DbError` (`NotFoundError` → 404, `ConflictError` → 409, `RepositoryValidationError` → 422)
 *    and unexpected failures (`500 INTERNAL_ERROR`) to `{ error: { code, message, fields? } }`
 * 6. Attaches `Cache-Control: no-store` to every response
 */
export function handler<
  TInputSchema extends z.ZodType | undefined = undefined,
  TAuth extends HandlerAuthMode = 'required',
  TParams extends Record<string, string> = Record<string, string>,
>(
  options: HandlerOptions<TInputSchema, TAuth, TParams>,
  fn: (ctx: HandlerContext<TInputSchema, TAuth, TParams>) => Promise<unknown> | unknown,
) {
  const authMode = normalizeAuthMode(options.auth);
  const inputSource = options.inputSource ?? 'auto';

  const route = async (
    request: Request,
    routeContext?: NextRouteContext<TParams>,
  ): Promise<NextResponse> => {
    try {
      const csrf = evaluateCookieCsrf({
        method: request.method,
        headers: request.headers,
        appUrl: env.APP_URL,
        nodeEnv: env.NODE_ENV,
        additionalTrustedUrls: [env.BETTER_AUTH_URL],
      });
      if (!csrf.allowed) {
        throw new ForbiddenError('Cross-origin request blocked');
      }

      const resolvedParams = (routeContext?.params ? await routeContext.params : {}) as TParams;

      let actor: AuthenticatedActor | null = null;
      if (authMode !== 'none') {
        actor = await resolveRequestActor(request.headers);
        if (!actor && authMode === 'required') {
          throw new UnauthorizedError();
        }
      }

      if (actor && !options.allowWithoutMfa && isMfaSetupRequired(actor)) {
        throw new MfaRequiredError();
      }

      if (options.permission !== undefined) {
        if (!actor) {
          throw new UnauthorizedError();
        }

        const action =
          typeof options.permission === 'string' ? options.permission : options.permission.action;
        const permissionCtx =
          typeof options.permission === 'object' && options.permission.getContext
            ? await options.permission.getContext({
                actor,
                params: resolvedParams,
                request,
              })
            : undefined;

        if (!can(actor.membership.role, action, permissionCtx)) {
          throw new ForbiddenError();
        }
      }

      let parsedInput: unknown = undefined;
      if (options.input !== undefined) {
        const rawInput = await readRawInput(request, inputSource);
        const validation = options.input.safeParse(rawInput);
        if (!validation.success) {
          return formatApiErrorResponse(validation.error);
        }
        parsedInput = validation.data;
      }

      const authorize = (action: PermissionAction, permissionCtx?: PermissionContext): void => {
        if (!actor) {
          throw new UnauthorizedError();
        }
        if (!can(actor.membership.role, action, permissionCtx)) {
          throw new ForbiddenError();
        }
      };

      const ctx = {
        request,
        params: resolvedParams,
        actor: actor as InferHandlerActor<TAuth>,
        orgId: (actor?.organization.id ?? null) as HandlerContext<
          TInputSchema,
          TAuth,
          TParams
        >['orgId'],
        userId: (actor?.user.id ?? null) as HandlerContext<TInputSchema, TAuth, TParams>['userId'],
        role: (actor?.membership.role ?? null) as HandlerContext<
          TInputSchema,
          TAuth,
          TParams
        >['role'],
        input: parsedInput as InferHandlerInput<TInputSchema>,
        authorize,
      } satisfies HandlerContext<TInputSchema, TAuth, TParams>;

      const result = await fn(ctx);
      return ensureNoStoreOnResponse(result);
    } catch (err) {
      return formatApiErrorResponse(err);
    }
  };

  routeMetadata.set(route, {
    auth: authMode,
    permission:
      options.permission === undefined
        ? null
        : typeof options.permission === 'string'
          ? options.permission
          : options.permission.action,
    input: options.input ?? null,
    inputSource,
    allowWithoutMfa: options.allowWithoutMfa === true,
  });
  return route;
}

/** What `handler()` was configured with, read by the OpenAPI generator (PLAN 8.4). */
export interface RouteMetadata {
  readonly auth: 'required' | 'optional' | 'none';
  readonly permission: PermissionAction | null;
  readonly input: z.ZodType | null;
  readonly inputSource: InputSource;
  readonly allowWithoutMfa: boolean;
}

const routeMetadata = new WeakMap<object, RouteMetadata>();

export function getRouteMetadata(route: unknown): RouteMetadata | null {
  return typeof route === 'function' ? (routeMetadata.get(route) ?? null) : null;
}

export { zodErrorToFields };
