import { z } from 'zod';

import type { RouteMetadata } from '../handler';

/**
 * PLAN 8.4: builds the OpenAPI 3.1 document for `/api/v1` from what every route passed to
 * `handler()`: auth mode, permission and the Zod input schema. Response bodies are described as
 * JSON objects; the error shape is shared by every route.
 *
 * `tests/openapi.test.ts` runs this over every `route.ts` and keeps the committed
 * `openapi/openapi.json` (served at `/api/v1/openapi.json`) and the generated client types in
 * `packages/api-client` up to date.
 */

export const OPENAPI_HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
export type OpenApiHttpMethod = (typeof OPENAPI_HTTP_METHODS)[number];

export interface OpenApiRouteInput {
  /** Next route path, e.g. `/audits/[id]/items`. */
  readonly path: string;
  readonly methods: Partial<Record<OpenApiHttpMethod, RouteMetadata | null>>;
}

type JsonSchema = Record<string, unknown>;

const ERROR_RESPONSES: Readonly<Record<string, string>> = {
  '401': 'Not signed in (`UNAUTHORIZED`).',
  '403': 'Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`).',
  '404': 'Not found in your organization (`NOT_FOUND`).',
  '409': 'Conflicts with the current state, e.g. a locked audit (`CONFLICT`).',
  '422': 'Input failed validation (`VALIDATION_ERROR`, with `fields`).',
  '429': 'Rate limited (`RATE_LIMITED`, with `Retry-After`).',
};

function toOpenApiPath(path: string): string {
  return `${path.replace(/\[([^\]]+)\]/g, '{$1}')}`;
}

function operationId(method: OpenApiHttpMethod, path: string): string {
  const words = path
    .replace(/\[([^\]]+)\]/g, 'by-$1')
    .split(/[^a-zA-Z0-9]+/)
    .filter((w) => w.length > 0);
  return [method.toLowerCase(), ...words.map((w) => w.charAt(0).toUpperCase() + w.slice(1))].join(
    '',
  );
}

function stripSchemaKeyword(schema: JsonSchema): JsonSchema {
  const { $schema: _ignored, ...rest } = schema;
  return rest;
}

/** Zod input schema to JSON Schema (input side, so defaults are optional). */
export function inputJsonSchema(schema: z.ZodType): JsonSchema {
  return stripSchemaKeyword(
    z.toJSONSchema(schema, {
      io: 'input',
      unrepresentable: 'any',
      target: 'draft-2020-12',
    }) as JsonSchema,
  );
}

function queryParameters(schema: JsonSchema): JsonSchema[] {
  const properties = (schema['properties'] ?? {}) as Record<string, JsonSchema>;
  const required = new Set((schema['required'] ?? []) as string[]);
  return Object.entries(properties).map(([name, property]) => ({
    name,
    in: 'query',
    required: required.has(name),
    schema: property,
  }));
}

function usesQuery(method: OpenApiHttpMethod, meta: RouteMetadata): boolean {
  return meta.inputSource === 'query' || (meta.inputSource === 'auto' && method === 'GET');
}

function buildOperation(
  route: OpenApiRouteInput,
  method: OpenApiHttpMethod,
  meta: RouteMetadata | null,
) {
  const pathParams = [...route.path.matchAll(/\[([^\]]+)\]/g)].map((m) => ({
    name: m[1],
    in: 'path',
    required: true,
    schema: { type: 'string' },
  }));
  const tag = route.path.split('/')[1] ?? 'root';

  const operation: Record<string, unknown> = {
    operationId: operationId(method, route.path),
    tags: [tag],
  };

  const parameters: JsonSchema[] = [...pathParams];
  if (meta?.input) {
    const schema = inputJsonSchema(meta.input);
    if (usesQuery(method, meta)) {
      parameters.push(...queryParameters(schema));
    } else {
      operation['requestBody'] = {
        required: true,
        content: { 'application/json': { schema } },
      };
    }
  }
  if (parameters.length > 0) {
    operation['parameters'] = parameters;
  }

  if (meta) {
    operation['security'] =
      meta.auth === 'required'
        ? [{ session: [] }]
        : meta.auth === 'optional'
          ? [{}, { session: [] }]
          : [];
    if (meta.permission) {
      operation['x-permission'] = meta.permission;
    }
    if (meta.auth === 'required' && !meta.allowWithoutMfa) {
      operation['x-mfa'] = 'required for Owner and Lead Auditor accounts';
    }
  }

  const responses: Record<string, unknown> = {
    '200': {
      description: 'Success.',
      content: { 'application/json': { schema: { type: 'object' } } },
    },
  };
  for (const [status, description] of Object.entries(ERROR_RESPONSES)) {
    if (status === '401' && meta?.auth === 'none') continue;
    if (status === '422' && !meta?.input) continue;
    responses[status] = { $ref: `#/components/responses/Error${status}`, description };
  }
  operation['responses'] = responses;
  return operation;
}

export function buildOpenApiDocument(
  routes: readonly OpenApiRouteInput[],
  info: { readonly title: string; readonly version: string },
): Record<string, unknown> {
  const paths: Record<string, Record<string, unknown>> = {};
  for (const route of [...routes].sort((a, b) => a.path.localeCompare(b.path))) {
    const item: Record<string, unknown> = {};
    for (const method of OPENAPI_HTTP_METHODS) {
      if (method in route.methods) {
        item[method.toLowerCase()] = buildOperation(route, method, route.methods[method] ?? null);
      }
    }
    if (Object.keys(item).length > 0) {
      paths[toOpenApiPath(route.path)] = item;
    }
  }

  const errorSchema = {
    type: 'object',
    required: ['error'],
    properties: {
      error: {
        type: 'object',
        required: ['code', 'message'],
        properties: {
          code: { type: 'string' },
          message: { type: 'string' },
          fields: { type: 'object', additionalProperties: { type: 'string' } },
        },
      },
    },
  };

  return {
    openapi: '3.1.0',
    info: {
      title: info.title,
      version: info.version,
      description:
        'AuditDeck REST API. Every route is scoped to the signed-in member\u2019s organization; ids from other organizations answer 404. Mutations from a browser need a same-origin request (CSRF check).',
    },
    servers: [{ url: '/api/v1' }],
    paths,
    components: {
      securitySchemes: {
        session: {
          type: 'apiKey',
          in: 'cookie',
          name: 'better-auth.session_token',
          description:
            'Session cookie set by signing in at /api/auth. Over HTTPS it is named `__Secure-better-auth.session_token`.',
        },
      },
      schemas: { Error: errorSchema },
      responses: Object.fromEntries(
        Object.entries(ERROR_RESPONSES).map(([status, description]) => [
          `Error${status}`,
          {
            description,
            content: { 'application/json': { schema: { $ref: '#/components/schemas/Error' } } },
          },
        ]),
      ),
    },
  };
}
