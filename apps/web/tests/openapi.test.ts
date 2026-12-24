import { readFileSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

import openapiTS, { astToString } from 'openapi-typescript';
import { describe, expect, it } from 'vitest';

import { getRouteMetadata } from '../src/server/handler';
import {
  buildOpenApiDocument,
  OPENAPI_HTTP_METHODS,
  type OpenApiRouteInput,
} from '../src/server/openapi/build-openapi';
import { discoverApiV1Routes, routeFilePath } from './security/route-manifest';

/**
 * PLAN 8.4: the OpenAPI document and the generated client types must match the routes.
 * Regenerate both with `pnpm --filter @auditdeck/web openapi:generate`.
 */
const here = path.dirname(fileURLToPath(import.meta.url));
const DOCUMENT_PATH = path.resolve(here, '../openapi/openapi.json');
const CLIENT_TYPES_PATH = path.resolve(
  here,
  '../../../packages/api-client/src/generated/openapi.ts',
);
const UPDATE = process.env['UPDATE_OPENAPI'] === '1';

const CLIENT_HEADER = `/**
 * Generated from apps/web/openapi/openapi.json by openapi-typescript (PLAN 8.4).
 * Do not edit: run \`pnpm --filter @auditdeck/web openapi:generate\`.
 */

`;

async function collectRoutes(): Promise<OpenApiRouteInput[]> {
  const routes: OpenApiRouteInput[] = [];
  for (const route of discoverApiV1Routes()) {
    // Only the scan server calls these (SCANNING-SPEC 11.2); they are not part of the public API.
    if (route.startsWith('/scan-worker/')) {
      continue;
    }
    const mod = (await import(pathToFileURL(routeFilePath(route)).href)) as Record<string, unknown>;
    const methods: OpenApiRouteInput['methods'] = {};
    for (const method of OPENAPI_HTTP_METHODS) {
      if (typeof mod[method] === 'function') {
        methods[method] = getRouteMetadata(mod[method]);
      }
    }
    routes.push({ path: route, methods });
  }
  return routes;
}

describe('PLAN 8.4 OpenAPI document', () => {
  it('describes every /api/v1 route and is up to date', { timeout: 120_000 }, async () => {
    const routes = await collectRoutes();
    const missingMetadata = routes.flatMap((r) =>
      Object.entries(r.methods)
        .filter(([, meta]) => meta === null)
        .map(([method]) => `${method} ${r.path}`),
    );
    expect(missingMetadata, 'every route method is built with handler()').toEqual([]);

    const document = buildOpenApiDocument(routes, { title: 'AuditDeck API', version: '1' });
    const json = `${JSON.stringify(document, null, 2)}\n`;
    const clientTypes = CLIENT_HEADER + astToString(await openapiTS(document as never));

    if (UPDATE) {
      writeFileSync(DOCUMENT_PATH, json);
      writeFileSync(CLIENT_TYPES_PATH, clientTypes);
    }
    expect(readFileSync(DOCUMENT_PATH, 'utf8'), 'run openapi:generate').toBe(json);
    expect(readFileSync(CLIENT_TYPES_PATH, 'utf8'), 'run openapi:generate').toBe(clientTypes);

    const paths = document['paths'] as Record<string, Record<string, Record<string, unknown>>>;
    expect(paths['/audits/{id}/ai-drafts']?.['post']).toMatchObject({
      'x-permission': 'item.update',
      requestBody: { required: true },
    });
    expect(paths['/openapi.json']?.['get']).toBeDefined();
  });
});
