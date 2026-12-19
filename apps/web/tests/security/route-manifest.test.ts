import { readFileSync } from 'node:fs';

import { describe, expect, it } from 'vitest';

import {
  discoverApiV1Routes,
  dynamicSegments,
  exportedMethods,
  ROUTE_MANIFEST,
  routeFilePath,
} from './route-manifest';

describe('PLAN 7.1 cross-org manifest covers every /api/v1 route', () => {
  const discovered = discoverApiV1Routes();

  it('finds the route tree', () => {
    expect(discovered.length).toBeGreaterThan(50);
  });

  it('has exactly one manifest entry per route file', () => {
    const manifestRoutes = Object.keys(ROUTE_MANIFEST).sort();
    expect(manifestRoutes).toEqual([...discovered].sort());
  });

  it.each(discovered)('%s maps every dynamic segment to a fixture', (route) => {
    const spec = ROUTE_MANIFEST[route]!;
    const segments = dynamicSegments(route);
    if (spec.kind === 'public') {
      expect(spec.reason.length).toBeGreaterThan(10);
      return;
    }
    if (spec.kind === 'collection') {
      expect(segments).toEqual([]);
      return;
    }
    expect(Object.keys(spec.params).sort()).toEqual([...segments].sort());
  });

  it.each(discovered)('%s only declares bodies for methods it exports', (route) => {
    const spec = ROUTE_MANIFEST[route]!;
    if (spec.kind === 'public' || !spec.bodies) {
      return;
    }
    const exported = exportedMethods(readFileSync(routeFilePath(route), 'utf8'));
    for (const method of Object.keys(spec.bodies)) {
      expect(exported).toContain(method);
    }
  });
});
