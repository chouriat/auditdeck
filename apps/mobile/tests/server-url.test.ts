import { describe, expect, it } from 'vitest';

import { resolveServerUrl } from '../src/lib/server-url';

describe('resolveServerUrl (SC-07)', () => {
  it('accepts https and normalises to the origin', () => {
    expect(resolveServerUrl('https://auditdeck.org/', false)).toBe('https://auditdeck.org');
    expect(resolveServerUrl(' https://audit.example.com:8443/x ', false)).toBe(
      'https://audit.example.com:8443',
    );
  });

  it('refuses http outside a development build and for non-local hosts', () => {
    expect(() => resolveServerUrl('http://auditdeck.org', false)).toThrow(/https/);
    expect(() => resolveServerUrl('http://auditdeck.org', true)).toThrow(/https/);
    expect(() => resolveServerUrl('http://localhost:3000', false)).toThrow(/https/);
    expect(resolveServerUrl('http://localhost:3000', true)).toBe('http://localhost:3000');
    expect(resolveServerUrl('http://10.0.2.2:3000', true)).toBe('http://10.0.2.2:3000');
  });

  it('refuses empty, malformed and credential-bearing URLs', () => {
    expect(() => resolveServerUrl('', false)).toThrow();
    expect(() => resolveServerUrl('not a url', false)).toThrow();
    expect(() => resolveServerUrl('https://user:pw@auditdeck.org', false)).toThrow(/credentials/);
    expect(() => resolveServerUrl('ftp://auditdeck.org', true)).toThrow(/https/);
  });
});
