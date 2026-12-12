'use client';

import { z } from 'zod';

// Disable Zod v4 JIT `new Function(...)` compilation so strict production CSP
// (`script-src 'self' 'nonce-...' 'strict-dynamic'` without `'unsafe-eval'`)
// never triggers a browser `securitypolicyviolation` event (NFR-1 / PLAN 2.4).
z.config({ jitless: true });

export function CspClientBootstrap(): null {
  return null;
}
