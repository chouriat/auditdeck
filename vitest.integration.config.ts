import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { defineConfig } from 'vitest/config';

const dirname = path.dirname(fileURLToPath(import.meta.url));

export default defineConfig({
  resolve: {
    alias: {
      'server-only': path.resolve(dirname, './apps/web/tests/server-only-stub.ts'),
    },
  },
  test: {
    include: [
      'tests/integration/**/*.integration.test.ts',
      'packages/*/tests/**/*.integration.test.ts',
      'apps/*/tests/**/*.integration.test.ts',
    ],
    environment: 'node',
    maxWorkers: 6,
    testTimeout: 30_000,
  },
});
