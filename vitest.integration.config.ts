import { defineConfig } from 'vitest/config';

export default defineConfig({
  test: {
    include: [
      'tests/integration/**/*.integration.test.ts',
      'packages/*/tests/**/*.integration.test.ts',
      'apps/*/tests/**/*.integration.test.ts',
    ],
    environment: 'node',
    testTimeout: 30_000,
  },
});
