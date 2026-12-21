import { defineConfig } from 'vitest/config';

// Unit tests for the platform-independent parts of the app (src/lib). Native modules are
// injected, so these run in Node: SQLite through node:sqlite, fetch through fakes.
export default defineConfig({
  test: {
    include: ['tests/**/*.test.ts'],
    environment: 'node',
  },
});
