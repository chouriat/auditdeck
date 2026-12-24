import { defineConfig } from 'vitest/config';

/** Needs Docker and the images of `deploy/scan-server`. Never sends anything to the internet. */
export default defineConfig({
  test: {
    include: ['tests/**/*.docker.test.ts'],
    // Every scan removes the containers of every other scan, so one file and one test at a time.
    fileParallelism: false,
    testTimeout: 180_000,
    hookTimeout: 120_000,
  },
});
