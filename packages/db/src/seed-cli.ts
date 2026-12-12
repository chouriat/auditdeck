import { existsSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { seedDatabase } from './seed.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));

if (!process.env.DATABASE_URL && typeof process.loadEnvFile === 'function') {
  for (const candidate of [
    path.resolve(currentDir, '../.env'),
    path.resolve(currentDir, '../../../.env'),
  ]) {
    if (existsSync(candidate)) {
      process.loadEnvFile(candidate);
      if (process.env.DATABASE_URL) {
        break;
      }
    }
  }
}

async function main(): Promise<void> {
  const summary = await seedDatabase();
  process.stdout.write(
    `Seed complete: ${summary.systemTemplatesSeeded} templates (${summary.systemTemplateVersionsSeeded} versions), ${summary.systemFrameworksSeeded} frameworks (${summary.systemControlsSeeded} controls), devDemo=${String(summary.devDemoSeeded)}\n`,
  );
}

main().catch((err: unknown) => {
  process.stderr.write(
    `Database seed failed: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exitCode = 1;
});
