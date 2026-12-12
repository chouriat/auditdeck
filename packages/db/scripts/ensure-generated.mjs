import { execSync } from 'node:child_process';
import { existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const pkgRoot = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const generatedClientPath = resolve(pkgRoot, 'src/generated/prisma/client.ts');

// When run via Turborepo, `db:generate` executes first so `generatedClientPath` already exists
// and parallel `build` / `typecheck` tasks never collide. When `@auditdeck/db` is built standalone,
// this generates the Prisma Client automatically on a fresh checkout.
if (!existsSync(generatedClientPath)) {
  execSync('prisma generate', { cwd: pkgRoot, stdio: 'inherit' });
}
