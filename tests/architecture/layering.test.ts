import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { ESLint } from 'eslint';
import { describe, expect, it } from 'vitest';

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
const eslint = new ESLint({ cwd: repoRoot });

async function lintSnippet(relativeFilePath: string, code: string) {
  const [result] = await eslint.lintText(code, {
    filePath: path.join(repoRoot, relativeFilePath),
  });
  if (!result) {
    throw new Error(`No ESLint result returned for ${relativeFilePath}`);
  }
  return result.messages;
}

describe('SPEC §7.2 layering rules (no-restricted-imports)', () => {
  it('forbids Node built-ins, React, Prisma, and other packages inside packages/core/src', async () => {
    const forbiddenImports = [
      "import { readFile } from 'node:fs/promises';\n\nexport { readFile };\n",
      "import fs from 'fs';\n\nexport { fs };\n",
      "import { useState } from 'react';\n\nexport { useState };\n",
      "import { PrismaClient } from '@prisma/client';\n\nexport { PrismaClient };\n",
      "import { type OrgScopedQuery } from '@auditdeck/db';\n\nexport type { OrgScopedQuery };\n",
    ];

    for (const snippet of forbiddenImports) {
      const messages = await lintSnippet('packages/core/src/check.ts', snippet);
      expect(
        messages.some((msg) => msg.ruleId === 'no-restricted-imports'),
        `Expected no-restricted-imports error for:\n${snippet}`,
      ).toBe(true);
    }
  });

  it('allows pure TypeScript in packages/core/src and Node fs in packages/core/tests while still blocking db/react in tests', async () => {
    const pureMessages = await lintSnippet(
      'packages/core/src/pure.ts',
      'export const add = (a: number, b: number): number => a + b;\n',
    );
    expect(pureMessages).toEqual([]);

    const testFsMessages = await lintSnippet(
      'packages/core/tests/fixture.test.ts',
      "import { readFileSync } from 'node:fs';\n\nexport { readFileSync };\n",
    );
    expect(testFsMessages).toEqual([]);

    const testDbMessages = await lintSnippet(
      'packages/core/tests/bad.test.ts',
      "import { type OrgScopedQuery } from '@auditdeck/db';\n\nexport type { OrgScopedQuery };\n",
    );
    expect(testDbMessages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);
  });

  it('forbids web, Next.js, React, api-client, and report imports in packages/db', async () => {
    const forbiddenImports = [
      "import { NextResponse } from 'next/server';\n\nexport { NextResponse };\n",
      "import { API_BASE_PATH } from '@auditdeck/api-client';\n\nexport { API_BASE_PATH };\n",
    ];

    for (const snippet of forbiddenImports) {
      const messages = await lintSnippet('packages/db/src/check.ts', snippet);
      expect(messages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);
    }
  });

  it('forbids Prisma and db imports in packages/api-client and packages/report', async () => {
    const apiClientMessages = await lintSnippet(
      'packages/api-client/src/check.ts',
      "import { type OrgScopedQuery } from '@auditdeck/db';\n\nexport type { OrgScopedQuery };\n",
    );
    expect(apiClientMessages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);

    const reportMessages = await lintSnippet(
      'packages/report/src/check.ts',
      "import { PrismaClient } from '@prisma/client';\n\nexport { PrismaClient };\n",
    );
    expect(reportMessages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);
  });

  it('forbids Prisma everywhere in apps/web and forbids @auditdeck/db in UI components/routes, while allowing @auditdeck/db in apps/web/src/server', async () => {
    const pagePrismaMessages = await lintSnippet(
      'apps/web/src/app/page.tsx',
      "import { PrismaClient } from '@prisma/client';\n\nexport { PrismaClient };\n",
    );
    expect(pagePrismaMessages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);

    const componentDbMessages = await lintSnippet(
      'apps/web/src/components/AuditCard.tsx',
      "import { type OrgScopedQuery } from '@auditdeck/db';\n\nexport type { OrgScopedQuery };\n",
    );
    expect(componentDbMessages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);

    for (const nonServerFile of ['apps/web/src/lib/data.ts', 'apps/web/src/hooks/useAudit.ts']) {
      const messages = await lintSnippet(
        nonServerFile,
        "import { type OrgScopedQuery } from '@auditdeck/db';\n\nexport type { OrgScopedQuery };\n",
      );
      expect(
        messages.some((msg) => msg.ruleId === 'no-restricted-imports'),
        `Expected @auditdeck/db to be blocked in ${nonServerFile}`,
      ).toBe(true);
    }

    const serverPrismaMessages = await lintSnippet(
      'apps/web/src/server/services/audit.ts',
      "import { PrismaClient } from '@prisma/client';\n\nexport { PrismaClient };\n",
    );
    expect(serverPrismaMessages.some((msg) => msg.ruleId === 'no-restricted-imports')).toBe(true);

    const validServerMessages = await lintSnippet(
      'apps/web/src/server/services/audit.ts',
      "import { APP_NAME } from '@auditdeck/core';\nimport { type OrgScopedQuery } from '@auditdeck/db';\n\nexport { APP_NAME, type OrgScopedQuery };\n",
    );
    expect(validServerMessages).toEqual([]);
  });

  it('keeps the database and the web app out of the scan server (SCANNING-SPEC 11.3)', async () => {
    for (const source of [
      '@auditdeck/db',
      '@auditdeck/api-client',
      '@prisma/client',
      'pg',
      'better-auth',
      '../../web/src/server/env.js',
      '../../../packages/db/src/index.js',
    ]) {
      const messages = await lintSnippet(
        'apps/scan-worker/src/check.ts',
        `import { something } from '${source}';\n\nexport { something };\n`,
      );
      expect(
        messages.some((msg) => msg.ruleId === 'no-restricted-imports'),
        `Expected ${source} to be blocked in the scan server`,
      ).toBe(true);
    }

    const coreMessages = await lintSnippet(
      'apps/scan-worker/src/check.ts',
      "import { APP_NAME } from '@auditdeck/core';\n\nexport { APP_NAME };\n",
    );
    expect(coreMessages).toEqual([]);
  });

  it('forbids relative imports that reach into another workspace package', async () => {
    const messages = await lintSnippet(
      'packages/core/src/check.ts',
      "import { type OrgScopedQuery } from '../../db/src/index.js';\n\nexport type { OrgScopedQuery };\n",
    );
    expect(messages.some((msg) => msg.ruleId === 'import-x/no-relative-packages')).toBe(true);

    const samePackageMessages = await lintSnippet(
      'packages/core/src/nested/check.ts',
      "import { APP_NAME } from '../index.js';\n\nexport { APP_NAME };\n",
    );
    expect(samePackageMessages).toEqual([]);
  });
});
