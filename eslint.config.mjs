import { builtinModules } from 'node:module';

import js from '@eslint/js';
import eslintConfigPrettier from 'eslint-config-prettier';
import { createNodeResolver, importX } from 'eslint-plugin-import-x';
import tseslint from 'typescript-eslint';

const nodeBuiltins = Array.from(new Set(builtinModules.map((mod) => mod.replace(/^node:/, ''))));

const coreRestrictedPatterns = [
  {
    group: [
      '@auditdeck/db',
      '@auditdeck/db/**',
      '@auditdeck/web',
      '@auditdeck/web/**',
      '@auditdeck/api-client',
      '@auditdeck/api-client/**',
      '@auditdeck/report',
      '@auditdeck/report/**',
      '**/packages/db/**',
      '**/packages/api-client/**',
      '**/packages/report/**',
      '**/apps/**',
    ],
    message: 'packages/core must not import other workspace packages or apps (SPEC §7.2).',
  },
  {
    group: [
      '@prisma/client',
      '@prisma/client/**',
      'prisma',
      'react',
      'react/**',
      'react-dom',
      'react-dom/**',
      'next',
      'next/**',
    ],
    message: 'packages/core must remain framework- and ORM-agnostic (SPEC §7.2).',
  },
];

const webPrismaRestrictedPatterns = [
  {
    group: ['@prisma/client', '@prisma/client/**', 'prisma', '**/packages/db/src/**'],
    message:
      'apps/web must not import Prisma directly; use org-scoped repositories via apps/web/src/server services (SPEC §7.2).',
  },
];

export default tseslint.config(
  {
    ignores: [
      '**/node_modules/**',
      '**/dist/**',
      '**/.next/**',
      '**/out/**',
      '**/.turbo/**',
      '**/coverage/**',
      '**/playwright-report/**',
      '**/test-results/**',
      '**/next-env.d.ts',
      '**/packages/db/src/generated/**',
      '**/packages/api-client/src/generated/**',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    plugins: {
      'import-x': importX,
    },
    settings: {
      // Resolve TypeScript sources behind NodeNext `.js` specifiers so import-x rules
      // (notably no-relative-packages) can see which workspace package a path lands in.
      'import-x/resolver-next': [
        createNodeResolver({
          extensions: ['.ts', '.tsx', '.mts', '.cts', '.js', '.jsx', '.mjs', '.cjs', '.json'],
          extensionAlias: {
            '.js': ['.ts', '.tsx', '.js'],
            '.mjs': ['.mts', '.mjs'],
            '.cjs': ['.cts', '.cjs'],
          },
        }),
      ],
    },
    rules: {
      '@typescript-eslint/consistent-type-imports': [
        'error',
        { prefer: 'type-imports', fixStyle: 'inline-type-imports' },
      ],
      '@typescript-eslint/no-explicit-any': 'error',
      '@typescript-eslint/no-unused-vars': [
        'error',
        { argsIgnorePattern: '^_', varsIgnorePattern: '^_' },
      ],
      'import-x/no-duplicates': 'error',
      'import-x/no-relative-packages': 'error',
      'import-x/order': [
        'error',
        {
          groups: ['builtin', 'external', 'internal', ['parent', 'sibling', 'index'], 'type'],
          pathGroups: [
            {
              pattern: '@auditdeck/**',
              group: 'internal',
              position: 'before',
            },
          ],
          pathGroupsExcludedImportTypes: ['type'],
          'newlines-between': 'always',
          alphabetize: { order: 'asc', caseInsensitive: true },
        },
      ],
    },
  },
  {
    files: ['packages/core/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': ['error', { patterns: coreRestrictedPatterns }],
    },
  },
  {
    files: ['packages/core/src/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          paths: nodeBuiltins.map((name) => ({
            name,
            message:
              'packages/core must remain pure TypeScript with no Node.js imports (SPEC §7.2).',
          })),
          patterns: [
            ...coreRestrictedPatterns,
            {
              group: ['node:*', ...nodeBuiltins.map((name) => `${name}/*`)],
              message:
                'packages/core must remain pure TypeScript with no Node.js imports (SPEC §7.2).',
            },
          ],
        },
      ],
    },
  },
  {
    files: ['packages/db/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              group: [
                '@auditdeck/web',
                '@auditdeck/web/**',
                '@auditdeck/api-client',
                '@auditdeck/api-client/**',
                '@auditdeck/report',
                '@auditdeck/report/**',
                '**/apps/**',
                'react',
                'react/**',
                'react-dom',
                'react-dom/**',
                'next',
                'next/**',
              ],
              message:
                'packages/db may only depend on @auditdeck/core and database drivers (SPEC §7.2).',
            },
          ],
        },
      ],
    },
  },
  {
    files: ['packages/api-client/**/*.{ts,tsx}', 'packages/report/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              group: [
                '@auditdeck/db',
                '@auditdeck/db/**',
                '@auditdeck/web',
                '@auditdeck/web/**',
                '@prisma/client',
                '@prisma/client/**',
                'prisma',
                'next',
                'next/**',
                '**/packages/db/**',
                '**/apps/**',
              ],
              message:
                'api-client and report packages must not import database or web app modules (SPEC §7.2).',
            },
          ],
        },
      ],
    },
  },
  {
    files: ['apps/web/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': ['error', { patterns: webPrismaRestrictedPatterns }],
    },
  },
  {
    // Only the server layer (services, handler wrapper) may touch org-scoped repositories.
    // Everything else in apps/web (pages, route files, components, hooks, lib) goes through
    // apps/web/src/server services or @auditdeck/api-client.
    files: ['apps/web/**/*.{ts,tsx}'],
    ignores: ['apps/web/src/server/**', 'apps/web/tests/**'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            ...webPrismaRestrictedPatterns,
            {
              group: ['@auditdeck/db', '@auditdeck/db/**', '**/packages/db/**'],
              message:
                'Only apps/web/src/server may import @auditdeck/db; UI, route files and other modules must call services in apps/web/src/server or @auditdeck/api-client (SPEC §7.2).',
            },
          ],
        },
      ],
    },
  },
  {
    // The scan server holds no customer data and no keys to it (SCANNING-SPEC §2, rule 4), so it
    // knows nothing of the database or the web app.
    files: ['apps/scan-worker/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              group: [
                '@auditdeck/*',
                '!@auditdeck/core',
                '@prisma/**',
                'prisma',
                'pg',
                '@aws-sdk/**',
                'better-auth',
                'better-auth/**',
                'next',
                'next/**',
                '**/packages/**',
                '**/web/src/**',
              ],
              message:
                'The scan server may only import @auditdeck/core and Node.js (SCANNING-SPEC 11.3).',
            },
          ],
        },
      ],
    },
  },
  {
    // Metro loads its config as CommonJS.
    files: ['apps/mobile/metro.config.js'],
    languageOptions: {
      sourceType: 'commonjs',
      globals: { require: 'readonly', module: 'writable', __dirname: 'readonly' },
    },
    rules: { '@typescript-eslint/no-require-imports': 'off' },
  },
  {
    // The mobile app reaches the server only through @auditdeck/api-client (SPEC §7.2, NFR-3).
    files: ['apps/mobile/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            {
              group: ['@auditdeck/db', '@auditdeck/db/**', '**/packages/db/**', '**/apps/web/**'],
              message: 'The mobile app uses @auditdeck/core and @auditdeck/api-client only.',
            },
          ],
        },
      ],
    },
  },
  eslintConfigPrettier,
);
