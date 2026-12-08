import { builtinModules } from 'node:module';

import js from '@eslint/js';
import eslintConfigPrettier from 'eslint-config-prettier';
import { importX } from 'eslint-plugin-import-x';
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
      '**/next-env.d.ts',
    ],
  },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    plugins: {
      'import-x': importX,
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
    files: ['apps/web/src/app/**/*.{ts,tsx}', 'apps/web/src/components/**/*.{ts,tsx}'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            ...webPrismaRestrictedPatterns,
            {
              group: ['@auditdeck/db', '@auditdeck/db/**', '**/packages/db/**'],
              message:
                'UI components and route handlers must call services in apps/web/src/server or @auditdeck/api-client, never @auditdeck/db directly (SPEC §7.2).',
            },
          ],
        },
      ],
    },
  },
  eslintConfigPrettier,
);
