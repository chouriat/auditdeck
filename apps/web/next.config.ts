import { existsSync } from 'node:fs';
import path from 'node:path';

import type { NextConfig } from 'next';

const monorepoRoot = path.resolve(import.meta.dirname, '../..');
const rootEnvFiles = process.env.NODE_ENV === 'test' ? ['.env'] : ['.env.local', '.env'];

for (const fileName of rootEnvFiles) {
  const filePath = path.join(monorepoRoot, fileName);
  if (existsSync(filePath)) {
    process.loadEnvFile(filePath);
  }
}

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  agentRules: false,
  experimental: {
    agentUpgrade: false,
  },
  transpilePackages: [
    '@auditdeck/core',
    '@auditdeck/db',
    '@auditdeck/api-client',
    '@auditdeck/report',
  ],
  turbopack: {
    root: monorepoRoot,
  },
};

export default nextConfig;
