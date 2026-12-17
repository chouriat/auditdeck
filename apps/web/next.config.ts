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

const STATIC_PERMISSIONS_POLICY = 'camera=(), microphone=(), geolocation=(), payment=(), usb=()';
const STATIC_HSTS_VALUE = 'max-age=63072000; includeSubDomains';
const STATIC_ASSET_CSP =
  "default-src 'none'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; font-src 'self'; frame-ancestors 'none'";

function buildConfigStaticSecurityHeaders(): Array<{ key: string; value: string }> {
  const appUrl = process.env.APP_URL?.trim() ?? '';
  const sendHsts = process.env.NODE_ENV === 'production' && appUrl.startsWith('https://');

  const headers: Array<{ key: string; value: string }> = [
    { key: 'X-Content-Type-Options', value: 'nosniff' },
    { key: 'X-Frame-Options', value: 'DENY' },
    { key: 'Referrer-Policy', value: 'strict-origin-when-cross-origin' },
    { key: 'Permissions-Policy', value: STATIC_PERMISSIONS_POLICY },
  ];

  if (sendHsts) {
    headers.push({ key: 'Strict-Transport-Security', value: STATIC_HSTS_VALUE });
  }

  return headers;
}

const nextConfig: NextConfig = {
  reactStrictMode: true,
  poweredByHeader: false,
  agentRules: false,
  serverExternalPackages: ['@playwright/test', 'playwright', 'playwright-core'],
  transpilePackages: [
    '@auditdeck/core',
    '@auditdeck/db',
    '@auditdeck/api-client',
    '@auditdeck/report',
  ],
  turbopack: {
    root: monorepoRoot,
  },
  async headers() {
    const baseHeaders = buildConfigStaticSecurityHeaders();
    const staticAssetHeaders = [
      ...baseHeaders,
      { key: 'Content-Security-Policy', value: STATIC_ASSET_CSP },
    ];

    return [
      {
        source: '/:path*',
        headers: baseHeaders,
      },
      {
        source: '/_next/static/:path*',
        headers: staticAssetHeaders,
      },
      {
        source: '/_next/image',
        headers: staticAssetHeaders,
      },
      {
        source: '/favicon.ico',
        headers: staticAssetHeaders,
      },
    ];
  },
};

export default nextConfig;
