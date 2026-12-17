import { headers } from 'next/headers';

import { CspClientBootstrap } from '../components/CspClientBootstrap';
import { env } from '../env';
import { CSP_NONCE_HEADER } from '../server/security-headers';

import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import '@fontsource-variable/bricolage-grotesque/wdth.css';
import '@fontsource-variable/ibm-plex-sans/wght.css';
import '@fontsource/ibm-plex-mono/400.css';
import '@fontsource/ibm-plex-mono/500.css';
import './globals.css';

export const dynamic = 'force-dynamic';

export function generateMetadata(): Metadata {
  return {
    title: env.APP_NAME,
    description: 'Checklist-based security audit workspace for websites, APIs, and mobile apps.',
  };
}

export default async function RootLayout({ children }: { readonly children: ReactNode }) {
  // Reading request headers guarantees per-request dynamic rendering so Next.js stamps
  // all framework scripts with the per-request CSP nonce (NFR-1 / PLAN 2.4).
  const reqHeaders = await headers();
  void reqHeaders.get(CSP_NONCE_HEADER);

  return (
    <html lang="en">
      <body className="min-h-screen font-sans text-slate-900 antialiased">
        <CspClientBootstrap />
        {children}
      </body>
    </html>
  );
}
