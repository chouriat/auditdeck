import { env } from '../env';

import type { Metadata } from 'next';
import type { ReactNode } from 'react';

import './globals.css';

export const dynamic = 'force-dynamic';

export function generateMetadata(): Metadata {
  return {
    title: env.APP_NAME,
    description: 'Checklist-based security audit workspace for websites, APIs, and mobile apps.',
  };
}

export default function RootLayout({ children }: { readonly children: ReactNode }) {
  return (
    <html lang="en">
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased">{children}</body>
    </html>
  );
}
