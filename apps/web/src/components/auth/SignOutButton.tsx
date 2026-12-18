'use client';

import { useRouter } from 'next/navigation';
import { useState } from 'react';

import { authClient } from '../../lib/auth-client';

export interface SignOutButtonProps {
  readonly redirectTo?: string;
  readonly variant?: 'default' | 'subtle' | 'inverse';
}

export function SignOutButton({
  redirectTo = '/sign-in',
  variant = 'default',
}: SignOutButtonProps) {
  const router = useRouter();
  const [pending, setPending] = useState(false);

  async function handleSignOut() {
    setPending(true);
    try {
      await authClient.signOut();
      router.push(redirectTo);
      router.refresh();
    } finally {
      setPending(false);
    }
  }

  const className =
    variant === 'inverse'
      ? 'rounded-md border border-white/20 px-3 py-1.5 text-sm font-medium text-white hover:border-white/40 hover:bg-white/10 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-brand-soft disabled:opacity-60'
      : variant === 'subtle'
        ? 'rounded-md px-2.5 py-1.5 text-sm font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60'
        : 'inline-flex items-center justify-center rounded-md border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60';

  return (
    <button type="button" onClick={handleSignOut} disabled={pending} className={className}>
      {pending ? 'Signing out…' : 'Sign out'}
    </button>
  );
}
