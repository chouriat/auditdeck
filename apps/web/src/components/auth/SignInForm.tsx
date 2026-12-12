'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import { authClient } from '../../lib/auth-client';

export function SignInForm() {
  const router = useRouter();
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedEmail = email.trim();
    if (trimmedEmail.length === 0 || password.length === 0) {
      setErrorMessage('Enter both your email address and password.');
      return;
    }

    setPending(true);
    try {
      const { data, error } = await authClient.signIn.email({
        email: trimmedEmail,
        password,
      });

      if (error) {
        if (error.status === 429) {
          setErrorMessage(
            error.message ?? 'Too many login attempts. Please wait before trying again.',
          );
        } else {
          // Generic credential failure message (FR-5).
          setErrorMessage('Invalid email or password.');
        }
        return;
      }

      const redirectFlag =
        typeof data === 'object' &&
        data !== null &&
        'twoFactorRedirect' in data &&
        Boolean((data as { twoFactorRedirect?: unknown }).twoFactorRedirect);

      if (redirectFlag) {
        router.push('/mfa/verify');
        return;
      }

      router.push('/');
      router.refresh();
    } catch {
      setErrorMessage('Unable to reach the authentication service. Please try again.');
    } finally {
      setPending(false);
    }
  }

  return (
    <form onSubmit={handleSubmit} className="space-y-4" noValidate>
      {errorMessage ? (
        <div
          role="alert"
          className="flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-sm text-red-900"
        >
          <span aria-hidden="true" className="font-bold">
            !
          </span>
          <span>{errorMessage}</span>
        </div>
      ) : null}

      <div>
        <label htmlFor="signin-email" className="block text-sm font-medium text-slate-800">
          Email
        </label>
        <input
          id="signin-email"
          name="email"
          type="email"
          required
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <div>
        <div className="flex items-center justify-between">
          <label htmlFor="signin-password" className="block text-sm font-medium text-slate-800">
            Password
          </label>
          <Link
            href="/forgot-password"
            className="text-xs font-medium text-slate-700 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Forgot password?
          </Link>
        </div>
        <input
          id="signin-password"
          name="password"
          type="password"
          required
          autoComplete="current-password"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <button
        type="submit"
        disabled={pending}
        className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
      >
        {pending ? 'Signing in…' : 'Sign in'}
      </button>

      <p className="pt-1 text-center text-sm text-slate-600">
        Need a workspace?{' '}
        <Link
          href="/sign-up"
          className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          Create account
        </Link>
      </p>
    </form>
  );
}
