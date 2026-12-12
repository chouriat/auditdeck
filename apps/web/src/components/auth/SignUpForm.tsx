'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import { authClient } from '../../lib/auth-client';

const MIN_PASSWORD_CHARS = 12;

export function SignUpForm() {
  const router = useRouter();
  const [name, setName] = useState('');
  const [organizationName, setOrganizationName] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedName = name.trim();
    const trimmedOrg = organizationName.trim();
    const trimmedEmail = email.trim();

    if (trimmedName.length === 0) {
      setErrorMessage('Enter your full name.');
      return;
    }
    if (trimmedOrg.length === 0) {
      setErrorMessage('Enter your organization name.');
      return;
    }
    if (password.length < MIN_PASSWORD_CHARS) {
      setErrorMessage(`Password must be at least ${MIN_PASSWORD_CHARS} characters long.`);
      return;
    }

    setPending(true);
    try {
      const response = await authClient.$fetch('/sign-up/email', {
        method: 'POST',
        body: {
          name: trimmedName,
          email: trimmedEmail,
          password,
          organizationName: trimmedOrg,
        },
      });

      if (response.error) {
        setErrorMessage(
          response.error.message ?? 'Unable to create your account. Check your details and retry.',
        );
        return;
      }

      // Organization creators receive the OWNER role, which requires TOTP MFA (FR-2 / PLAN 2.3).
      router.push('/mfa/setup');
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
        <label htmlFor="signup-name" className="block text-sm font-medium text-slate-800">
          Full name
        </label>
        <input
          id="signup-name"
          name="name"
          type="text"
          required
          autoComplete="name"
          value={name}
          onChange={(e) => setName(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <div>
        <label htmlFor="signup-org" className="block text-sm font-medium text-slate-800">
          Organization name
        </label>
        <input
          id="signup-org"
          name="organizationName"
          type="text"
          required
          autoComplete="organization"
          value={organizationName}
          onChange={(e) => setOrganizationName(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <div>
        <label htmlFor="signup-email" className="block text-sm font-medium text-slate-800">
          Work email
        </label>
        <input
          id="signup-email"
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
        <label htmlFor="signup-password" className="block text-sm font-medium text-slate-800">
          Password
        </label>
        <input
          id="signup-password"
          name="password"
          type="password"
          required
          minLength={MIN_PASSWORD_CHARS}
          autoComplete="new-password"
          aria-describedby="signup-password-hint"
          value={password}
          onChange={(e) => setPassword(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
        <p id="signup-password-hint" className="mt-1 text-xs text-slate-500">
          Minimum {MIN_PASSWORD_CHARS} characters. Owner accounts set up authenticator MFA next.
        </p>
      </div>

      <button
        type="submit"
        disabled={pending}
        className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
      >
        {pending ? 'Creating workspace…' : 'Create account'}
      </button>

      <p className="pt-1 text-center text-sm text-slate-600">
        Already have an account?{' '}
        <Link
          href="/sign-in"
          className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          Sign in
        </Link>
      </p>
    </form>
  );
}
