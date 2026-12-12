'use client';

import Link from 'next/link';
import { type FormEvent, useState } from 'react';

import { authClient } from '../../lib/auth-client';

export function ForgotPasswordForm() {
  const [email, setEmail] = useState('');
  const [submitted, setSubmitted] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedEmail = email.trim();
    if (trimmedEmail.length === 0) {
      setErrorMessage('Enter your email address.');
      return;
    }

    setPending(true);
    try {
      const { error } = await authClient.requestPasswordReset({
        email: trimmedEmail,
        redirectTo: '/reset-password',
      });

      if (error && error.status === 429) {
        setErrorMessage(
          error.message ?? 'Too many password reset requests. Please wait before trying again.',
        );
        return;
      }

      // Identical confirmation regardless of whether the email exists (FR-4).
      setSubmitted(true);
    } catch {
      setErrorMessage('Unable to process your request right now. Please try again.');
    } finally {
      setPending(false);
    }
  }

  if (submitted) {
    return (
      <div className="space-y-4">
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-950"
        >
          <span aria-hidden="true" className="font-bold">
            ✓
          </span>
          <span>
            If an account exists for that email address, a single-use password reset link valid for
            30 minutes has been sent.
          </span>
        </div>

        <p className="text-center text-sm text-slate-600">
          <Link
            href="/sign-in"
            className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Return to sign in
          </Link>
        </p>
      </div>
    );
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
        <label htmlFor="forgot-email" className="block text-sm font-medium text-slate-800">
          Account email
        </label>
        <input
          id="forgot-email"
          name="email"
          type="email"
          required
          autoComplete="email"
          value={email}
          onChange={(e) => setEmail(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <button
        type="submit"
        disabled={pending}
        className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
      >
        {pending ? 'Sending link…' : 'Send reset link'}
      </button>

      <p className="pt-1 text-center text-sm text-slate-600">
        Remembered your password?{' '}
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
