'use client';

import Link from 'next/link';
import { type FormEvent, useState } from 'react';

import { authClient } from '../../lib/auth-client';

const MIN_PASSWORD_CHARS = 12;

export interface ResetPasswordFormProps {
  readonly token: string | null;
  readonly tokenError: string | null;
}

export function ResetPasswordForm({ token, tokenError }: ResetPasswordFormProps) {
  const [newPassword, setNewPassword] = useState('');
  const [confirmPassword, setConfirmPassword] = useState('');
  const [completed, setCompleted] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  if (!token || tokenError) {
    return (
      <div className="space-y-4">
        <div
          role="alert"
          className="flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-sm text-red-900"
        >
          <span aria-hidden="true" className="font-bold">
            !
          </span>
          <span>
            This password reset link is missing, expired, or has already been used. Request a new
            30-minute reset link below.
          </span>
        </div>

        <p className="text-center text-sm text-slate-600">
          <Link
            href="/forgot-password"
            className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Request a new reset link
          </Link>
        </p>
      </div>
    );
  }

  if (completed) {
    return (
      <div className="space-y-4">
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-950"
        >
          <span aria-hidden="true" className="font-bold">
            ✓
          </span>
          <span>Your password has been updated. You can now sign in with your new password.</span>
        </div>

        <Link
          href="/sign-in"
          className="inline-flex w-full items-center justify-center rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          Continue to sign in
        </Link>
      </div>
    );
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (!token) {
      return;
    }
    if (newPassword.length < MIN_PASSWORD_CHARS) {
      setErrorMessage(`New password must be at least ${MIN_PASSWORD_CHARS} characters long.`);
      return;
    }
    if (newPassword !== confirmPassword) {
      setErrorMessage('New password and confirmation do not match.');
      return;
    }

    setPending(true);
    try {
      const { error } = await authClient.resetPassword({
        token,
        newPassword,
      });

      if (error) {
        setErrorMessage(
          error.status === 429
            ? (error.message ?? 'Too many reset attempts. Please wait before trying again.')
            : 'This reset link is invalid, expired, or has already been used.',
        );
        return;
      }

      setCompleted(true);
    } catch {
      setErrorMessage('Unable to update password right now. Please try again.');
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
        <label htmlFor="reset-new-password" className="block text-sm font-medium text-slate-800">
          New password
        </label>
        <input
          id="reset-new-password"
          name="newPassword"
          type="password"
          required
          minLength={MIN_PASSWORD_CHARS}
          autoComplete="new-password"
          value={newPassword}
          onChange={(e) => setNewPassword(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <div>
        <label
          htmlFor="reset-confirm-password"
          className="block text-sm font-medium text-slate-800"
        >
          Confirm new password
        </label>
        <input
          id="reset-confirm-password"
          name="confirmPassword"
          type="password"
          required
          minLength={MIN_PASSWORD_CHARS}
          autoComplete="new-password"
          value={confirmPassword}
          onChange={(e) => setConfirmPassword(e.target.value)}
          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
        />
      </div>

      <button
        type="submit"
        disabled={pending}
        className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
      >
        {pending ? 'Updating password…' : 'Set new password'}
      </button>
    </form>
  );
}
