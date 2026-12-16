'use client';

import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import { ApiClientError, apiClient } from '@auditdeck/api-client';
import { type Role } from '@auditdeck/core';

import { authClient } from '../../lib/auth-client';

const MIN_PASSWORD_CHARS = 12;

export interface AcceptInviteCardProps {
  readonly token: string;
  readonly organizationName: string;
  readonly email: string;
  readonly role: Role;
  readonly roleLabel: string;
  readonly inviterName: string;
  readonly mfaRequiredOnJoin: boolean;
  readonly signedInEmail: string | null;
  readonly auditTitle?: string | null;
}

type UnauthenticatedMode = 'signup' | 'signin';

export function AcceptInviteCard({
  token,
  organizationName,
  email,
  roleLabel,
  inviterName,
  mfaRequiredOnJoin,
  signedInEmail,
  auditTitle,
}: AcceptInviteCardProps) {
  const router = useRouter();
  const [mode, setMode] = useState<UnauthenticatedMode>('signup');
  const [name, setName] = useState('');
  const [password, setPassword] = useState('');
  const [pending, setPending] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);

  const normalizedInviteEmail = email.trim().toLowerCase();
  const normalizedSignedInEmail = signedInEmail?.trim().toLowerCase() ?? null;

  async function handleAcceptSignedIn() {
    setErrorMessage(null);
    setPending(true);
    try {
      const accepted = await apiClient.org.acceptInvitation({ token });
      router.push(accepted.mfaSetupRequired ? '/mfa/setup' : '/');
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to accept invitation right now.',
      );
    } finally {
      setPending(false);
    }
  }

  async function handleSignOutMismatch() {
    setErrorMessage(null);
    setPending(true);
    try {
      await authClient.signOut();
      router.refresh();
    } catch {
      setErrorMessage('Unable to sign out right now. Please try again.');
    } finally {
      setPending(false);
    }
  }

  async function handleUnauthenticatedSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (mode === 'signup') {
      const trimmedName = name.trim();
      if (trimmedName.length === 0) {
        setErrorMessage('Enter your full name.');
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
            email,
            password,
            inviteToken: token,
          },
        });

        if (response.error) {
          setErrorMessage(
            response.error.message ??
              'Unable to create your account. If you already have an account, switch to Sign in.',
          );
          return;
        }

        router.push(mfaRequiredOnJoin ? '/mfa/setup' : '/');
        router.refresh();
      } catch {
        setErrorMessage('Unable to reach the authentication service. Please try again.');
      } finally {
        setPending(false);
      }
      return;
    }

    if (password.length === 0) {
      setErrorMessage('Enter your account password.');
      return;
    }

    setPending(true);
    try {
      const { data, error } = await authClient.signIn.email({
        email,
        password,
      });

      if (error) {
        setErrorMessage(
          error.status === 429
            ? (error.message ?? 'Too many login attempts. Please wait before trying again.')
            : 'Invalid email or password.',
        );
        return;
      }

      const requiresTwoFactor =
        typeof data === 'object' &&
        data !== null &&
        'twoFactorRedirect' in data &&
        Boolean((data as { twoFactorRedirect?: unknown }).twoFactorRedirect);

      if (requiresTwoFactor) {
        const returnPath = `/accept-invite?token=${encodeURIComponent(token)}`;
        router.push(`/mfa/verify?next=${encodeURIComponent(returnPath)}`);
        return;
      }

      const accepted = await apiClient.org.acceptInvitation({ token });
      router.push(accepted.mfaSetupRequired ? '/mfa/setup' : '/');
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to sign in and accept invitation right now.',
      );
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-5">
      <div className="rounded-lg border border-slate-200 bg-slate-50 p-4 text-sm text-slate-700">
        <p>
          <strong>{inviterName}</strong> invited <strong>{email}</strong> to join{' '}
          <strong>{organizationName}</strong> as <strong>{roleLabel}</strong>.
        </p>
        {auditTitle ? (
          <p className="mt-1.5 text-xs font-medium text-slate-800">
            Scoped to audit: <strong>{auditTitle}</strong>
          </p>
        ) : null}
      </div>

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

      {normalizedSignedInEmail !== null ? (
        normalizedSignedInEmail === normalizedInviteEmail ? (
          <div className="space-y-4">
            <p className="text-sm text-slate-700">
              You are signed in as <strong>{signedInEmail}</strong>.
            </p>
            <button
              type="button"
              disabled={pending}
              onClick={handleAcceptSignedIn}
              className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
            >
              {pending ? 'Joining workspace…' : 'Accept invitation'}
            </button>
          </div>
        ) : (
          <div className="space-y-4">
            <div
              role="status"
              className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-950"
            >
              <span aria-hidden="true" className="font-bold">
                !
              </span>
              <span>
                You are currently signed in as <strong>{signedInEmail}</strong>, while this
                invitation was sent to <strong>{email}</strong>.
              </span>
            </div>
            <button
              type="button"
              disabled={pending}
              onClick={handleSignOutMismatch}
              className="w-full rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-semibold text-slate-900 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
            >
              {pending ? 'Signing out…' : 'Sign out to continue'}
            </button>
          </div>
        )
      ) : (
        <div className="space-y-4">
          <div
            role="group"
            aria-label="Account mode"
            className="grid grid-cols-2 gap-2 rounded-lg bg-slate-100 p-1"
          >
            <button
              type="button"
              aria-pressed={mode === 'signup'}
              onClick={() => {
                setMode('signup');
                setErrorMessage(null);
              }}
              className={`rounded-md px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                mode === 'signup'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-700 hover:text-slate-900'
              }`}
            >
              Create account
            </button>
            <button
              type="button"
              aria-pressed={mode === 'signin'}
              onClick={() => {
                setMode('signin');
                setErrorMessage(null);
              }}
              className={`rounded-md px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                mode === 'signin'
                  ? 'bg-white text-slate-900 shadow-xs'
                  : 'text-slate-700 hover:text-slate-900'
              }`}
            >
              Existing account
            </button>
          </div>

          <form onSubmit={handleUnauthenticatedSubmit} className="space-y-4" noValidate>
            <div>
              <label
                htmlFor="accept-invite-email"
                className="block text-sm font-medium text-slate-800"
              >
                Invited email
              </label>
              <input
                id="accept-invite-email"
                type="email"
                value={email}
                readOnly
                className="mt-1 block w-full rounded-lg border border-slate-200 bg-slate-100 px-3 py-2 text-sm text-slate-700"
              />
            </div>

            {mode === 'signup' ? (
              <div>
                <label
                  htmlFor="accept-invite-name"
                  className="block text-sm font-medium text-slate-800"
                >
                  Full name
                </label>
                <input
                  id="accept-invite-name"
                  name="name"
                  type="text"
                  required
                  autoComplete="name"
                  value={name}
                  onChange={(e) => setName(e.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
                />
              </div>
            ) : null}

            <div>
              <label
                htmlFor="accept-invite-password"
                className="block text-sm font-medium text-slate-800"
              >
                Password
              </label>
              <input
                id="accept-invite-password"
                name="password"
                type="password"
                required
                minLength={mode === 'signup' ? MIN_PASSWORD_CHARS : undefined}
                autoComplete={mode === 'signup' ? 'new-password' : 'current-password'}
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
              />
              {mode === 'signup' ? (
                <p className="mt-1 text-xs text-slate-500">
                  Minimum {MIN_PASSWORD_CHARS} characters.
                </p>
              ) : null}
            </div>

            <button
              type="submit"
              disabled={pending}
              className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
            >
              {pending
                ? 'Joining workspace…'
                : mode === 'signup'
                  ? 'Create account and accept invitation'
                  : 'Sign in and accept invitation'}
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
