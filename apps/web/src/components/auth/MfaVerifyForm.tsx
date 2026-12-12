'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import { authClient } from '../../lib/auth-client';

type ChallengeMode = 'totp' | 'backup';

export interface MfaVerifyFormProps {
  readonly redirectTo?: string;
}

export function MfaVerifyForm({ redirectTo = '/' }: MfaVerifyFormProps) {
  const router = useRouter();
  const [mode, setMode] = useState<ChallengeMode>('totp');
  const [code, setCode] = useState('');
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  function switchMode(nextMode: ChallengeMode) {
    setMode(nextMode);
    setCode('');
    setErrorMessage(null);
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    const trimmedCode = code.trim();
    if (trimmedCode.length === 0) {
      setErrorMessage(
        mode === 'totp'
          ? 'Enter your 6-digit authenticator code.'
          : 'Enter one of your single-use recovery codes.',
      );
      return;
    }

    setPending(true);
    try {
      if (mode === 'totp') {
        const cleanDigits = trimmedCode.replace(/\s+/g, '');
        if (!/^\d{6}$/.test(cleanDigits)) {
          setErrorMessage('Authenticator code must be 6 digits.');
          return;
        }
        const { error } = await authClient.twoFactor.verifyTotp({
          code: cleanDigits,
        });
        if (error) {
          setErrorMessage(
            error.status === 429
              ? (error.message ?? 'Too many verification attempts. Please wait and try again.')
              : 'Invalid verification code.',
          );
          return;
        }
      } else {
        const { error } = await authClient.twoFactor.verifyBackupCode({
          code: trimmedCode,
        });
        if (error) {
          setErrorMessage(
            error.status === 429
              ? (error.message ?? 'Too many verification attempts. Please wait and try again.')
              : 'Invalid or already-used recovery code.',
          );
          return;
        }
      }

      router.push(redirectTo);
      router.refresh();
    } catch {
      setErrorMessage('Unable to verify code right now. Please try again.');
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-4">
      <div
        role="group"
        aria-label="Verification method"
        className="grid grid-cols-2 gap-2 rounded-lg bg-slate-100 p-1"
      >
        <button
          type="button"
          aria-pressed={mode === 'totp'}
          onClick={() => switchMode('totp')}
          className={`rounded-md px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
            mode === 'totp'
              ? 'bg-white text-slate-900 shadow-xs'
              : 'text-slate-700 hover:text-slate-900'
          }`}
        >
          Authenticator code
        </button>
        <button
          type="button"
          aria-pressed={mode === 'backup'}
          onClick={() => switchMode('backup')}
          className={`rounded-md px-3 py-1.5 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
            mode === 'backup'
              ? 'bg-white text-slate-900 shadow-xs'
              : 'text-slate-700 hover:text-slate-900'
          }`}
        >
          Recovery code
        </button>
      </div>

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
          <label htmlFor="mfa-challenge-code" className="block text-sm font-medium text-slate-800">
            {mode === 'totp' ? '6-digit authenticator code' : 'Single-use recovery code'}
          </label>
          <input
            id="mfa-challenge-code"
            name="code"
            type="text"
            inputMode={mode === 'totp' ? 'numeric' : 'text'}
            maxLength={mode === 'totp' ? 6 : 32}
            required
            autoComplete="one-time-code"
            value={code}
            onChange={(e) => setCode(e.target.value)}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-base tracking-widest text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
          />
        </div>

        <button
          type="submit"
          disabled={pending}
          className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
        >
          {pending ? 'Verifying…' : 'Verify and sign in'}
        </button>

        <p className="pt-1 text-center text-sm text-slate-600">
          <Link
            href="/sign-in"
            className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Return to sign in
          </Link>
        </p>
      </form>
    </div>
  );
}
