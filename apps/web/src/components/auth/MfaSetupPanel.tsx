'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import QRCode from 'qrcode';
import { type FormEvent, useState } from 'react';

import { type Role } from '@auditdeck/core';

import { authClient, extractTotpSecret } from '../../lib/auth-client';

export interface MfaSetupPanelProps {
  readonly userEmail: string;
  readonly organizationName: string;
  readonly role: Role;
  readonly initialMfaEnabled: boolean;
  readonly mfaRequired: boolean;
}

type SetupStage = 'idle' | 'verify_totp' | 'recovery_codes';

export function MfaSetupPanel({
  userEmail,
  organizationName,
  role,
  initialMfaEnabled,
  mfaRequired,
}: MfaSetupPanelProps) {
  const router = useRouter();
  const [stage, setStage] = useState<SetupStage>('idle');
  const [mfaEnabled, setMfaEnabled] = useState(initialMfaEnabled);
  const [password, setPassword] = useState('');
  const [totpCode, setTotpCode] = useState('');
  const [qrDataUrl, setQrDataUrl] = useState<string | null>(null);
  const [secretKey, setSecretKey] = useState<string | null>(null);
  const [backupCodes, setBackupCodes] = useState<readonly string[]>([]);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [pending, setPending] = useState(false);

  async function handleStartSetup(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (password.length === 0) {
      setErrorMessage('Enter your current password to configure authenticator MFA.');
      return;
    }

    setPending(true);
    try {
      const { data, error } = await authClient.twoFactor.enable({
        password,
      });
      setPassword('');

      if (error || !data || !('totpURI' in data)) {
        setErrorMessage(error?.message ?? 'Unable to generate authenticator key. Check password.');
        return;
      }

      const generatedQr = await QRCode.toDataURL(data.totpURI, {
        margin: 2,
        width: 208,
      });
      setQrDataUrl(generatedQr);
      setSecretKey(extractTotpSecret(data.totpURI));
      setBackupCodes(data.backupCodes);
      setStage('verify_totp');
    } catch {
      setErrorMessage('Unable to reach the authentication service. Please try again.');
    } finally {
      setPending(false);
    }
  }

  async function handleVerifyTotp(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    const cleanCode = totpCode.replace(/\s+/g, '');
    if (!/^\d{6}$/.test(cleanCode)) {
      setErrorMessage('Enter the 6-digit code from your authenticator app.');
      return;
    }

    setPending(true);
    try {
      const { error } = await authClient.twoFactor.verifyTotp({
        code: cleanCode,
      });

      if (error) {
        setErrorMessage('Invalid verification code. Check your authenticator app and try again.');
        return;
      }

      setMfaEnabled(true);
      setQrDataUrl(null);
      setSecretKey(null);
      setTotpCode('');
      setStage('recovery_codes');
    } catch {
      setErrorMessage('Unable to verify code right now. Please try again.');
    } finally {
      setPending(false);
    }
  }

  async function handleRegenerateCodes(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setErrorMessage(null);

    if (password.length === 0) {
      setErrorMessage('Enter your current password to regenerate recovery codes.');
      return;
    }

    setPending(true);
    try {
      const { data, error } = await authClient.twoFactor.generateBackupCodes({
        password,
      });
      setPassword('');

      if (error || !data) {
        setErrorMessage(error?.message ?? 'Unable to generate recovery codes.');
        return;
      }

      setBackupCodes(data.backupCodes);
      setCopiedCodes(false);
      setStage('recovery_codes');
    } catch {
      setErrorMessage('Unable to reach the authentication service. Please try again.');
    } finally {
      setPending(false);
    }
  }

  async function handleCopyCodes() {
    if (backupCodes.length === 0 || !navigator.clipboard) {
      return;
    }
    await navigator.clipboard.writeText(backupCodes.join('\n'));
    setCopiedCodes(true);
  }

  function handleCompleteSetup() {
    setBackupCodes([]);
    router.push('/');
    router.refresh();
  }

  if (stage === 'recovery_codes') {
    return (
      <div className="space-y-5">
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-950"
        >
          <span aria-hidden="true" className="font-bold">
            ✓
          </span>
          <span>
            Authenticator MFA is enabled. Store these <strong>10 single-use recovery codes</strong>{' '}
            in your password manager — they are shown only once.
          </span>
        </div>

        <ol
          aria-label="Single-use recovery codes"
          className="grid grid-cols-2 gap-2 rounded-lg border border-slate-200 bg-slate-50 p-4 font-mono text-sm text-slate-900"
        >
          {backupCodes.map((code) => (
            <li
              key={code}
              data-testid="recovery-code"
              className="rounded border border-slate-200 bg-white px-2.5 py-1.5 text-center"
            >
              {code}
            </li>
          ))}
        </ol>

        <div className="flex flex-col gap-3 sm:flex-row">
          <button
            type="button"
            onClick={handleCopyCodes}
            className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            {copiedCodes ? '✓ Copied recovery codes' : 'Copy recovery codes'}
          </button>

          <button
            type="button"
            onClick={handleCompleteSetup}
            className="inline-flex flex-1 items-center justify-center rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            I have saved my recovery codes
          </button>
        </div>
      </div>
    );
  }

  if (stage === 'verify_totp') {
    return (
      <form onSubmit={handleVerifyTotp} className="space-y-5" noValidate>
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

        <div className="flex flex-col items-center rounded-lg border border-slate-200 bg-slate-50 p-4">
          {qrDataUrl ? (
            <img
              src={qrDataUrl}
              alt="Scan this QR code in your authenticator app"
              width={208}
              height={208}
              className="rounded-md border border-slate-200 bg-white p-2"
            />
          ) : null}
          <p className="mt-3 text-center text-xs text-slate-600">
            Scan with an authenticator app for <strong>{userEmail}</strong>
          </p>
        </div>

        {secretKey ? (
          <div className="rounded-lg border border-slate-200 bg-slate-50 px-3.5 py-3">
            <p className="text-xs font-medium text-slate-700">Manual setup key</p>
            <code
              data-testid="totp-secret"
              className="mt-1 block break-all font-mono text-sm font-semibold text-slate-900"
            >
              {secretKey}
            </code>
          </div>
        ) : null}

        <div>
          <label htmlFor="mfa-totp-code" className="block text-sm font-medium text-slate-800">
            6-digit verification code
          </label>
          <input
            id="mfa-totp-code"
            name="code"
            type="text"
            inputMode="numeric"
            pattern="[0-9]{6}"
            maxLength={6}
            required
            autoComplete="one-time-code"
            value={totpCode}
            onChange={(e) => setTotpCode(e.target.value)}
            className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-base tracking-widest text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
          />
        </div>

        <button
          type="submit"
          disabled={pending}
          className="w-full rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
        >
          {pending ? 'Verifying code…' : 'Verify and enable MFA'}
        </button>
      </form>
    );
  }

  if (mfaEnabled) {
    return (
      <div className="space-y-5">
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-950"
        >
          <span aria-hidden="true" className="font-bold">
            ✓
          </span>
          <span>
            Multi-factor authentication is active for <strong>{userEmail}</strong> (
            {organizationName} · {role}).
          </span>
        </div>

        <form onSubmit={handleRegenerateCodes} className="space-y-4" noValidate>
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
            <label
              htmlFor="mfa-regenerate-password"
              className="block text-sm font-medium text-slate-800"
            >
              Confirm password to generate 10 new recovery codes
            </label>
            <input
              id="mfa-regenerate-password"
              name="password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
            />
          </div>

          <div className="flex flex-col gap-3 sm:flex-row">
            <button
              type="submit"
              disabled={pending}
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2.5 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
            >
              {pending ? 'Generating…' : 'Regenerate recovery codes'}
            </button>

            <Link
              href="/"
              className="inline-flex flex-1 items-center justify-center rounded-lg bg-slate-900 px-4 py-2.5 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Return to workspace
            </Link>
          </div>
        </form>
      </div>
    );
  }

  return (
    <div className="space-y-5">
      {mfaRequired ? (
        <div
          role="status"
          className="flex items-start gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-sm text-amber-950"
        >
          <span aria-hidden="true" className="font-bold">
            !
          </span>
          <span>
            Your role in <strong>{organizationName}</strong> is <strong>{role}</strong>. TOTP
            multi-factor authentication is mandatory for Owner and Lead Auditor accounts before
            accessing the workspace.
          </span>
        </div>
      ) : null}

      <form onSubmit={handleStartSetup} className="space-y-4" noValidate>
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
          <label
            htmlFor="mfa-current-password"
            className="block text-sm font-medium text-slate-800"
          >
            Confirm account password
          </label>
          <input
            id="mfa-current-password"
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
          {pending ? 'Preparing authenticator…' : 'Generate authenticator key'}
        </button>

        {!mfaRequired ? (
          <p className="pt-1 text-center text-sm text-slate-600">
            <Link
              href="/"
              className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Skip for now
            </Link>
          </p>
        ) : null}
      </form>
    </div>
  );
}
