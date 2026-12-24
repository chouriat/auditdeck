'use client';

import { useEffect, useId, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditScansResponse,
  type ScanRunResponse,
} from '@auditdeck/api-client';
import { isScanRunActive, SCAN_KIND_META, type ScanRunKind } from '@auditdeck/core';

import { buttonPrimary, buttonSecondary } from './automation-ui';
import { Fact, hostLabel, LocalTime, Notice, scanTitle } from './scan-ui';
import { EMPTY_SIGNED_IN, SignedInFields } from './SignedInFields';

export interface ScanStartFormProps {
  readonly scans: AuditScansResponse;
  readonly onStarted: (run: ScanRunResponse) => void;
  readonly onOpenEvidence: (evidenceId: string) => Promise<void>;
}

const focusRing =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900';

/** Choose a target and a kind, read the signed terms, start. */
export function ScanStartForm({ scans, onStarted, onOpenEvidence }: ScanStartFormProps) {
  const ids = useId();
  const busyTargets = new Set(
    scans.runs.filter((run) => isScanRunActive(run.status)).map((run) => run.target.id),
  );
  const firstTarget =
    scans.targets.find((t) => !busyTargets.has(t.id) && t.options.some((o) => o.ready)) ??
    scans.targets[0];
  const [targetId, setTargetId] = useState(firstTarget?.id ?? '');
  const [kind, setKind] = useState<ScanRunKind | null>(null);
  const [reviewing, setReviewing] = useState(false);
  const [confirmed, setConfirmed] = useState(false);
  const [formsConfirmed, setFormsConfirmed] = useState(false);
  const [accountConfirmed, setAccountConfirmed] = useState(false);
  const [signedIn, setSignedIn] = useState(EMPTY_SIGNED_IN);
  const [starting, setStarting] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const reviewHeading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (reviewing) {
      reviewHeading.current?.focus();
    }
  }, [reviewing]);

  const target = scans.targets.find((t) => t.id === targetId) ?? firstTarget;
  if (!target) {
    return null;
  }
  const busy = busyTargets.has(target.id);
  const option =
    target.options.find((o) => o.kind === kind && o.ready) ?? target.options.find((o) => o.ready);

  const submitsForms = option?.kind === 'WEBSITE_ACTIVE';
  const behindLogin = signedIn.enabled && option?.signedIn?.ready === true;
  const needsTestAccount = submitsForms && behindLogin;
  const allConfirmed =
    confirmed && (!submitsForms || formsConfirmed) && (!needsTestAccount || accountConfirmed);

  function closeReview() {
    setReviewing(false);
    setConfirmed(false);
    setFormsConfirmed(false);
    setAccountConfirmed(false);
  }

  async function onStart() {
    if (!target || !option || !allConfirmed) {
      return;
    }
    setStarting(true);
    setError(null);
    try {
      const { scan } = await apiClient.scans.start(scans.auditId, {
        targetId: target.id,
        kind: option.kind,
        confirmedTerms: true,
        ...(submitsForms ? { confirmedFormSubmission: true } : {}),
        ...(needsTestAccount ? { confirmedTestAccount: true } : {}),
        ...(behindLogin
          ? {
              signedIn: {
                headerName: signedIn.headerName.trim(),
                headerValue: signedIn.headerValue.trim(),
                checkUrl: signedIn.checkUrl.trim(),
                checkText: signedIn.checkText.trim(),
              },
            }
          : {}),
      });
      closeReview();
      setSignedIn(EMPTY_SIGNED_IN);
      onStarted(scan);
    } catch (err) {
      setError(err instanceof ApiClientError ? err.message : 'The scan could not be started.');
    } finally {
      setStarting(false);
    }
  }

  if (reviewing && option && scans.terms) {
    const { terms } = scans;
    return (
      <section
        aria-labelledby={`${ids}-review`}
        data-testid="scan-review"
        className="space-y-5 rounded-lg border border-slate-300 p-4 sm:p-5"
      >
        <div className="space-y-1">
          <h3
            id={`${ids}-review`}
            ref={reviewHeading}
            tabIndex={-1}
            className="text-base font-semibold text-slate-900 outline-none"
          >
            Check the signed terms before you start
          </h3>
          <p className="text-sm text-slate-700">
            {scanTitle(option.kind)} of {target.name}.
          </p>
        </div>

        <dl className="grid gap-x-6 gap-y-4 sm:grid-cols-2">
          <Fact label="Hosts and ports">
            <ul className="space-y-0.5">
              {option.hosts.map((host) => (
                <li key={host.host}>
                  {option.kind === 'OPEN_PORTS'
                    ? `${host.host}, about 1,000 common TCP ports`
                    : hostLabel(host)}
                </li>
              ))}
            </ul>
          </Fact>
          <Fact label="Signed document">
            {terms.signedBy ? `Signed by ${terms.signedBy}` : 'Signed'}
            {terms.signedDate ? ` on ${terms.signedDate}` : ''}
            {terms.documentEvidenceId ? (
              <button
                type="button"
                onClick={() => void onOpenEvidence(terms.documentEvidenceId!)}
                className={`mt-0.5 block rounded-sm text-sm font-semibold text-brand underline underline-offset-2 hover:text-brand-hover ${focusRing}`}
              >
                Download the document
              </button>
            ) : null}
          </Fact>
          <Fact label="Environment">{target.environment}</Fact>
          <Fact label="Speed">
            At most {option.requestsPerSecond}{' '}
            {option.requestsPerSecond === 1 ? 'request' : 'requests'} per second
          </Fact>
          <Fact label="Ends at the latest">
            {option.deadline ? <LocalTime iso={option.deadline} /> : 'Not known'}
          </Fact>
          {behindLogin ? (
            <Fact label="Login">
              As the test account, checked on {signedIn.checkUrl.trim()} before the scan and every
              minute
            </Fact>
          ) : null}
        </dl>

        {option.refusedHosts.length > 0 ? (
          <Notice tone="info">
            <p className="font-semibold">Left out of this scan</p>
            <ul className="mt-1 space-y-0.5">
              {option.refusedHosts.map((refusal) => (
                <li key={refusal.host}>{refusal.message}</li>
              ))}
            </ul>
          </Notice>
        ) : null}

        <div className="space-y-3 rounded-lg border border-amber-300 bg-amber-50 p-4">
          <p className="text-sm font-semibold text-amber-950">
            AuditDeck cannot check these terms. Read them yourself.
          </p>
          <dl className="space-y-3 text-sm text-amber-950">
            <Term label="Forbidden techniques" lines={terms.forbiddenTechniques} />
            <Term label="Testing windows" lines={[terms.testingWindows]} />
            <Term label="Stop conditions" lines={[terms.stopConditions]} />
            <Term label="Permission from third parties" lines={[terms.thirdPartyPermission]} />
            {terms.unreadableScopeLines.length > 0 ? (
              <Term
                label="Scope lines that are not a host name"
                lines={terms.unreadableScopeLines}
              />
            ) : null}
          </dl>
        </div>

        {option.kind === 'OPEN_PORTS' && !terms.thirdPartyPermission?.trim() ? (
          <Notice tone="warning">
            No permission from the hosting provider is recorded. If the server is rented, the client
            may need it.
          </Notice>
        ) : null}

        <Tick id={`${ids}-terms`} checked={confirmed} onChange={setConfirmed}>
          I have read these terms and they allow this scan
        </Tick>
        {submitsForms ? (
          <Tick id={`${ids}-forms`} checked={formsConfirmed} onChange={setFormsConfirmed}>
            The client knows this scan submits forms and can create records or send emails
          </Tick>
        ) : null}

        {needsTestAccount ? (
          <Tick id={`${ids}-account`} checked={accountConfirmed} onChange={setAccountConfirmed}>
            This is a test account, and losing its data is acceptable.
          </Tick>
        ) : null}

        {error ? (
          <Notice tone="error" role="alert">
            {error}
          </Notice>
        ) : null}

        <div className="flex flex-wrap gap-3">
          <button
            type="button"
            className={buttonPrimary}
            disabled={!allConfirmed || starting}
            onClick={() => void onStart()}
          >
            {starting ? 'Starting' : 'Start scan'}
          </button>
          <button
            type="button"
            className={buttonSecondary}
            disabled={starting}
            onClick={() => {
              closeReview();
              setError(null);
            }}
          >
            Back
          </button>
        </div>
      </section>
    );
  }

  return (
    <form
      data-testid="scan-start"
      className="space-y-5"
      onSubmit={(event) => {
        event.preventDefault();
        setReviewing(true);
      }}
    >
      {scans.targets.length > 1 ? (
        <div className="space-y-1.5">
          <label htmlFor={`${ids}-target`} className="text-sm font-semibold text-slate-900">
            Target
          </label>
          <select
            id={`${ids}-target`}
            value={target.id}
            onChange={(event) => setTargetId(event.target.value)}
            className={`block w-full max-w-md rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 ${focusRing}`}
          >
            {scans.targets.map((t) => (
              <option key={t.id} value={t.id}>
                {t.name} ({t.environment})
              </option>
            ))}
          </select>
        </div>
      ) : (
        <p className="text-sm text-slate-700">
          Target: <span className="font-semibold text-slate-900">{target.name}</span> (
          {target.environment})
        </p>
      )}

      <fieldset className="space-y-2">
        <legend className="text-sm font-semibold text-slate-900">Kind of scan</legend>
        <div className="grid gap-3 sm:grid-cols-2">
          {target.options.map((o) => {
            const selected = o === option && !busy;
            const usable = o.ready && !busy;
            const reasonId = `${ids}-${o.kind}-reason`;
            return (
              <label
                key={o.kind}
                className={`flex items-start gap-3 rounded-lg border p-4 ${
                  selected
                    ? 'border-brand bg-highlight-soft'
                    : usable
                      ? 'cursor-pointer border-slate-300 bg-white hover:bg-slate-50'
                      : 'border-slate-200 bg-slate-50'
                }`}
              >
                <input
                  type="radio"
                  name={`${ids}-kind`}
                  value={o.kind}
                  checked={selected}
                  disabled={!usable}
                  aria-describedby={reasonId}
                  onChange={() => setKind(o.kind)}
                  className={`mt-0.5 accent-brand ${focusRing}`}
                />
                <span className="space-y-1">
                  <span className="block text-sm font-semibold text-slate-900">
                    {SCAN_KIND_META[o.kind].label}
                  </span>
                  <span id={reasonId} className="block text-sm text-slate-700">
                    {o.ready ? SCAN_KIND_META[o.kind].description : o.message}
                  </span>
                </span>
              </label>
            );
          })}
        </div>
      </fieldset>

      {option?.signedIn && !busy ? (
        <SignedInFields
          draft={signedIn}
          exampleUrl={`${option.hosts[0]?.urls[0]?.replace(/\/$/, '') ?? 'https://example.com'}/account`}
          unavailable={option.signedIn.ready ? null : option.signedIn.message}
          onChange={setSignedIn}
        />
      ) : null}

      {busy ? (
        <p className="text-sm text-slate-700">
          A scan of this target is already waiting or running.
        </p>
      ) : null}
      <button type="submit" className={buttonPrimary} disabled={busy || !option}>
        Review and start
      </button>
    </form>
  );
}

function Term({
  label,
  lines,
}: {
  readonly label: string;
  readonly lines: readonly (string | null)[];
}) {
  const stated = lines.filter((line): line is string => Boolean(line?.trim()));
  return (
    <div className="space-y-0.5">
      <dt className="font-semibold">{label}</dt>
      {stated.length === 0 ? (
        <dd>Nothing stated</dd>
      ) : (
        stated.map((line) => (
          <dd key={line} className="whitespace-pre-line break-words">
            {line}
          </dd>
        ))
      )}
    </div>
  );
}

export function Tick({
  id,
  checked,
  onChange,
  children,
}: {
  readonly id: string;
  readonly checked: boolean;
  readonly onChange: (checked: boolean) => void;
  readonly children: string;
}) {
  return (
    <label htmlFor={id} className="flex cursor-pointer items-start gap-3 text-sm text-slate-900">
      <input
        id={id}
        type="checkbox"
        checked={checked}
        onChange={(event) => onChange(event.target.checked)}
        className={`mt-0.5 size-4 accent-brand ${focusRing}`}
      />
      <span className="font-medium">{children}</span>
    </label>
  );
}
