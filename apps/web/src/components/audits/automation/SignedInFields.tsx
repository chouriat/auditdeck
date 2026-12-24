'use client';

import { useId, type ReactNode } from 'react';

const focusRing =
  'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900';

export interface SignedInDraft {
  readonly enabled: boolean;
  readonly headerName: string;
  readonly headerValue: string;
  readonly checkUrl: string;
  readonly checkText: string;
}

export const EMPTY_SIGNED_IN: SignedInDraft = {
  enabled: false,
  headerName: 'Cookie',
  headerValue: '',
  checkUrl: '',
  checkText: '',
};

/** The optional login of a website scan (FR-126): one header of a test account, and one check. */
export function SignedInFields({
  draft,
  exampleUrl,
  unavailable,
  onChange,
}: {
  readonly draft: SignedInDraft;
  readonly exampleUrl: string;
  /** Why it cannot be used, or null when it can. */
  readonly unavailable: string | null;
  readonly onChange: (draft: SignedInDraft) => void;
}) {
  const ids = useId();
  const enabled = draft.enabled && unavailable === null;
  const set = (change: Partial<SignedInDraft>) => onChange({ ...draft, ...change });

  return (
    <fieldset
      data-testid="signed-in-fields"
      className="rounded-lg border border-slate-300 px-4 pb-4 pt-2"
    >
      <legend className="px-1 text-sm font-semibold text-slate-900">Pages behind a login</legend>
      <label
        htmlFor={`${ids}-enabled`}
        className={`flex items-start gap-3 text-sm text-slate-900 ${unavailable === null ? 'cursor-pointer' : ''}`}
      >
        <input
          id={`${ids}-enabled`}
          type="checkbox"
          checked={enabled}
          disabled={unavailable !== null}
          aria-describedby={`${ids}-about`}
          onChange={(event) => set({ enabled: event.target.checked })}
          className={`mt-0.5 size-4 accent-brand ${focusRing}`}
        />
        <span className="space-y-1">
          <span className="block font-medium">Scan as a signed-in test account</span>
          <span id={`${ids}-about`} className="block text-slate-700">
            {unavailable ??
              'Sign in to the site as the test account in your own browser, then copy one request header from its developer tools. No password is needed.'}
          </span>
        </span>
      </label>

      {enabled ? (
        <div className="mt-4 grid gap-4 sm:grid-cols-[12rem_1fr]">
          <Field id={`${ids}-name`} label="Header name">
            <input
              id={`${ids}-name`}
              required
              maxLength={100}
              autoComplete="off"
              spellCheck={false}
              list={`${ids}-names`}
              value={draft.headerName}
              onChange={(event) => set({ headerName: event.target.value })}
              className={inputClass}
            />
            <datalist id={`${ids}-names`}>
              <option value="Cookie" />
              <option value="Authorization" />
            </datalist>
          </Field>
          <Field
            id={`${ids}-value`}
            label="Header value"
            help="Encrypted for the scan server. AuditDeck cannot read it back, and deletes it when the scan starts or is cancelled."
          >
            <input
              id={`${ids}-value`}
              type="password"
              required
              minLength={8}
              maxLength={8000}
              autoComplete="off"
              aria-describedby={`${ids}-value-help`}
              value={draft.headerValue}
              onChange={(event) => set({ headerValue: event.target.value })}
              className={inputClass}
            />
          </Field>
          <div className="grid gap-4 sm:col-span-2 sm:grid-cols-2">
            <Field
              id={`${ids}-url`}
              label="Page to check"
              help="A page that only a signed-in user can see. The header is sent to this site only."
            >
              <input
                id={`${ids}-url`}
                type="url"
                required
                maxLength={2048}
                placeholder={exampleUrl}
                aria-describedby={`${ids}-url-help`}
                value={draft.checkUrl}
                onChange={(event) => set({ checkUrl: event.target.value })}
                className={inputClass}
              />
            </Field>
            <Field
              id={`${ids}-text`}
              label="Text on that page"
              help="Exact text that appears only when signed in. The scan stops when it is gone."
            >
              <input
                id={`${ids}-text`}
                required
                minLength={3}
                maxLength={200}
                autoComplete="off"
                aria-describedby={`${ids}-text-help`}
                value={draft.checkText}
                onChange={(event) => set({ checkText: event.target.value })}
                className={inputClass}
              />
            </Field>
          </div>
        </div>
      ) : null}
    </fieldset>
  );
}

const inputClass = `block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-500 ${focusRing}`;

function Field({
  id,
  label,
  help,
  children,
}: {
  readonly id: string;
  readonly label: string;
  readonly help?: string;
  readonly children: ReactNode;
}) {
  return (
    <div className="space-y-1.5">
      <label htmlFor={id} className="text-sm font-semibold text-slate-900">
        {label}
      </label>
      {children}
      {help ? (
        <p id={`${id}-help`} className="text-sm text-slate-700">
          {help}
        </p>
      ) : null}
    </div>
  );
}
