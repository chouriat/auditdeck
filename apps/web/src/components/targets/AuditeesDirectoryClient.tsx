'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditeeResponse,
  type TargetResponse,
} from '@auditdeck/api-client';
import { type ContactPerson } from '@auditdeck/core';

import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from './TargetFormFields';

export interface AuditeesDirectoryClientProps {
  readonly initialAuditees: readonly AuditeeResponse[];
  readonly initialTargets: readonly TargetResponse[];
  readonly canManageAuditees: boolean;
}

function sortAuditees(items: readonly AuditeeResponse[]): AuditeeResponse[] {
  return [...items].sort((a, b) => {
    if (a.isSelf !== b.isSelf) {
      return a.isSelf ? -1 : 1;
    }
    return a.name.localeCompare(b.name);
  });
}

export function AuditeesDirectoryClient({
  initialAuditees,
  initialTargets,
  canManageAuditees,
}: AuditeesDirectoryClientProps) {
  const router = useRouter();
  const [auditees, setAuditees] = useState<readonly AuditeeResponse[]>(() =>
    sortAuditees(initialAuditees),
  );
  const [name, setName] = useState('');
  const [contactName, setContactName] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [contactRole, setContactRole] = useState('');
  const [pending, setPending] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const targetsByAuditee = new Map<string, TargetResponse[]>();
  for (const target of initialTargets) {
    const existing = targetsByAuditee.get(target.auditeeId);
    if (existing) {
      existing.push(target);
    } else {
      targetsByAuditee.set(target.auditeeId, [target]);
    }
  }

  const externalCount = auditees.filter((item) => !item.isSelf).length;

  async function handleCreateSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManageAuditees) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedName = name.trim();
    if (trimmedName.length === 0) {
      setErrorMessage('Enter an auditee name.');
      return;
    }

    const trimmedContactName = contactName.trim();
    const trimmedContactEmail = contactEmail.trim();
    const trimmedContactRole = contactRole.trim();

    if (
      trimmedContactName.length === 0 &&
      (trimmedContactEmail.length > 0 || trimmedContactRole.length > 0)
    ) {
      setErrorMessage('Enter a primary contact name when providing a contact email or role.');
      return;
    }

    const contacts: ContactPerson[] =
      trimmedContactName.length > 0
        ? [
            {
              name: trimmedContactName,
              ...(trimmedContactEmail.length > 0 ? { email: trimmedContactEmail } : {}),
              ...(trimmedContactRole.length > 0 ? { role: trimmedContactRole } : {}),
            },
          ]
        : [];

    setPending(true);
    try {
      const { auditee } = await apiClient.auditees.create({
        name: trimmedName,
        isSelf: false,
        ...(contacts.length > 0 ? { contacts } : {}),
      });
      setAuditees((prev) => sortAuditees([...prev, auditee]));
      setName('');
      setContactName('');
      setContactEmail('');
      setContactRole('');
      setStatusMessage(`Created auditee "${auditee.name}".`);
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to create auditee right now.',
      );
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="space-y-8">
      <section aria-label="Auditee summary metrics" className="grid gap-4 sm:grid-cols-3">
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium text-slate-500">Auditees</p>
          <p className="font-display tabular mt-2 text-4xl leading-none font-bold text-slate-900">
            {auditees.length}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium text-slate-500">Suppliers &amp; clients</p>
          <p className="font-display tabular mt-2 text-4xl leading-none font-bold text-slate-900">
            {externalCount}
          </p>
        </div>
        <div className="rounded-xl border border-slate-200 bg-white p-4 shadow-xs">
          <p className="text-xs font-medium text-slate-500">Registered targets</p>
          <p className="font-display tabular mt-2 text-4xl leading-none font-bold text-slate-900">
            {initialTargets.length}
          </p>
        </div>
      </section>

      {errorMessage ? (
        <div
          role="alert"
          className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-900"
        >
          <span aria-hidden="true" className="mr-1.5 font-semibold">
            ✕
          </span>
          {errorMessage}
        </div>
      ) : null}

      {statusMessage ? (
        <div
          role="status"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-950"
        >
          <span aria-hidden="true" className="mr-1.5 font-semibold">
            ✓
          </span>
          {statusMessage}
        </div>
      ) : null}

      {canManageAuditees ? (
        <section
          aria-labelledby="create-auditee-heading"
          className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <h2 id="create-auditee-heading" className="text-base font-semibold text-slate-900">
            Add supplier or client auditee
          </h2>
          <p className="mt-1 text-sm text-slate-600">
            Register a supplier, vendor, or client organization so you can attach targets and run
            second- or third-party audits.
          </p>

          <form onSubmit={handleCreateSubmit} className="mt-5 space-y-4">
            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label htmlFor="auditee-name" className="block text-sm font-medium text-slate-800">
                  Auditee name
                </label>
                <input
                  id="auditee-name"
                  type="text"
                  required
                  disabled={pending}
                  value={name}
                  onChange={(event) => setName(event.target.value)}
                  placeholder="CloudVault Payments"
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>

              <div>
                <label
                  htmlFor="auditee-contact-name"
                  className="block text-sm font-medium text-slate-800"
                >
                  Primary contact name (optional)
                </label>
                <input
                  id="auditee-contact-name"
                  type="text"
                  disabled={pending}
                  value={contactName}
                  onChange={(event) => setContactName(event.target.value)}
                  placeholder="Samira Haddad"
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>
            </div>

            <div className="grid gap-4 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="auditee-contact-email"
                  className="block text-sm font-medium text-slate-800"
                >
                  Primary contact email (optional)
                </label>
                <input
                  id="auditee-contact-email"
                  type="email"
                  disabled={pending}
                  value={contactEmail}
                  onChange={(event) => setContactEmail(event.target.value)}
                  placeholder="security@cloudvault.example"
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>

              <div>
                <label
                  htmlFor="auditee-contact-role"
                  className="block text-sm font-medium text-slate-800"
                >
                  Primary contact role (optional)
                </label>
                <input
                  id="auditee-contact-role"
                  type="text"
                  disabled={pending}
                  value={contactRole}
                  onChange={(event) => setContactRole(event.target.value)}
                  placeholder="CISO"
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
                />
              </div>
            </div>

            <div className="flex justify-end">
              <button
                type="submit"
                disabled={pending}
                className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {pending ? 'Creating…' : 'Create auditee'}
              </button>
            </div>
          </form>
        </section>
      ) : null}

      <section aria-labelledby="auditees-list-heading" className="space-y-4">
        <h2 id="auditees-list-heading" className="text-lg font-semibold text-slate-900">
          Auditees directory
        </h2>

        <div data-testid="auditees-list" className="space-y-4">
          {auditees.map((auditee) => {
            const auditeeTargets = targetsByAuditee.get(auditee.id) ?? [];
            const displayedTargetCount = Math.max(auditee.targetCount, auditeeTargets.length);

            return (
              <article
                key={auditee.id}
                data-testid={`auditee-card-${auditee.id}`}
                className="rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
              >
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1.5">
                    <div className="flex flex-wrap items-center gap-2.5">
                      <h3 className="text-base font-semibold text-slate-900">
                        <Link
                          href={`/auditees/${auditee.id}`}
                          className="hover:underline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {auditee.name}
                        </Link>
                      </h3>

                      {auditee.isSelf ? (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 text-xs font-medium text-emerald-950">
                          <span aria-hidden="true">★</span>
                          <span>Own organization</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                          <span aria-hidden="true">◆</span>
                          <span>Supplier / client</span>
                        </span>
                      )}
                    </div>

                    <p className="text-xs text-slate-600">
                      {displayedTargetCount} {displayedTargetCount === 1 ? 'target' : 'targets'} ·{' '}
                      {auditee.auditCount} {auditee.auditCount === 1 ? 'audit' : 'audits'}
                    </p>

                    {auditee.contacts.length > 0 ? (
                      <p className="text-xs text-slate-700">
                        Contacts:{' '}
                        {auditee.contacts
                          .map((contact) =>
                            [
                              contact.name,
                              contact.role ? `(${contact.role})` : null,
                              contact.email ? `<${contact.email}>` : null,
                            ]
                              .filter(Boolean)
                              .join(' '),
                          )
                          .join(' · ')}
                      </p>
                    ) : null}
                  </div>

                  <Link
                    href={`/auditees/${auditee.id}`}
                    className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Manage targets &amp; details
                  </Link>
                </div>

                {auditeeTargets.length > 0 ? (
                  <div className="mt-4 flex flex-wrap gap-2 border-t border-slate-100 pt-3">
                    {auditeeTargets.map((target) => (
                      <span
                        key={target.id}
                        className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 bg-slate-50 px-2.5 py-1 text-xs text-slate-800"
                      >
                        <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]}</span>
                        <span className="font-medium">{target.name}</span>
                        <span className="text-slate-500">
                          ({TARGET_TYPE_LABELS[target.type]} · {target.environment})
                        </span>
                      </span>
                    ))}
                  </div>
                ) : null}
              </article>
            );
          })}
        </div>
      </section>
    </div>
  );
}
