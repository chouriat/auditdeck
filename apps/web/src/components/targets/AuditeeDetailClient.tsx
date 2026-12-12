'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditeeAuditHistoryResponse,
  type AuditeeResponse,
  type TargetResponse,
} from '@auditdeck/api-client';
import { type ContactPerson } from '@auditdeck/core';

import {
  createTargetFormDraft,
  getTargetIdentifierDisplayGroups,
  parseTargetFormDraft,
  TARGET_TYPE_ICONS,
  TARGET_TYPE_LABELS,
  TargetFormFields,
  type TargetFormDraft,
} from './TargetFormFields';

export interface AuditeeDetailClientProps {
  readonly initialAuditee: AuditeeResponse;
  readonly initialTargets: readonly TargetResponse[];
  readonly initialAudits: readonly AuditeeAuditHistoryResponse[];
  readonly canManageAuditee: boolean;
  readonly canManageTargets: boolean;
}

interface EditableContactRow {
  readonly key: string;
  readonly name: string;
  readonly email: string;
  readonly role: string;
}

function toEditableContacts(contacts: readonly ContactPerson[]): EditableContactRow[] {
  return contacts.map((contact, idx) => ({
    key: `contact-${idx}`,
    name: contact.name,
    email: contact.email ?? '',
    role: contact.role ?? '',
  }));
}

function sortTargets(items: readonly TargetResponse[]): TargetResponse[] {
  return [...items].sort((a, b) => a.name.localeCompare(b.name));
}

export function AuditeeDetailClient({
  initialAuditee,
  initialTargets,
  initialAudits,
  canManageAuditee,
  canManageTargets,
}: AuditeeDetailClientProps) {
  const router = useRouter();
  const [auditee, setAuditee] = useState<AuditeeResponse>(initialAuditee);
  const [targets, setTargets] = useState<readonly TargetResponse[]>(() =>
    sortTargets(initialTargets),
  );

  // Auditee edit state
  const [auditeeName, setAuditeeName] = useState(initialAuditee.name);
  const [contactRows, setContactRows] = useState<EditableContactRow[]>(() =>
    toEditableContacts(initialAuditee.contacts),
  );
  const [contactSeq, setContactSeq] = useState(initialAuditee.contacts.length);
  const [savingAuditee, setSavingAuditee] = useState(false);
  const [confirmDeleteAuditee, setConfirmDeleteAuditee] = useState(false);
  const [deletingAuditee, setDeletingAuditee] = useState(false);

  // Target create/edit/delete state
  const [showCreateTarget, setShowCreateTarget] = useState(false);
  const [createDraft, setCreateDraft] = useState<TargetFormDraft>(() => createTargetFormDraft());
  const [creatingTarget, setCreatingTarget] = useState(false);

  const [editingTargetId, setEditingTargetId] = useState<string | null>(null);
  const [editDraft, setEditDraft] = useState<TargetFormDraft>(() => createTargetFormDraft());
  const [savingTargetId, setSavingTargetId] = useState<string | null>(null);

  const [confirmDeleteTargetId, setConfirmDeleteTargetId] = useState<string | null>(null);
  const [deletingTargetId, setDeletingTargetId] = useState<string | null>(null);

  // Feedback banners
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  function handleAddContactRow() {
    const nextSeq = contactSeq + 1;
    setContactSeq(nextSeq);
    setContactRows((prev) => [
      ...prev,
      { key: `contact-${nextSeq}`, name: '', email: '', role: '' },
    ]);
  }

  function handleUpdateContactRow(key: string, field: 'name' | 'email' | 'role', value: string) {
    setContactRows((prev) =>
      prev.map((row) => (row.key === key ? { ...row, [field]: value } : row)),
    );
  }

  function handleRemoveContactRow(key: string) {
    setContactRows((prev) => prev.filter((row) => row.key !== key));
  }

  async function handleSaveAuditee(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManageAuditee) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedName = auditeeName.trim();
    if (trimmedName.length === 0) {
      setErrorMessage('Auditee name must not be empty.');
      return;
    }

    const parsedContacts: ContactPerson[] = [];
    for (const row of contactRows) {
      const cName = row.name.trim();
      const cEmail = row.email.trim();
      const cRole = row.role.trim();
      if (cName.length === 0 && cEmail.length === 0 && cRole.length === 0) {
        continue;
      }
      if (cName.length === 0) {
        setErrorMessage('Every contact row must include a contact name.');
        return;
      }
      parsedContacts.push({
        name: cName,
        ...(cEmail.length > 0 ? { email: cEmail } : {}),
        ...(cRole.length > 0 ? { role: cRole } : {}),
      });
    }

    setSavingAuditee(true);
    try {
      const { auditee: updated } = await apiClient.auditees.update(auditee.id, {
        name: trimmedName,
        contacts: parsedContacts,
      });
      setAuditee(updated);
      setAuditeeName(updated.name);
      setContactRows(toEditableContacts(updated.contacts));
      setStatusMessage(`Saved changes to "${updated.name}".`);
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to update auditee right now.',
      );
    } finally {
      setSavingAuditee(false);
    }
  }

  async function handleDeleteAuditee() {
    if (!canManageAuditee || auditee.isSelf) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);
    setDeletingAuditee(true);
    try {
      await apiClient.auditees.delete(auditee.id);
      router.push('/auditees');
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to delete auditee right now.',
      );
      setConfirmDeleteAuditee(false);
    } finally {
      setDeletingAuditee(false);
    }
  }

  async function handleCreateTarget(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManageTargets) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);

    let payload;
    try {
      payload = parseTargetFormDraft(createDraft);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Check target fields.');
      return;
    }

    setCreatingTarget(true);
    try {
      const { target } = await apiClient.targets.create({
        auditeeId: auditee.id,
        name: payload.name,
        type: payload.type,
        environment: payload.environment,
        identifiers: payload.identifiers,
        ...(payload.techStack !== null ? { techStack: payload.techStack } : {}),
        ...(payload.ownerContact !== null ? { ownerContact: payload.ownerContact } : {}),
      });
      setTargets((prev) => sortTargets([...prev, target]));
      setCreateDraft(createTargetFormDraft());
      setShowCreateTarget(false);
      setStatusMessage(`Added target "${target.name}".`);
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to create target right now.',
      );
    } finally {
      setCreatingTarget(false);
    }
  }

  function startEditingTarget(target: TargetResponse) {
    setErrorMessage(null);
    setStatusMessage(null);
    setConfirmDeleteTargetId(null);
    setEditingTargetId(target.id);
    setEditDraft(createTargetFormDraft(target));
  }

  async function handleSaveTarget(event: FormEvent<HTMLFormElement>, targetId: string) {
    event.preventDefault();
    if (!canManageTargets) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);

    let payload;
    try {
      payload = parseTargetFormDraft(editDraft);
    } catch (err) {
      setErrorMessage(err instanceof Error ? err.message : 'Check target fields.');
      return;
    }

    setSavingTargetId(targetId);
    try {
      const { target: updated } = await apiClient.targets.update(targetId, {
        name: payload.name,
        type: payload.type,
        environment: payload.environment,
        identifiers: payload.identifiers,
        techStack: payload.techStack,
        ownerContact: payload.ownerContact,
      });
      setTargets((prev) =>
        sortTargets(prev.map((item) => (item.id === updated.id ? updated : item))),
      );
      setEditingTargetId(null);
      setStatusMessage(`Updated target "${updated.name}".`);
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to update target right now.',
      );
    } finally {
      setSavingTargetId(null);
    }
  }

  async function handleDeleteTarget(target: TargetResponse) {
    if (!canManageTargets) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);
    setDeletingTargetId(target.id);
    try {
      await apiClient.targets.delete(target.id);
      setTargets((prev) => prev.filter((item) => item.id !== target.id));
      setConfirmDeleteTargetId(null);
      setStatusMessage(`Deleted target "${target.name}".`);
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to delete target right now.',
      );
      setConfirmDeleteTargetId(null);
    } finally {
      setDeletingTargetId(null);
    }
  }

  return (
    <div className="space-y-8">
      <div>
        <Link
          href="/auditees"
          className="inline-flex items-center gap-1.5 text-sm font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <span aria-hidden="true">←</span>
          <span>Back to auditees &amp; targets</span>
        </Link>

        <div className="mt-3 flex flex-wrap items-center gap-3">
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{auditee.name}</h1>

          {auditee.isSelf ? (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-emerald-300 bg-emerald-50 px-3 py-1 text-xs font-medium text-emerald-950">
              <span aria-hidden="true">★</span>
              <span>Own organization</span>
            </span>
          ) : (
            <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-100 px-3 py-1 text-xs font-medium text-slate-800">
              <span aria-hidden="true">◆</span>
              <span>Supplier / client</span>
            </span>
          )}
        </div>

        <p className="mt-1 text-sm text-slate-600">
          {targets.length} {targets.length === 1 ? 'target' : 'targets'} · {initialAudits.length}{' '}
          {initialAudits.length === 1 ? 'visible audit' : 'visible audits'}
        </p>
      </div>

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

      <section
        aria-labelledby="auditee-profile-heading"
        className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <h2 id="auditee-profile-heading" className="text-base font-semibold text-slate-900">
          Auditee profile &amp; contacts
        </h2>

        {canManageAuditee ? (
          <form onSubmit={handleSaveAuditee} className="mt-4 space-y-5">
            <div>
              <label
                htmlFor="edit-auditee-name"
                className="block text-sm font-medium text-slate-800"
              >
                Auditee name
              </label>
              <input
                id="edit-auditee-name"
                type="text"
                required
                disabled={savingAuditee}
                value={auditeeName}
                onChange={(event) => setAuditeeName(event.target.value)}
                className="mt-1.5 block w-full max-w-md rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:bg-slate-100"
              />
            </div>

            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-sm font-medium text-slate-800">Contacts</span>
                <button
                  type="button"
                  disabled={savingAuditee}
                  onClick={handleAddContactRow}
                  className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  + Add contact
                </button>
              </div>

              {contactRows.length === 0 ? (
                <p className="text-xs text-slate-600">No contacts added yet.</p>
              ) : (
                <div className="space-y-3">
                  {contactRows.map((row, index) => (
                    <div
                      key={row.key}
                      className="grid gap-3 rounded-lg border border-slate-200 bg-slate-50/70 p-3 sm:grid-cols-4"
                    >
                      <div>
                        <label
                          htmlFor={`${row.key}-name`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Contact {index + 1} name
                        </label>
                        <input
                          id={`${row.key}-name`}
                          type="text"
                          disabled={savingAuditee}
                          value={row.name}
                          onChange={(event) =>
                            handleUpdateContactRow(row.key, 'name', event.target.value)
                          }
                          placeholder="Samira Haddad"
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>

                      <div>
                        <label
                          htmlFor={`${row.key}-email`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Contact {index + 1} email
                        </label>
                        <input
                          id={`${row.key}-email`}
                          type="email"
                          disabled={savingAuditee}
                          value={row.email}
                          onChange={(event) =>
                            handleUpdateContactRow(row.key, 'email', event.target.value)
                          }
                          placeholder="security@example.com"
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>

                      <div>
                        <label
                          htmlFor={`${row.key}-role`}
                          className="block text-xs font-medium text-slate-700"
                        >
                          Contact {index + 1} role
                        </label>
                        <input
                          id={`${row.key}-role`}
                          type="text"
                          disabled={savingAuditee}
                          value={row.role}
                          onChange={(event) =>
                            handleUpdateContactRow(row.key, 'role', event.target.value)
                          }
                          placeholder="Security Lead"
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>

                      <div className="flex items-end justify-end">
                        <button
                          type="button"
                          disabled={savingAuditee}
                          onClick={() => handleRemoveContactRow(row.key)}
                          className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Remove
                        </button>
                      </div>
                    </div>
                  ))}
                </div>
              )}
            </div>

            <div className="flex flex-wrap items-center justify-between gap-4 border-t border-slate-100 pt-4">
              <div>
                {auditee.isSelf ? (
                  <div className="space-y-1">
                    <button
                      type="button"
                      disabled
                      className="inline-flex cursor-not-allowed items-center justify-center rounded-lg border border-slate-200 bg-slate-100 px-3 py-1.5 text-xs font-medium text-slate-500"
                    >
                      Delete auditee
                    </button>
                    <p data-testid="self-auditee-delete-guard" className="text-xs text-slate-600">
                      The organization&apos;s own auditee is created with the workspace and cannot
                      be deleted.
                    </p>
                  </div>
                ) : confirmDeleteAuditee ? (
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-xs font-medium text-red-900">
                      Delete &ldquo;{auditee.name}&rdquo;?
                    </span>
                    <button
                      type="button"
                      disabled={deletingAuditee}
                      onClick={handleDeleteAuditee}
                      className="inline-flex items-center justify-center rounded-lg bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-700 disabled:opacity-60"
                    >
                      {deletingAuditee ? 'Deleting…' : 'Confirm delete auditee'}
                    </button>
                    <button
                      type="button"
                      disabled={deletingAuditee}
                      onClick={() => setConfirmDeleteAuditee(false)}
                      className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Cancel
                    </button>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => setConfirmDeleteAuditee(true)}
                    className="inline-flex items-center justify-center rounded-lg border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-800 hover:bg-red-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-700"
                  >
                    Delete auditee
                  </button>
                )}
              </div>

              <button
                type="submit"
                disabled={savingAuditee}
                className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {savingAuditee ? 'Saving…' : 'Save auditee details'}
              </button>
            </div>
          </form>
        ) : (
          <div className="mt-3 space-y-2 text-sm text-slate-700">
            {auditee.contacts.length === 0 ? (
              <p className="text-slate-600">No contacts recorded for this auditee.</p>
            ) : (
              <ul className="space-y-1">
                {auditee.contacts.map((contact, idx) => (
                  <li key={`${contact.name}-${idx}`}>
                    <span className="font-medium text-slate-900">{contact.name}</span>
                    {contact.role ? ` · ${contact.role}` : ''}
                    {contact.email ? ` (${contact.email})` : ''}
                  </li>
                ))}
              </ul>
            )}
          </div>
        )}
      </section>

      <section
        aria-labelledby="auditee-targets-heading"
        className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 id="auditee-targets-heading" className="text-base font-semibold text-slate-900">
              Targets ({targets.length})
            </h2>
            <p className="mt-0.5 text-sm text-slate-600">
              Websites, APIs, mobile applications, infrastructure, or whole-organization scopes
              owned by {auditee.name}.
            </p>
          </div>

          {canManageTargets ? (
            <button
              type="button"
              onClick={() => {
                setErrorMessage(null);
                setStatusMessage(null);
                setShowCreateTarget((prev) => !prev);
              }}
              className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-3.5 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {showCreateTarget ? 'Close target form' : 'Add target'}
            </button>
          ) : null}
        </div>

        {canManageTargets && showCreateTarget ? (
          <form
            onSubmit={handleCreateTarget}
            className="mt-6 rounded-xl border border-slate-200 bg-slate-50/50 p-5"
          >
            <h3 className="mb-4 text-sm font-semibold text-slate-900">New target</h3>
            <TargetFormFields
              idPrefix="create"
              draft={createDraft}
              onChange={setCreateDraft}
              disabled={creatingTarget}
            />

            <div className="mt-5 flex justify-end gap-2.5">
              <button
                type="button"
                disabled={creatingTarget}
                onClick={() => setShowCreateTarget(false)}
                className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={creatingTarget}
                className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:opacity-60"
              >
                {creatingTarget ? 'Creating…' : 'Create target'}
              </button>
            </div>
          </form>
        ) : null}

        {targets.length === 0 ? (
          <div className="mt-6 rounded-lg border border-dashed border-slate-300 p-8 text-center">
            <p className="text-sm font-medium text-slate-900">
              No targets registered for this auditee yet
            </p>
            <p className="mt-1 text-xs text-slate-600">
              {canManageTargets
                ? 'Select "Add target" above to register a website, API, mobile app, infrastructure range, or organization scope.'
                : 'An owner or lead auditor can register targets for this auditee.'}
            </p>
          </div>
        ) : (
          <div data-testid="auditee-targets-list" className="mt-6 space-y-4">
            {targets.map((target) => {
              const isEditing = editingTargetId === target.id;
              const identifierGroups = getTargetIdentifierDisplayGroups(
                target.type,
                target.identifiers,
              );

              return (
                <article
                  key={target.id}
                  data-testid={`target-card-${target.id}`}
                  className="rounded-xl border border-slate-200 bg-white p-5"
                >
                  {isEditing ? (
                    <form
                      onSubmit={(event) => handleSaveTarget(event, target.id)}
                      className="space-y-4"
                    >
                      <h3 className="text-sm font-semibold text-slate-900">
                        Edit target: {target.name}
                      </h3>
                      <TargetFormFields
                        idPrefix={`edit-${target.id}`}
                        draft={editDraft}
                        onChange={setEditDraft}
                        disabled={savingTargetId === target.id}
                      />
                      <div className="flex justify-end gap-2.5">
                        <button
                          type="button"
                          disabled={savingTargetId === target.id}
                          onClick={() => setEditingTargetId(null)}
                          className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3.5 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Cancel
                        </button>
                        <button
                          type="submit"
                          disabled={savingTargetId === target.id}
                          className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
                        >
                          {savingTargetId === target.id ? 'Saving…' : 'Save target'}
                        </button>
                      </div>
                    </form>
                  ) : (
                    <div className="space-y-3">
                      <div className="flex flex-wrap items-start justify-between gap-3">
                        <div className="space-y-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <h3 className="text-base font-semibold text-slate-900">
                              {target.name}
                            </h3>
                            <span className="inline-flex items-center gap-1.5 rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                              <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]}</span>
                              <span>{TARGET_TYPE_LABELS[target.type]}</span>
                            </span>
                            <span className="inline-flex items-center gap-1 rounded-full border border-blue-200 bg-blue-50 px-2.5 py-0.5 text-xs font-medium text-blue-950">
                              <span aria-hidden="true">●</span>
                              <span>{target.environment}</span>
                            </span>
                          </div>
                        </div>

                        {canManageTargets ? (
                          <div className="flex flex-wrap items-center gap-2">
                            <button
                              type="button"
                              onClick={() => startEditingTarget(target)}
                              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                            >
                              Edit target
                            </button>

                            {confirmDeleteTargetId === target.id ? (
                              <>
                                <button
                                  type="button"
                                  disabled={deletingTargetId === target.id}
                                  onClick={() => handleDeleteTarget(target)}
                                  className="inline-flex items-center justify-center rounded-lg bg-red-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-red-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-700 disabled:opacity-60"
                                >
                                  {deletingTargetId === target.id
                                    ? 'Deleting…'
                                    : 'Confirm delete target'}
                                </button>
                                <button
                                  type="button"
                                  disabled={deletingTargetId === target.id}
                                  onClick={() => setConfirmDeleteTargetId(null)}
                                  className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  Cancel
                                </button>
                              </>
                            ) : (
                              <button
                                type="button"
                                onClick={() => setConfirmDeleteTargetId(target.id)}
                                className="inline-flex items-center justify-center rounded-lg border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-800 hover:bg-red-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-red-700"
                              >
                                Delete target
                              </button>
                            )}
                          </div>
                        ) : null}
                      </div>

                      {target.type === 'ORGANIZATION' ? (
                        <p className="text-xs text-slate-600">
                          Whole-organization scope (policies, people, and processes).
                        </p>
                      ) : identifierGroups.length === 0 ? (
                        <p className="text-xs text-slate-500">No technical identifiers recorded.</p>
                      ) : (
                        <dl className="grid gap-2 sm:grid-cols-2">
                          {identifierGroups.map((group) => (
                            <div
                              key={group.field}
                              className="rounded-lg border border-slate-100 bg-slate-50 px-3 py-2"
                            >
                              <dt className="text-xs font-medium text-slate-600">{group.label}</dt>
                              <dd className="mt-1 flex flex-wrap gap-1.5">
                                {group.values.map((val) => (
                                  <code
                                    key={val}
                                    className="rounded bg-white px-1.5 py-0.5 font-mono text-xs text-slate-900 ring-1 ring-slate-200"
                                  >
                                    {val}
                                  </code>
                                ))}
                              </dd>
                            </div>
                          ))}
                        </dl>
                      )}

                      {target.techStack &&
                      (target.techStack.technologies.length > 0 || target.techStack.notes) ? (
                        <div className="text-xs text-slate-700">
                          {target.techStack.technologies.length > 0 ? (
                            <span>
                              <span className="font-medium text-slate-800">Stack:</span>{' '}
                              {target.techStack.technologies.join(', ')}
                            </span>
                          ) : null}
                          {target.techStack.technologies.length > 0 && target.techStack.notes
                            ? ' · '
                            : null}
                          {target.techStack.notes ? (
                            <span>
                              <span className="font-medium text-slate-800">Notes:</span>{' '}
                              {target.techStack.notes}
                            </span>
                          ) : null}
                        </div>
                      ) : null}

                      {target.ownerContact ? (
                        <p className="text-xs text-slate-700">
                          <span className="font-medium text-slate-800">Owner:</span>{' '}
                          {target.ownerContact.name}
                          {target.ownerContact.role ? ` (${target.ownerContact.role})` : ''}
                          {target.ownerContact.email ? ` · ${target.ownerContact.email}` : ''}
                        </p>
                      ) : null}
                    </div>
                  )}
                </article>
              );
            })}
          </div>
        )}
      </section>

      <section
        aria-labelledby="auditee-audits-heading"
        className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
      >
        <h2 id="auditee-audits-heading" className="text-base font-semibold text-slate-900">
          Audit history ({initialAudits.length})
        </h2>

        {initialAudits.length === 0 ? (
          <p className="mt-2 text-sm text-slate-600">No audits recorded for this auditee yet.</p>
        ) : (
          <ul className="mt-4 divide-y divide-slate-100">
            {initialAudits.map((audit) => (
              <li key={audit.id} className="flex items-center justify-between gap-4 py-3">
                <div>
                  <p className="text-sm font-medium text-slate-900">{audit.title}</p>
                  <p className="text-xs text-slate-600">{audit.party}</p>
                </div>
                <span className="rounded-full border border-slate-300 bg-slate-100 px-3 py-1 text-xs font-medium text-slate-800">
                  {audit.status}
                </span>
              </li>
            ))}
          </ul>
        )}
      </section>
    </div>
  );
}
