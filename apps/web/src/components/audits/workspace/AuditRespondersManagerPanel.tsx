'use client';

import { type FormEvent, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditResponderInvitationResponse,
  type AuditResponderResponse,
} from '@auditdeck/api-client';
import { type AuditStatus } from '@auditdeck/core';

export interface AuditRespondersManagerPanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly responders: readonly AuditResponderResponse[];
  readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  readonly canManageResponders: boolean;
  readonly idPrefix?: string;
  readonly onRespondersChange: (next: {
    readonly responders: readonly AuditResponderResponse[];
    readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  }) => void;
}

function formatDateShort(iso: string): string {
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toISOString().slice(0, 10);
}

export function AuditRespondersManagerPanel({
  auditId,
  auditStatus,
  responders,
  pendingInvitations,
  canManageResponders,
  idPrefix = 'audit-responders',
  onRespondersChange,
}: AuditRespondersManagerPanelProps) {
  const [emailInput, setEmailInput] = useState('');
  const [inviting, setInviting] = useState(false);
  const [removingId, setRemovingId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const isClosedOrArchived = auditStatus === 'CLOSED' || auditStatus === 'ARCHIVED';
  const canEdit = canManageResponders && !isClosedOrArchived;

  async function handleInviteSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const cleanEmail = emailInput.trim().toLowerCase();
    if (cleanEmail.length === 0) {
      setErrorMessage('Enter an email address to invite an auditee responder.');
      return;
    }

    setErrorMessage(null);
    setStatusMessage(null);
    setInviting(true);
    try {
      const response = await apiClient.audits.inviteResponder(auditId, { email: cleanEmail });
      setEmailInput('');

      if (response.kind === 'attached_existing_responder' && response.responder) {
        const nextResponders = responders.some((r) => r.userId === response.responder!.userId)
          ? responders
          : [...responders, response.responder].sort((a, b) => a.name.localeCompare(b.name));
        const nextInvites = pendingInvitations.filter(
          (inv) => inv.email.toLowerCase() !== cleanEmail,
        );
        onRespondersChange({
          responders: nextResponders,
          pendingInvitations: nextInvites,
        });
        setStatusMessage(
          response.alreadyAttached
            ? `${response.responder.email} is already an active responder on this audit.`
            : `Granted ${response.responder.name} (${response.responder.email}) responder access to this audit.`,
        );
      } else if (response.invitation) {
        const nextInvites = [
          ...pendingInvitations.filter((inv) => inv.id !== response.invitation!.id),
          response.invitation,
        ];
        onRespondersChange({
          responders,
          pendingInvitations: nextInvites,
        });
        setStatusMessage(`Sent audit-scoped responder invitation to ${response.invitation.email}.`);
      }
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to invite auditee responder right now.',
      );
    } finally {
      setInviting(false);
    }
  }

  async function handleRemove(targetId: string, label: string) {
    setErrorMessage(null);
    setStatusMessage(null);
    setRemovingId(targetId);
    try {
      const removed = await apiClient.audits.removeResponder(auditId, targetId);
      onRespondersChange({
        responders: responders.filter((r) => r.userId !== targetId),
        pendingInvitations: pendingInvitations.filter((inv) => inv.id !== targetId),
      });
      setStatusMessage(
        removed.kind === 'canceled_invitation'
          ? `Canceled pending responder invitation for ${label}.`
          : `Removed ${label} from this audit.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to revoke responder access.',
      );
    } finally {
      setRemovingId(null);
    }
  }

  return (
    <div
      data-testid={`${idPrefix}-panel`}
      className="space-y-3 rounded-xl border border-slate-300 bg-slate-50 p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">Auditee responders</h3>
          <p className="text-xs text-slate-700">
            Responders are strictly scoped to this audit: they can view addressed evidence requests
            and shared non-internal findings, and receive 404 on every other audit.
          </p>
        </div>
        <span className="rounded-full border border-slate-300 bg-white px-2.5 py-0.5 text-xs font-semibold text-slate-800">
          {responders.length} active · {pendingInvitations.length} pending
        </span>
      </div>

      {errorMessage ? (
        <p
          role="alert"
          data-testid={`${idPrefix}-error`}
          className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </p>
      ) : null}

      {statusMessage ? (
        <p
          role="status"
          data-testid={`${idPrefix}-status`}
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-950"
        >
          {statusMessage}
        </p>
      ) : null}

      {canEdit ? (
        <form
          data-testid={`${idPrefix}-invite-form`}
          onSubmit={(event) => void handleInviteSubmit(event)}
          className="flex flex-wrap items-end gap-2"
        >
          <div className="min-w-60 flex-1">
            <label
              htmlFor={`${idPrefix}-email-input`}
              className="block text-xs font-semibold text-slate-800"
            >
              Invite responder by email (scoped to this audit) *
            </label>
            <input
              id={`${idPrefix}-email-input`}
              type="email"
              required
              disabled={inviting}
              value={emailInput}
              data-testid={`${idPrefix}-email-input`}
              onChange={(event) => setEmailInput(event.target.value)}
              placeholder="e.g. compliance@supplier.example"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
          <button
            type="submit"
            disabled={inviting}
            data-testid={`${idPrefix}-invite-btn`}
            className="rounded-lg bg-slate-900 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            {inviting ? 'Sending…' : 'Invite responder'}
          </button>
        </form>
      ) : null}

      {responders.length === 0 && pendingInvitations.length === 0 ? (
        <p data-testid={`${idPrefix}-empty`} className="text-xs text-slate-700">
          No auditee responders have been invited to this audit yet.
        </p>
      ) : (
        <ul className="grid gap-2 sm:grid-cols-2">
          {responders.map((responder) => (
            <li
              key={responder.userId}
              data-testid={`audit-responder-row-${responder.userId}`}
              className="flex items-center justify-between gap-2 rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs"
            >
              <div className="min-w-0">
                <p className="truncate font-semibold text-slate-900">{responder.name}</p>
                <p className="truncate text-slate-700">{responder.email}</p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-xs font-semibold text-emerald-950">
                  <span aria-hidden="true">✓</span>
                  <span>Active</span>
                </span>
                {canEdit ? (
                  <button
                    type="button"
                    disabled={removingId === responder.userId}
                    data-testid={`remove-responder-btn-${responder.userId}`}
                    onClick={() => void handleRemove(responder.userId, responder.email)}
                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {removingId === responder.userId ? 'Removing…' : 'Remove'}
                  </button>
                ) : null}
              </div>
            </li>
          ))}

          {pendingInvitations.map((invite) => (
            <li
              key={invite.id}
              data-testid={`audit-responder-invite-row-${invite.id}`}
              className="flex items-center justify-between gap-2 rounded-lg border border-amber-300 bg-white px-3 py-2 text-xs"
            >
              <div className="min-w-0">
                <p className="truncate font-semibold text-slate-900">{invite.email}</p>
                <p className="truncate text-slate-700">
                  Pending invite · expires {formatDateShort(invite.expiresAt)}
                </p>
              </div>
              <div className="flex shrink-0 items-center gap-2">
                <span className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-950">
                  <span aria-hidden="true">○</span>
                  <span>Invited</span>
                </span>
                {canEdit ? (
                  <button
                    type="button"
                    disabled={removingId === invite.id}
                    data-testid={`cancel-responder-invite-btn-${invite.id}`}
                    onClick={() => void handleRemove(invite.id, invite.email)}
                    className="rounded-md border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {removingId === invite.id ? 'Canceling…' : 'Cancel'}
                  </button>
                ) : null}
              </div>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}
