'use client';

import { useRouter } from 'next/navigation';
import { type FormEvent, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type OrganizationInvitationResponse,
  type OrganizationMemberResponse,
} from '@auditdeck/api-client';
import { OrgMemberRoleValues, type OrgMemberRole, type Role } from '@auditdeck/core';

export interface OrgMembersPanelProps {
  readonly initialMembers: readonly OrganizationMemberResponse[];
  readonly initialInvitations: readonly OrganizationInvitationResponse[];
  readonly currentUserId: string;
  readonly canManage: boolean;
}

const ROLE_LABELS: Readonly<Record<Role, string>> = Object.freeze({
  OWNER: 'Owner',
  LEAD_AUDITOR: 'Lead Auditor',
  AUDITOR: 'Auditor',
  VIEWER: 'Viewer (Client)',
  AUDITEE_RESPONDER: 'Auditee Responder',
});

export function OrgMembersPanel({
  initialMembers,
  initialInvitations,
  currentUserId,
  canManage,
}: OrgMembersPanelProps) {
  const router = useRouter();
  const [members, setMembers] = useState<readonly OrganizationMemberResponse[]>(initialMembers);
  const [invitations, setInvitations] =
    useState<readonly OrganizationInvitationResponse[]>(initialInvitations);
  const [inviteEmail, setInviteEmail] = useState('');
  const [inviteRole, setInviteRole] = useState<OrgMemberRole>('AUDITOR');
  const [invitePending, setInvitePending] = useState(false);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);

  const ownerCount = members.filter((m) => m.role === 'OWNER').length;

  async function handleInviteSubmit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canManage) {
      return;
    }
    setErrorMessage(null);
    setStatusMessage(null);

    const trimmedEmail = inviteEmail.trim();
    if (trimmedEmail.length === 0) {
      setErrorMessage('Enter an email address to send an invitation.');
      return;
    }

    setInvitePending(true);
    try {
      const { invitation } = await apiClient.org.inviteMember({
        email: trimmedEmail,
        role: inviteRole,
      });
      setInvitations((prev) => [
        invitation,
        ...prev.filter((item) => item.email.toLowerCase() !== invitation.email.toLowerCase()),
      ]);
      setInviteEmail('');
      setStatusMessage(
        `Invitation sent to ${invitation.email} as ${ROLE_LABELS[invitation.role] ?? invitation.role}.`,
      );
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to send invitation right now.',
      );
    } finally {
      setInvitePending(false);
    }
  }

  async function handleRoleChange(membershipId: string, nextRole: OrgMemberRole) {
    setErrorMessage(null);
    setStatusMessage(null);
    setBusyId(membershipId);
    try {
      const { member } = await apiClient.org.updateMemberRole(membershipId, { role: nextRole });
      setMembers((prev) => prev.map((item) => (item.id === member.id ? member : item)));
      setStatusMessage(
        `Updated ${member.user.name}'s role to ${ROLE_LABELS[member.role] ?? member.role}.`,
      );
      router.refresh();
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to update member role.',
      );
    } finally {
      setBusyId(null);
    }
  }

  async function handleRemoveMember(member: OrganizationMemberResponse) {
    setErrorMessage(null);
    setStatusMessage(null);
    setBusyId(member.id);
    try {
      await apiClient.org.removeMember(member.id);
      setMembers((prev) => prev.filter((item) => item.id !== member.id));
      setStatusMessage(`Removed ${member.user.name} from the organization.`);
      router.refresh();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'Unable to remove member.');
    } finally {
      setBusyId(null);
    }
  }

  async function handleCancelInvitation(invitation: OrganizationInvitationResponse) {
    setErrorMessage(null);
    setStatusMessage(null);
    setBusyId(invitation.id);
    try {
      await apiClient.org.cancelInvitation(invitation.id);
      setInvitations((prev) => prev.filter((item) => item.id !== invitation.id));
      setStatusMessage(`Canceled pending invitation for ${invitation.email}.`);
      router.refresh();
    } catch (err) {
      setErrorMessage(err instanceof ApiClientError ? err.message : 'Unable to cancel invitation.');
    } finally {
      setBusyId(null);
    }
  }

  return (
    <section
      aria-labelledby="org-members-heading"
      className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="mb-5">
        <h2 id="org-members-heading" className="text-lg font-semibold text-slate-900">
          Team members &amp; invitations
        </h2>
        <p className="mt-1 text-sm text-slate-600">
          Manage organization roles and invite auditors or clients by email (invitations expire
          after 7 days).
        </p>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          className="mb-4 flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-sm text-red-900"
        >
          <span aria-hidden="true" className="font-bold">
            !
          </span>
          <span>{errorMessage}</span>
        </div>
      ) : null}

      {statusMessage ? (
        <div
          role="status"
          className="mb-4 flex items-start gap-2 rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-sm text-emerald-950"
        >
          <span aria-hidden="true" className="font-bold">
            ✓
          </span>
          <span>{statusMessage}</span>
        </div>
      ) : null}

      {canManage ? (
        <form
          onSubmit={handleInviteSubmit}
          className="mb-6 rounded-lg border border-slate-200 bg-slate-50 p-4"
          noValidate
        >
          <p className="text-sm font-medium text-slate-900">Invite member by email</p>
          <div className="mt-3 flex flex-col gap-3 sm:flex-row sm:items-end">
            <div className="flex-1">
              <label
                htmlFor="invite-member-email"
                className="block text-xs font-medium text-slate-700"
              >
                Invite email address
              </label>
              <input
                id="invite-member-email"
                name="email"
                type="email"
                required
                placeholder="auditor@example.com"
                value={inviteEmail}
                onChange={(e) => setInviteEmail(e.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
              />
            </div>

            <div className="sm:w-48">
              <label
                htmlFor="invite-member-role"
                className="block text-xs font-medium text-slate-700"
              >
                Invite role
              </label>
              <select
                id="invite-member-role"
                name="role"
                value={inviteRole}
                onChange={(e) => setInviteRole(e.target.value as OrgMemberRole)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900"
              >
                {OrgMemberRoleValues.map((roleValue) => (
                  <option key={roleValue} value={roleValue}>
                    {ROLE_LABELS[roleValue]}
                  </option>
                ))}
              </select>
            </div>

            <button
              type="submit"
              disabled={invitePending}
              className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
            >
              {invitePending ? 'Sending…' : 'Send invitation'}
            </button>
          </div>
        </form>
      ) : null}

      {invitations.length > 0 ? (
        <div className="mb-6">
          <h3 className="text-xs font-semibold tracking-wide text-slate-500 uppercase">
            Pending invitations ({invitations.length})
          </h3>
          <ul className="mt-2 divide-y divide-slate-200 rounded-lg border border-slate-200">
            {invitations.map((invitation) => (
              <li
                key={invitation.id}
                data-testid="pending-invitation-row"
                className="flex flex-wrap items-center justify-between gap-3 px-4 py-3 text-sm"
              >
                <div>
                  <p className="font-medium text-slate-900">{invitation.email}</p>
                  <p className="text-xs text-slate-600">
                    Role: <strong>{ROLE_LABELS[invitation.role] ?? invitation.role}</strong> ·
                    Expires {new Date(invitation.expiresAt).toLocaleDateString('en-US')}
                  </p>
                </div>

                {canManage ? (
                  <button
                    type="button"
                    disabled={busyId === invitation.id}
                    onClick={() => handleCancelInvitation(invitation)}
                    className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:opacity-60"
                  >
                    Revoke invite
                  </button>
                ) : null}
              </li>
            ))}
          </ul>
        </div>
      ) : null}

      <div>
        <h3 className="text-xs font-semibold tracking-wide text-slate-500 uppercase">
          Active members ({members.length})
        </h3>
        <ul className="mt-2 divide-y divide-slate-200 rounded-lg border border-slate-200">
          {members.map((member) => {
            const isLastOwner = member.role === 'OWNER' && ownerCount <= 1;
            const isRowBusy = busyId === member.id;
            const isOrgManageableRole = (OrgMemberRoleValues as readonly string[]).includes(
              member.role,
            );

            return (
              <li
                key={member.id}
                data-testid="member-row"
                className="flex flex-wrap items-center justify-between gap-4 px-4 py-3.5 text-sm"
              >
                <div>
                  <p className="font-medium text-slate-900">
                    {member.user.name}{' '}
                    {member.userId === currentUserId ? (
                      <span className="text-xs font-normal text-slate-500">(you)</span>
                    ) : null}
                  </p>
                  <p className="text-xs text-slate-600">{member.user.email}</p>
                </div>

                <div className="flex flex-wrap items-center gap-3">
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-medium ${
                      member.user.mfaEnabled
                        ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                        : 'border-slate-300 bg-slate-50 text-slate-700'
                    }`}
                  >
                    <span aria-hidden="true">{member.user.mfaEnabled ? '✓' : '○'}</span>
                    <span>{member.user.mfaEnabled ? 'MFA on' : 'No MFA'}</span>
                  </span>

                  {canManage && isOrgManageableRole ? (
                    <div className="flex items-center gap-2">
                      <label htmlFor={`member-role-${member.id}`} className="sr-only">
                        Role for {member.user.name}
                      </label>
                      <select
                        id={`member-role-${member.id}`}
                        aria-label={`Role for ${member.user.name}`}
                        disabled={isRowBusy || isLastOwner}
                        value={member.role}
                        onChange={(e) =>
                          handleRoleChange(member.id, e.target.value as OrgMemberRole)
                        }
                        className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 disabled:bg-slate-100 disabled:text-slate-500"
                      >
                        {OrgMemberRoleValues.map((roleValue) => (
                          <option key={roleValue} value={roleValue}>
                            {ROLE_LABELS[roleValue]}
                          </option>
                        ))}
                      </select>

                      <button
                        type="button"
                        disabled={isRowBusy || isLastOwner}
                        aria-label={`Remove ${member.user.name}`}
                        title={
                          isLastOwner
                            ? 'Cannot remove the last Owner of the organization'
                            : `Remove ${member.user.name}`
                        }
                        onClick={() => handleRemoveMember(member)}
                        className="rounded-lg border border-red-300 bg-white px-3 py-1.5 text-xs font-medium text-red-800 hover:bg-red-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 disabled:cursor-not-allowed disabled:border-slate-200 disabled:text-slate-400"
                      >
                        Remove
                      </button>
                    </div>
                  ) : (
                    <span className="rounded-full border border-slate-300 bg-slate-100 px-3 py-1 text-xs font-medium text-slate-800">
                      {ROLE_LABELS[member.role] ?? member.role}
                    </span>
                  )}
                </div>
              </li>
            );
          })}
        </ul>
      </div>
    </section>
  );
}
