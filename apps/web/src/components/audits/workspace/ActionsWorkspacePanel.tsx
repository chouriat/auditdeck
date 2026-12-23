'use client';

import { useMemo, useState, type FormEvent } from 'react';

import {
  ApiClientError,
  apiClient,
  type ActionOwnerMemberResponse,
  type AuditActionResponse,
  type AuditFindingResponse,
  type RetestItemResponse,
  type ScheduledAuditResponse,
} from '@auditdeck/api-client';
import {
  ActionStatusValues,
  defaultActionDueDate,
  isOpenFindingStatus,
  selectUncoveredFindingsForDrafting,
  type ActionStatus,
  type AuditStatus,
  type SlaDays,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';
import { FollowUpScheduleSection } from './FollowUpScheduleSection';
import { ACTION_STATUS_META } from './workspace-labels';

export interface ActionsWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly actions: readonly AuditActionResponse[];
  readonly findings: readonly AuditFindingResponse[];
  readonly retestItems?: readonly RetestItemResponse[] | undefined;
  readonly ownerMembers: readonly ActionOwnerMemberResponse[];
  readonly slaDays: SlaDays;
  readonly reauditMonths?: number | undefined;
  readonly followUps?: readonly ScheduledAuditResponse[] | undefined;
  readonly canManageActions: boolean;
  readonly canUpdateActionStatus: boolean;
  readonly canManageFollowUps?: boolean | undefined;
  readonly canCreateAudit?: boolean | undefined;
  readonly onActionsReplaced: (nextActions: readonly AuditActionResponse[]) => void;
  readonly onActionCreated: (created: AuditActionResponse) => void;
  readonly onActionUpdated: (updated: AuditActionResponse) => void;
  readonly onActionDeleted: (deletedActionId: string) => void;
  readonly onFollowUpUpdated?: ((updated: ScheduledAuditResponse) => void) | undefined;
  readonly onReturnToChecklist: () => void;
}

type ActionOwnerKind = 'none' | 'member' | 'external';

function toUtcDateInput(value: string | Date): string {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    return new Date().toISOString().slice(0, 10);
  }
  return date.toISOString().slice(0, 10);
}

function resolveInitialOwnerKind(action: AuditActionResponse): ActionOwnerKind {
  if (action.ownerUserId) {
    return 'member';
  }
  if (action.ownerExternal) {
    return 'external';
  }
  return 'none';
}

function areStringSetsEqual(a: readonly string[], b: readonly string[]): boolean {
  if (a.length !== b.length) {
    return false;
  }
  const setB = new Set(b);
  return a.every((item) => setB.has(item));
}

interface ActionTableRowProps {
  readonly action: AuditActionResponse;
  readonly findings: readonly AuditFindingResponse[];
  readonly ownerMembers: readonly ActionOwnerMemberResponse[];
  readonly canEditPlan: boolean;
  readonly canEditStatus: boolean;
  readonly onActionUpdated: (updated: AuditActionResponse) => void;
  readonly onActionDeleted: (deletedActionId: string) => void;
}

function ActionTableRow({
  action,
  findings,
  ownerMembers,
  canEditPlan,
  canEditStatus,
  onActionUpdated,
  onActionDeleted,
}: ActionTableRowProps) {
  const [title, setTitle] = useState(action.title);
  const [description, setDescription] = useState(action.description ?? '');
  const [linkedFindingIds, setLinkedFindingIds] = useState<readonly string[]>(
    action.linkedFindingIds ?? [],
  );
  const [ownerKind, setOwnerKind] = useState<ActionOwnerKind>(() =>
    resolveInitialOwnerKind(action),
  );
  const [ownerUserId, setOwnerUserId] = useState(
    action.ownerUserId ?? ownerMembers[0]?.userId ?? '',
  );
  const [externalName, setExternalName] = useState(action.ownerExternal?.name ?? '');
  const [externalEmail, setExternalEmail] = useState(action.ownerExternal?.email ?? '');
  const [dueDate, setDueDate] = useState(() => toUtcDateInput(action.dueDate));
  const [resources, setResources] = useState(action.resources ?? '');
  const [status, setStatus] = useState<ActionStatus>(action.status);

  const [saving, setSaving] = useState(false);
  const [deleting, setDeleting] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [rowError, setRowError] = useState<string | null>(null);

  const baselineDueDate = toUtcDateInput(action.dueDate);
  const baselineOwnerKind = resolveInitialOwnerKind(action);

  const isDirty = useMemo(() => {
    if (status !== action.status) {
      return true;
    }
    if (!canEditPlan) {
      return false;
    }
    if (title.trim() !== action.title) {
      return true;
    }
    if (description.trim() !== (action.description ?? '')) {
      return true;
    }
    if (!areStringSetsEqual(linkedFindingIds, action.linkedFindingIds ?? [])) {
      return true;
    }
    if (dueDate !== baselineDueDate) {
      return true;
    }
    if (resources.trim() !== (action.resources ?? '')) {
      return true;
    }
    if (ownerKind !== baselineOwnerKind) {
      return true;
    }
    if (ownerKind === 'member' && ownerUserId !== (action.ownerUserId ?? '')) {
      return true;
    }
    if (ownerKind === 'external') {
      if (externalName.trim() !== (action.ownerExternal?.name ?? '')) {
        return true;
      }
      if (externalEmail.trim() !== (action.ownerExternal?.email ?? '')) {
        return true;
      }
    }
    return false;
  }, [
    status,
    action,
    canEditPlan,
    title,
    description,
    linkedFindingIds,
    dueDate,
    baselineDueDate,
    resources,
    ownerKind,
    baselineOwnerKind,
    ownerUserId,
    externalName,
    externalEmail,
  ]);

  function handleToggleLinkedFinding(findingId: string, checked: boolean) {
    setSavedNotice(false);
    setLinkedFindingIds((prev) =>
      checked
        ? prev.includes(findingId)
          ? prev
          : [...prev, findingId]
        : prev.filter((id) => id !== findingId),
    );
  }

  async function handleSaveRow() {
    if (saving || deleting) {
      return;
    }

    setRowError(null);
    setSavedNotice(false);

    if (!canEditPlan) {
      if (!canEditStatus) {
        return;
      }
      setSaving(true);
      try {
        const res = await apiClient.actions.update(action.id, { status });
        setStatus(res.action.status);
        setSavedNotice(true);
        onActionUpdated(res.action);
      } catch (err) {
        setRowError(
          err instanceof ApiClientError ? err.message : 'Unable to update action status.',
        );
      } finally {
        setSaving(false);
      }
      return;
    }

    const cleanTitle = title.trim();
    if (cleanTitle.length === 0) {
      setRowError('Action title is required.');
      return;
    }
    if (dueDate.trim().length === 0) {
      setRowError('Due date is required.');
      return;
    }
    if (ownerKind === 'member' && ownerUserId.trim().length === 0) {
      setRowError('Select an organization member owner or switch owner type.');
      return;
    }
    if (ownerKind === 'external' && externalName.trim().length === 0) {
      setRowError('External owner name is required.');
      return;
    }

    const ownerPatch =
      ownerKind === 'member'
        ? {
            ownerUserId: ownerUserId.trim(),
            ownerExternal: null,
          }
        : ownerKind === 'external'
          ? {
              ownerUserId: null,
              ownerExternal: {
                name: externalName.trim(),
                ...(externalEmail.trim().length > 0 ? { email: externalEmail.trim() } : {}),
              },
            }
          : {
              ownerUserId: null,
              ownerExternal: null,
            };

    setSaving(true);
    try {
      const res = await apiClient.actions.update(action.id, {
        title: cleanTitle,
        description: description.trim().length > 0 ? description.trim() : null,
        linkedFindingIds: [...linkedFindingIds],
        ...ownerPatch,
        dueDate,
        resources: resources.trim().length > 0 ? resources.trim() : null,
        status,
      });

      setTitle(res.action.title);
      setDescription(res.action.description ?? '');
      setLinkedFindingIds(res.action.linkedFindingIds ?? []);
      setOwnerKind(resolveInitialOwnerKind(res.action));
      setOwnerUserId(res.action.ownerUserId ?? ownerMembers[0]?.userId ?? '');
      setExternalName(res.action.ownerExternal?.name ?? '');
      setExternalEmail(res.action.ownerExternal?.email ?? '');
      setDueDate(toUtcDateInput(res.action.dueDate));
      setResources(res.action.resources ?? '');
      setStatus(res.action.status);
      setSavedNotice(true);
      onActionUpdated(res.action);
    } catch (err) {
      setRowError(err instanceof ApiClientError ? err.message : 'Unable to save action changes.');
    } finally {
      setSaving(false);
    }
  }

  async function handleDeleteRow() {
    if (!canEditPlan || saving || deleting) {
      return;
    }
    setRowError(null);
    setDeleting(true);
    try {
      await apiClient.actions.delete(action.id);
      onActionDeleted(action.id);
    } catch (err) {
      setRowError(err instanceof ApiClientError ? err.message : 'Unable to delete action.');
      setDeleting(false);
    }
  }

  const statusMeta = ACTION_STATUS_META[status];
  const todayIso = new Date().toISOString().slice(0, 10);
  const isOverdue = status !== 'DONE' && dueDate < todayIso;

  return (
    <tr data-testid={`action-row-${action.id}`} className="align-top">
      {/* 1. Action title, description & linked findings */}
      <td className="min-w-[17rem] space-y-2 px-3 py-3">
        {canEditPlan ? (
          <>
            <div>
              <label htmlFor={`action-title-${action.id}`} className="sr-only">
                Action title
              </label>
              <input
                id={`action-title-${action.id}`}
                type="text"
                maxLength={300}
                value={title}
                data-testid={`action-title-input-${action.id}`}
                onChange={(event) => {
                  setTitle(event.target.value);
                  setSavedNotice(false);
                }}
                className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label htmlFor={`action-desc-${action.id}`} className="sr-only">
                Action description
              </label>
              <textarea
                id={`action-desc-${action.id}`}
                rows={2}
                value={description}
                placeholder="Remediation steps or acceptance notes…"
                data-testid={`action-description-input-${action.id}`}
                onChange={(event) => {
                  setDescription(event.target.value);
                  setSavedNotice(false);
                }}
                className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-800 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </>
        ) : (
          <div className="space-y-1">
            <p className="text-xs font-semibold text-slate-900">{action.title}</p>
            {action.description ? (
              <p className="whitespace-pre-line text-xs text-slate-700">{action.description}</p>
            ) : null}
          </div>
        )}

        {/* Linked findings chips */}
        <div className="flex flex-wrap items-center gap-1">
          {action.linkedFindings.length === 0 ? (
            <span className="text-xs text-slate-700">No linked findings</span>
          ) : (
            action.linkedFindings.map((finding) => {
              const sevMeta = SEVERITY_BADGE_META[finding.riskLevel];
              return (
                <span
                  key={finding.id}
                  data-testid={`action-linked-finding-chip-${action.id}-${finding.code}`}
                  className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${sevMeta.className}`}
                >
                  {sevMeta.icon ? <span aria-hidden="true">{sevMeta.icon}</span> : null}
                  <span>
                    {finding.code} · {sevMeta.label}
                  </span>
                </span>
              );
            })
          )}
        </div>

        {canEditPlan && findings.length > 0 ? (
          <details className="rounded-lg border border-slate-200 bg-slate-50 px-2.5 py-1.5 text-xs">
            <summary className="cursor-pointer font-medium text-slate-800">
              Edit linked findings ({linkedFindingIds.length})
            </summary>
            <div className="mt-2 max-h-32 space-y-1 overflow-y-auto">
              {findings.map((finding) => {
                const checkboxId = `action-${action.id}-finding-${finding.id}`;
                const checked = linkedFindingIds.includes(finding.id);
                return (
                  <label
                    key={finding.id}
                    htmlFor={checkboxId}
                    className="flex cursor-pointer items-center gap-2 text-xs text-slate-900"
                  >
                    <input
                      id={checkboxId}
                      type="checkbox"
                      checked={checked}
                      data-testid={`action-finding-checkbox-${action.id}-${finding.code}`}
                      onChange={(event) =>
                        handleToggleLinkedFinding(finding.id, event.target.checked)
                      }
                    />
                    <span className="truncate">
                      <strong>{finding.code}</strong> ({finding.riskLevel}) — {finding.title}
                    </span>
                  </label>
                );
              })}
            </div>
          </details>
        ) : null}

        {rowError ? (
          <p
            role="alert"
            data-testid={`action-row-error-${action.id}`}
            className="rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-medium text-rose-950"
          >
            {rowError}
          </p>
        ) : null}
      </td>

      {/* 2. Owner (member or external) */}
      <td className="min-w-[14rem] space-y-2 px-3 py-3">
        {canEditPlan ? (
          <>
            <div>
              <label htmlFor={`action-owner-kind-${action.id}`} className="sr-only">
                Owner type
              </label>
              <select
                id={`action-owner-kind-${action.id}`}
                value={ownerKind}
                data-testid={`action-owner-kind-${action.id}`}
                onChange={(event) => {
                  const nextKind = event.target.value as ActionOwnerKind;
                  setOwnerKind(nextKind);
                  if (nextKind === 'member' && !ownerUserId && ownerMembers[0]) {
                    setOwnerUserId(ownerMembers[0].userId);
                  }
                  setSavedNotice(false);
                }}
                className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-medium text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                <option value="none">Unassigned</option>
                <option value="member">Organization member</option>
                <option value="external">External contact</option>
              </select>
            </div>

            {ownerKind === 'member' ? (
              <div>
                <label htmlFor={`action-owner-member-${action.id}`} className="sr-only">
                  Member owner
                </label>
                <select
                  id={`action-owner-member-${action.id}`}
                  value={ownerUserId}
                  data-testid={`action-owner-member-${action.id}`}
                  onChange={(event) => {
                    setOwnerUserId(event.target.value);
                    setSavedNotice(false);
                  }}
                  className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {ownerMembers.length === 0 ? (
                    <option value="">No members available</option>
                  ) : (
                    ownerMembers.map((member) => (
                      <option key={member.userId} value={member.userId}>
                        {member.name} ({member.role})
                      </option>
                    ))
                  )}
                </select>
              </div>
            ) : ownerKind === 'external' ? (
              <div className="space-y-1.5">
                <div>
                  <label htmlFor={`action-ext-name-${action.id}`} className="sr-only">
                    External owner name
                  </label>
                  <input
                    id={`action-ext-name-${action.id}`}
                    type="text"
                    placeholder="External owner name *"
                    value={externalName}
                    data-testid={`action-owner-ext-name-${action.id}`}
                    onChange={(event) => {
                      setExternalName(event.target.value);
                      setSavedNotice(false);
                    }}
                    className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
                <div>
                  <label htmlFor={`action-ext-email-${action.id}`} className="sr-only">
                    External owner email
                  </label>
                  <input
                    id={`action-ext-email-${action.id}`}
                    type="email"
                    placeholder="Email (optional)"
                    value={externalEmail}
                    data-testid={`action-owner-ext-email-${action.id}`}
                    onChange={(event) => {
                      setExternalEmail(event.target.value);
                      setSavedNotice(false);
                    }}
                    className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
              </div>
            ) : (
              <p className="text-xs text-slate-700">No owner assigned yet</p>
            )}
          </>
        ) : (
          <div className="space-y-0.5 text-xs">
            {action.ownerName ? (
              <>
                <p className="font-semibold text-slate-900">{action.ownerName}</p>
                {action.ownerExternal?.email ? (
                  <p className="text-slate-700">{action.ownerExternal.email}</p>
                ) : action.ownerUser ? (
                  <p className="text-slate-700">Organization member</p>
                ) : null}
              </>
            ) : (
              <span className="text-slate-700">Unassigned</span>
            )}
          </div>
        )}
      </td>

      {/* 3. Due date */}
      <td className="min-w-[10.5rem] space-y-1.5 px-3 py-3">
        {canEditPlan ? (
          <div>
            <label htmlFor={`action-due-${action.id}`} className="sr-only">
              Due date
            </label>
            <input
              id={`action-due-${action.id}`}
              type="date"
              value={dueDate}
              data-testid={`action-due-date-${action.id}`}
              onChange={(event) => {
                setDueDate(event.target.value);
                setSavedNotice(false);
              }}
              className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
        ) : (
          <p
            data-testid={`action-due-date-text-${action.id}`}
            className="font-mono text-xs text-slate-900"
          >
            {dueDate}
          </p>
        )}

        {isOverdue ? (
          <span className="inline-flex items-center gap-1 rounded-full border border-rose-300 bg-rose-50 px-2 py-0.5 text-xs font-semibold text-rose-950">
            <span>Overdue</span>
          </span>
        ) : null}
      </td>

      {/* 4. Resources required */}
      <td className="min-w-[12rem] px-3 py-3">
        {canEditPlan ? (
          <div>
            <label htmlFor={`action-resources-${action.id}`} className="sr-only">
              Resources required
            </label>
            <input
              id={`action-resources-${action.id}`}
              type="text"
              placeholder="People, tools, budget…"
              value={resources}
              data-testid={`action-resources-${action.id}`}
              onChange={(event) => {
                setResources(event.target.value);
                setSavedNotice(false);
              }}
              className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
        ) : (
          <p className="text-xs text-slate-800">{action.resources ?? '—'}</p>
        )}
      </td>

      {/* 5. Status */}
      <td className="min-w-[10.5rem] space-y-1.5 px-3 py-3">
        {canEditStatus ? (
          <div>
            <label htmlFor={`action-status-${action.id}`} className="sr-only">
              Action status
            </label>
            <select
              id={`action-status-${action.id}`}
              value={status}
              data-testid={`action-status-${action.id}`}
              onChange={(event) => {
                setStatus(event.target.value as ActionStatus);
                setSavedNotice(false);
              }}
              className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {ActionStatusValues.map((st) => (
                <option key={st} value={st}>
                  {ACTION_STATUS_META[st].label} ({st})
                </option>
              ))}
            </select>
          </div>
        ) : null}

        <span
          data-testid={`action-status-badge-${action.id}`}
          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${statusMeta.className}`}
        >
          {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
          <span>{statusMeta.label}</span>
        </span>
      </td>

      {/* 6. Inline Save / Delete controls */}
      <td className="min-w-[8.5rem] space-y-1.5 px-3 py-3">
        {canEditPlan || canEditStatus ? (
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              disabled={saving || deleting || !isDirty}
              data-testid={`save-action-btn-${action.id}`}
              onClick={() => void handleSaveRow()}
              className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {saving ? 'Saving…' : 'Save'}
            </button>

            {canEditPlan ? (
              <button
                type="button"
                disabled={saving || deleting}
                data-testid={`delete-action-btn-${action.id}`}
                onClick={() => void handleDeleteRow()}
                className="rounded-lg border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {deleting ? 'Deleting…' : 'Delete'}
              </button>
            ) : null}
          </div>
        ) : (
          <span className="text-xs text-slate-700">Read-only</span>
        )}

        {savedNotice && !isDirty ? (
          <p
            role="status"
            data-testid={`action-saved-badge-${action.id}`}
            className="text-xs font-semibold text-emerald-900"
          >
            Saved
          </p>
        ) : null}
      </td>
    </tr>
  );
}

export function ActionsWorkspacePanel({
  auditId,
  auditStatus,
  actions,
  findings,
  retestItems,
  ownerMembers,
  slaDays,
  reauditMonths,
  followUps = [],
  canManageActions,
  canUpdateActionStatus,
  canManageFollowUps = false,
  canCreateAudit = false,
  onActionsReplaced,
  onActionCreated,
  onActionUpdated,
  onActionDeleted,
  onFollowUpUpdated,
  onReturnToChecklist,
}: ActionsWorkspacePanelProps) {
  const canEditPlan = canManageActions && auditStatus !== 'CLOSED' && auditStatus !== 'ARCHIVED';
  const canEditStatus = canUpdateActionStatus && auditStatus !== 'ARCHIVED';

  const [generating, setGenerating] = useState(false);
  const [panelNotice, setPanelNotice] = useState<string | null>(null);
  const [panelError, setPanelError] = useState<string | null>(null);

  // Add Action inline form state
  const [createFormOpen, setCreateFormOpen] = useState(false);
  const [newTitle, setNewTitle] = useState('');
  const [newDescription, setNewDescription] = useState('');
  const [newLinkedFindingIds, setNewLinkedFindingIds] = useState<readonly string[]>([]);
  const [newOwnerKind, setNewOwnerKind] = useState<ActionOwnerKind>('none');
  const [newOwnerUserId, setNewOwnerUserId] = useState(ownerMembers[0]?.userId ?? '');
  const [newExternalName, setNewExternalName] = useState('');
  const [newExternalEmail, setNewExternalEmail] = useState('');
  const [newDueDate, setNewDueDate] = useState(() =>
    toUtcDateInput(defaultActionDueDate([], { slaDays })),
  );
  const [dueDateManuallyEdited, setDueDateManuallyEdited] = useState(false);
  const [newResources, setNewResources] = useState('');
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);

  const openFindings = useMemo(
    () => findings.filter((finding) => isOpenFindingStatus(finding.status)),
    [findings],
  );

  const uncoveredOpenFindingsCount = useMemo(() => {
    const coveredIds = actions.flatMap((act) => act.linkedFindingIds ?? []);
    return selectUncoveredFindingsForDrafting(openFindings, coveredIds).length;
  }, [openFindings, actions]);

  const statusCounts = useMemo(() => {
    const counts: Record<ActionStatus, number> = {
      TODO: 0,
      IN_PROGRESS: 0,
      DONE: 0,
      BLOCKED: 0,
    };
    for (const act of actions) {
      counts[act.status] += 1;
    }
    return counts;
  }, [actions]);

  function resetCreateForm() {
    setNewTitle('');
    setNewDescription('');
    setNewLinkedFindingIds([]);
    setNewOwnerKind('none');
    setNewOwnerUserId(ownerMembers[0]?.userId ?? '');
    setNewExternalName('');
    setNewExternalEmail('');
    setNewDueDate(toUtcDateInput(defaultActionDueDate([], { slaDays })));
    setDueDateManuallyEdited(false);
    setNewResources('');
    setCreateError(null);
  }

  function handleToggleNewLinkedFinding(findingId: string, checked: boolean) {
    const nextIds = checked
      ? newLinkedFindingIds.includes(findingId)
        ? newLinkedFindingIds
        : [...newLinkedFindingIds, findingId]
      : newLinkedFindingIds.filter((id) => id !== findingId);

    setNewLinkedFindingIds(nextIds);

    if (!dueDateManuallyEdited) {
      const selectedFindings = findings.filter((f) => nextIds.includes(f.id));
      setNewDueDate(toUtcDateInput(defaultActionDueDate(selectedFindings, { slaDays })));
    }
  }

  async function handleGenerateNextSteps() {
    if (!canEditPlan || generating) {
      return;
    }

    setPanelError(null);
    setPanelNotice(null);
    setGenerating(true);

    try {
      const res = await apiClient.audits.generateActions(auditId);
      onActionsReplaced(res.actions);

      if (res.createdCount > 0) {
        setPanelNotice(
          `Generated ${res.createdCount} draft ${
            res.createdCount === 1 ? 'action' : 'actions'
          } from open findings.`,
        );
      } else if (res.skippedCoveredFindingCount > 0) {
        setPanelNotice(
          `All ${res.skippedCoveredFindingCount} open ${
            res.skippedCoveredFindingCount === 1 ? 'finding is' : 'findings are'
          } already covered by existing actions.`,
        );
      } else {
        setPanelNotice('No open findings available to generate actions.');
      }
    } catch (err) {
      setPanelError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to generate next-steps actions right now.',
      );
    } finally {
      setGenerating(false);
    }
  }

  async function handleCreateAction(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditPlan || creating) {
      return;
    }

    const cleanTitle = newTitle.trim();
    if (cleanTitle.length === 0) {
      setCreateError('Action title is required.');
      return;
    }
    if (newDueDate.trim().length === 0 && newLinkedFindingIds.length === 0) {
      setCreateError('Due date is required when no findings are linked.');
      return;
    }
    if (newOwnerKind === 'member' && newOwnerUserId.trim().length === 0) {
      setCreateError('Select an organization member owner or switch owner type.');
      return;
    }
    if (newOwnerKind === 'external' && newExternalName.trim().length === 0) {
      setCreateError('External owner name is required.');
      return;
    }

    setCreateError(null);
    setPanelError(null);
    setCreating(true);

    try {
      const res = await apiClient.audits.createAction(auditId, {
        title: cleanTitle,
        ...(newDescription.trim().length > 0 ? { description: newDescription.trim() } : {}),
        linkedFindingIds: [...newLinkedFindingIds],
        ...(newOwnerKind === 'member' ? { ownerUserId: newOwnerUserId.trim() } : {}),
        ...(newOwnerKind === 'external'
          ? {
              ownerExternal: {
                name: newExternalName.trim(),
                ...(newExternalEmail.trim().length > 0 ? { email: newExternalEmail.trim() } : {}),
              },
            }
          : {}),
        ...(newDueDate.trim().length > 0 ? { dueDate: newDueDate.trim() } : {}),
        ...(newResources.trim().length > 0 ? { resources: newResources.trim() } : {}),
      });

      onActionCreated(res.action);
      resetCreateForm();
      setCreateFormOpen(false);
      setPanelNotice(`Added remediation action "${res.action.title}".`);
    } catch (err) {
      setCreateError(
        err instanceof ApiClientError ? err.message : 'Unable to create remediation action.',
      );
    } finally {
      setCreating(false);
    }
  }

  return (
    <section
      aria-label="Next steps and remediation actions"
      data-testid="workspace-top-view-next-steps"
      className="space-y-5 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
    >
      {/* Header & actions toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Next steps & remediation actions ({actions.length})
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Generate draft remediation actions from open findings (grouped when findings share
            identical remediation text) and edit owners, SLA due dates, resources, and statuses
            inline.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canEditPlan ? (
            <>
              <button
                type="button"
                disabled={generating}
                data-testid="generate-actions-btn"
                onClick={() => void handleGenerateNextSteps()}
                className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {generating ? 'Generating…' : 'Generate next steps'}
              </button>

              <button
                type="button"
                aria-expanded={createFormOpen}
                data-testid="toggle-add-action-btn"
                onClick={() => {
                  if (createFormOpen) {
                    setCreateFormOpen(false);
                  } else {
                    resetCreateForm();
                    setCreateFormOpen(true);
                  }
                }}
                className="rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {createFormOpen ? 'Cancel new action' : '+ Add action'}
              </button>
            </>
          ) : null}

          <button
            type="button"
            data-testid="actions-return-checklist-btn"
            onClick={onReturnToChecklist}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Back to checklist
          </button>
        </div>
      </div>

      {/* Status & coverage summary bar */}
      <div
        data-testid="actions-summary-bar"
        className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-slate-200 bg-slate-50 px-4 py-2.5 text-xs"
      >
        <div className="flex flex-wrap items-center gap-2">
          {ActionStatusValues.map((st) => {
            const meta = ACTION_STATUS_META[st];
            return (
              <span
                key={st}
                data-testid={`actions-status-count-${st}`}
                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${meta.className}`}
              >
                {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                <span>
                  {meta.label}: {statusCounts[st]}
                </span>
              </span>
            );
          })}
        </div>

        <p data-testid="actions-uncovered-summary" className="font-medium text-slate-800">
          {uncoveredOpenFindingsCount === 0
            ? `All ${openFindings.length} open ${openFindings.length === 1 ? 'finding' : 'findings'} covered`
            : `${uncoveredOpenFindingsCount} of ${openFindings.length} open ${
                openFindings.length === 1 ? 'finding' : 'findings'
              } without a linked action`}
        </p>
      </div>

      {panelNotice ? (
        <div
          role="status"
          data-testid="actions-panel-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2 text-xs font-medium text-emerald-950"
        >
          {panelNotice}
        </div>
      ) : null}

      {panelError ? (
        <div
          role="alert"
          data-testid="actions-panel-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
        >
          {panelError}
        </div>
      ) : null}

      {/* Inline Add Action Form */}
      {createFormOpen && canEditPlan ? (
        <form
          data-testid="create-action-form"
          onSubmit={(event) => void handleCreateAction(event)}
          className="space-y-4 rounded-xl border border-slate-300 bg-slate-50 p-4"
        >
          <div>
            <h3 className="text-sm font-semibold text-slate-900">Add remediation action</h3>
            <p className="text-xs text-slate-700">
              Due date defaults automatically from the SLA of the highest-risk linked finding (
              Critical {slaDays.CRITICAL}d · High {slaDays.HIGH}d · Medium {slaDays.MEDIUM}d · Low{' '}
              {slaDays.LOW}d).
            </p>
          </div>

          {createError ? (
            <p
              role="alert"
              data-testid="create-action-error"
              className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
            >
              {createError}
            </p>
          ) : null}

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label
                htmlFor="new-action-title"
                className="block text-xs font-semibold text-slate-800"
              >
                Action title *
              </label>
              <input
                id="new-action-title"
                type="text"
                required
                maxLength={300}
                value={newTitle}
                data-testid="new-action-title-input"
                onChange={(event) => setNewTitle(event.target.value)}
                placeholder="e.g. Enforce organization-scoped queries on invoice endpoints"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="new-action-description"
                className="block text-xs font-semibold text-slate-800"
              >
                Description
              </label>
              <textarea
                id="new-action-description"
                rows={2}
                value={newDescription}
                data-testid="new-action-description-input"
                onChange={(event) => setNewDescription(event.target.value)}
                placeholder="Concrete technical remediation steps…"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="new-action-owner-kind"
                className="block text-xs font-semibold text-slate-800"
              >
                Owner type
              </label>
              <select
                id="new-action-owner-kind"
                value={newOwnerKind}
                data-testid="new-action-owner-kind-select"
                onChange={(event) => {
                  const nextKind = event.target.value as ActionOwnerKind;
                  setNewOwnerKind(nextKind);
                  if (nextKind === 'member' && !newOwnerUserId && ownerMembers[0]) {
                    setNewOwnerUserId(ownerMembers[0].userId);
                  }
                }}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                <option value="none">Unassigned</option>
                <option value="member">Organization member</option>
                <option value="external">External contact</option>
              </select>
            </div>

            {newOwnerKind === 'member' ? (
              <div>
                <label
                  htmlFor="new-action-owner-member"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Member owner *
                </label>
                <select
                  id="new-action-owner-member"
                  value={newOwnerUserId}
                  data-testid="new-action-owner-member-select"
                  onChange={(event) => setNewOwnerUserId(event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {ownerMembers.length === 0 ? (
                    <option value="">No members available</option>
                  ) : (
                    ownerMembers.map((member) => (
                      <option key={member.userId} value={member.userId}>
                        {member.name} ({member.role})
                      </option>
                    ))
                  )}
                </select>
              </div>
            ) : newOwnerKind === 'external' ? (
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="new-action-ext-name"
                    className="block text-xs font-semibold text-slate-800"
                  >
                    External owner name *
                  </label>
                  <input
                    id="new-action-ext-name"
                    type="text"
                    required
                    value={newExternalName}
                    data-testid="new-action-ext-name-input"
                    onChange={(event) => setNewExternalName(event.target.value)}
                    placeholder="e.g. Platform SecOps"
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
                <div>
                  <label
                    htmlFor="new-action-ext-email"
                    className="block text-xs font-semibold text-slate-800"
                  >
                    External owner email
                  </label>
                  <input
                    id="new-action-ext-email"
                    type="email"
                    value={newExternalEmail}
                    data-testid="new-action-ext-email-input"
                    onChange={(event) => setNewExternalEmail(event.target.value)}
                    placeholder="secops@example.com"
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
              </div>
            ) : (
              <div />
            )}

            <div>
              <label
                htmlFor="new-action-due-date"
                className="block text-xs font-semibold text-slate-800"
              >
                Due date *
              </label>
              <input
                id="new-action-due-date"
                type="date"
                required
                value={newDueDate}
                data-testid="new-action-due-date-input"
                onChange={(event) => {
                  setNewDueDate(event.target.value);
                  setDueDateManuallyEdited(true);
                }}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="new-action-resources"
                className="block text-xs font-semibold text-slate-800"
              >
                Resources required
              </label>
              <input
                id="new-action-resources"
                type="text"
                value={newResources}
                data-testid="new-action-resources-input"
                onChange={(event) => setNewResources(event.target.value)}
                placeholder="e.g. 1 Backend Engineer (2 days)"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          {findings.length > 0 ? (
            <fieldset className="space-y-1.5">
              <legend className="text-xs font-semibold text-slate-800">
                Linked findings ({newLinkedFindingIds.length} selected)
              </legend>
              <div className="grid max-h-36 gap-1.5 overflow-y-auto rounded-lg border border-slate-200 bg-white p-2.5 sm:grid-cols-2">
                {findings.map((finding) => {
                  const checkboxId = `new-action-finding-${finding.id}`;
                  const checked = newLinkedFindingIds.includes(finding.id);
                  return (
                    <label
                      key={finding.id}
                      htmlFor={checkboxId}
                      className="flex cursor-pointer items-center gap-2 text-xs text-slate-900"
                    >
                      <input
                        id={checkboxId}
                        type="checkbox"
                        checked={checked}
                        data-testid={`new-action-finding-checkbox-${finding.code}`}
                        onChange={(event) =>
                          handleToggleNewLinkedFinding(finding.id, event.target.checked)
                        }
                      />
                      <span className="truncate">
                        <strong>{finding.code}</strong> ({finding.riskLevel}) — {finding.title}
                      </span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          ) : null}

          <div className="flex flex-wrap items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setCreateFormOpen(false)}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={creating}
              data-testid="submit-new-action-btn"
              className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {creating ? 'Creating…' : 'Create action'}
            </button>
          </div>
        </form>
      ) : null}

      {/* Inline-Editable Next Steps Table */}
      {actions.length === 0 ? (
        <div
          data-testid="actions-empty-state"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-6 py-10 text-center"
        >
          <p className="text-sm font-semibold text-slate-900">
            No remediation actions recorded on this audit yet
          </p>
          <p className="mt-1 text-xs text-slate-700">
            {canEditPlan
              ? 'Use "Generate next steps" to create draft actions from open findings, or "+ Add action" to record a custom action.'
              : 'Lead Auditors and Owners can generate or add remediation actions for this audit.'}
          </p>
        </div>
      ) : (
        <div className="overflow-x-auto rounded-xl border border-slate-200">
          <table
            data-testid="actions-table"
            className="min-w-full divide-y divide-slate-200 text-left text-xs text-slate-900"
          >
            <caption className="sr-only">
              Remediation actions and Next Steps tracker with inline owner, due date, resources, and
              status controls
            </caption>
            <thead className="bg-slate-100">
              <tr>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Action & linked findings
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Owner (member / external)
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Due date
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Resources required
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Status
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Controls
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {actions.map((action) => (
                <ActionTableRow
                  key={action.id}
                  action={action}
                  findings={findings}
                  ownerMembers={ownerMembers}
                  canEditPlan={canEditPlan}
                  canEditStatus={canEditStatus}
                  onActionUpdated={onActionUpdated}
                  onActionDeleted={onActionDeleted}
                />
              ))}
            </tbody>
          </table>
        </div>
      )}

      {/* Follow-Up Audit Schedule (SPEC §9.8, FR-52, PLAN 6.3) */}
      <FollowUpScheduleSection
        auditId={auditId}
        auditStatus={auditStatus}
        followUps={followUps}
        findings={findings}
        actions={actions}
        retestItems={retestItems}
        slaDays={slaDays}
        reauditMonths={reauditMonths}
        canManageFollowUps={canManageFollowUps}
        canCreateAudit={canCreateAudit}
        onFollowUpUpdated={onFollowUpUpdated}
      />
    </section>
  );
}
