'use client';

import Link from 'next/link';
import { useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditActionResponse,
  type AuditFindingResponse,
  type RetestItemResponse,
  type ScheduledAuditResponse,
} from '@auditdeck/api-client';
import {
  attachActionDueDatesToFindings,
  DEFAULT_REAUDIT_MONTHS,
  FindingStatus,
  proposeFollowUps,
  type AuditStatus,
  type ScheduledAuditKind,
  type SlaDays,
} from '@auditdeck/core';

import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../../targets/TargetFormFields';

export interface FollowUpScheduleSectionProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly followUps: readonly ScheduledAuditResponse[];
  readonly findings?: readonly AuditFindingResponse[] | undefined;
  readonly actions?: readonly AuditActionResponse[] | undefined;
  readonly retestItems?: readonly RetestItemResponse[] | undefined;
  readonly slaDays?: SlaDays | undefined;
  readonly reauditMonths?: number | undefined;
  readonly canManageFollowUps: boolean;
  readonly canCreateAudit: boolean;
  readonly onFollowUpUpdated?: ((updated: ScheduledAuditResponse) => void) | undefined;
}

const FOLLOW_UP_KIND_META: Readonly<
  Record<
    ScheduledAuditKind,
    {
      readonly icon: string;
      readonly label: string;
      readonly badgeClassName: string;
    }
  >
> = {
  RETEST: {
    icon: '',
    label: 'Re-test follow-up',
    badgeClassName: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  PERIODIC: {
    icon: '',
    label: 'Periodic full re-audit',
    badgeClassName: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
};

function toUtcDateString(value: string | Date): string {
  const parsed = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(parsed.getTime())) {
    return new Date().toISOString().slice(0, 10);
  }
  return parsed.toISOString().slice(0, 10);
}

interface FollowUpRowItemProps {
  readonly followUp: ScheduledAuditResponse;
  readonly auditStatus: AuditStatus;
  readonly canManageFollowUps: boolean;
  readonly canCreateAudit: boolean;
  readonly onFollowUpUpdated?: ((updated: ScheduledAuditResponse) => void) | undefined;
}

function FollowUpTableRow({
  followUp,
  auditStatus,
  canManageFollowUps,
  canCreateAudit,
  onFollowUpUpdated,
}: FollowUpRowItemProps) {
  const baselineDate = toUtcDateString(followUp.dueDate);
  const [dueDate, setDueDate] = useState(baselineDate);
  const [saving, setSaving] = useState(false);
  const [savedNotice, setSavedNotice] = useState(false);
  const [rowError, setRowError] = useState<string | null>(null);

  const kindMeta = FOLLOW_UP_KIND_META[followUp.kind];
  const isEditable =
    canManageFollowUps && followUp.createdAudit === null && auditStatus !== 'ARCHIVED';
  const isDirty = dueDate !== baselineDate;

  async function handleSaveDate() {
    if (!isEditable || saving || dueDate.trim().length === 0) {
      return;
    }
    setRowError(null);
    setSavedNotice(false);
    setSaving(true);
    try {
      const result = await apiClient.followUps.updateDueDate(followUp.id, {
        dueDate: dueDate.trim(),
      });
      setDueDate(toUtcDateString(result.followUp.dueDate));
      setSavedNotice(true);
      onFollowUpUpdated?.(result.followUp);
    } catch (err) {
      setRowError(
        err instanceof ApiClientError ? err.message : 'Unable to update follow-up due date.',
      );
    } finally {
      setSaving(false);
    }
  }

  const inputId = `follow-up-due-input-${followUp.id}`;

  return (
    <tr data-testid={`follow-up-row-${followUp.kind}`} className="align-top">
      <td className="px-3 py-3">
        <span
          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${kindMeta.badgeClassName}`}
        >
          {kindMeta.icon ? <span aria-hidden="true">{kindMeta.icon}</span> : null}
          <span>{kindMeta.label}</span>
        </span>
        <p className="mt-1 text-[11px] text-slate-700">
          {followUp.kind === 'RETEST'
            ? 'Verify remediation of open Critical/High findings'
            : 'Scheduled full periodic re-audit'}
        </p>
      </td>

      <td className="px-3 py-3">
        <ul className="space-y-1">
          {followUp.targets.map((target) => (
            <li key={target.id} className="text-xs text-slate-900">
              <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]} </span>
              <span className="font-semibold">{target.name}</span>{' '}
              <span className="text-slate-700">
                ({TARGET_TYPE_LABELS[target.type]} · {target.environment})
              </span>
            </li>
          ))}
        </ul>
      </td>

      <td className="px-3 py-3">
        {isEditable ? (
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2">
              <label htmlFor={inputId} className="sr-only">
                Scheduled due date for {kindMeta.label}
              </label>
              <input
                id={inputId}
                type="date"
                value={dueDate}
                disabled={saving}
                data-testid={`follow-up-due-input-${followUp.kind}`}
                onChange={(event) => {
                  setDueDate(event.target.value);
                  setSavedNotice(false);
                  setRowError(null);
                }}
                className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
              <button
                type="button"
                disabled={!isDirty || saving || dueDate.trim().length === 0}
                data-testid={`save-follow-up-due-btn-${followUp.kind}`}
                onClick={() => void handleSaveDate()}
                className="rounded-lg border border-slate-300 bg-brand px-2.5 py-1 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {saving ? 'Saving…' : 'Save date'}
              </button>
            </div>

            {savedNotice ? (
              <p
                role="status"
                data-testid={`follow-up-saved-notice-${followUp.kind}`}
                className="text-[11px] font-semibold text-emerald-900"
              >
                Schedule date saved
              </p>
            ) : null}

            {rowError ? (
              <p
                role="alert"
                data-testid={`follow-up-row-error-${followUp.kind}`}
                className="text-[11px] font-medium text-rose-900"
              >
                {rowError}
              </p>
            ) : null}
          </div>
        ) : (
          <span
            data-testid={`follow-up-due-text-${followUp.kind}`}
            className="font-mono text-xs font-semibold text-slate-900"
          >
            {baselineDate}
          </span>
        )}
      </td>

      <td className="px-3 py-3">
        {followUp.createdAudit ? (
          <div className="space-y-1">
            <span className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 text-[11px] font-semibold text-emerald-950">
              <span>Follow-up started ({followUp.createdAudit.status})</span>
            </span>
            <div>
              <Link
                href={`/audits/${encodeURIComponent(followUp.createdAudit.id)}`}
                data-testid={`view-follow-up-audit-link-${followUp.kind}`}
                className="inline-flex items-center text-xs font-semibold text-slate-900 underline hover:text-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                View follow-up audit
              </Link>
            </div>
          </div>
        ) : canCreateAudit ? (
          <Link
            href={`/audits/new?followUpId=${encodeURIComponent(followUp.id)}`}
            data-testid={`start-follow-up-btn-${followUp.kind}`}
            className="inline-flex items-center justify-center rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Start follow-up audit
          </Link>
        ) : (
          <span className="text-xs text-slate-700">Scheduled</span>
        )}
      </td>
    </tr>
  );
}

export function FollowUpScheduleSection({
  auditId,
  auditStatus,
  followUps,
  findings,
  actions,
  retestItems,
  slaDays,
  reauditMonths = DEFAULT_REAUDIT_MONTHS,
  canManageFollowUps,
  canCreateAudit,
  onFollowUpUpdated,
}: FollowUpScheduleSectionProps) {
  const proposedPreview = useMemo(() => {
    if (followUps.length > 0 || !slaDays || (!findings && !retestItems)) {
      return [];
    }
    const reportable = (findings ?? []).filter(
      (f) => !f.internalOnly && f.status !== FindingStatus.FALSE_POSITIVE,
    );
    const enriched = attachActionDueDatesToFindings(
      reportable.map((f) => ({
        id: f.id,
        likelihood: f.likelihood,
        impact: f.impact,
        riskLevel: f.riskLevel,
        status: f.status,
      })),
      (actions ?? []).map((a) => ({
        dueDate: a.dueDate,
        linkedFindingIds: a.linkedFindingIds ?? [],
      })),
    );
    return proposeFollowUps(
      {
        id: auditId,
        ...(retestItems
          ? {
              retestItems: retestItems.map((item) => ({
                outcome: item.outcome,
                sourceSnapshot: item.sourceSnapshot,
              })),
            }
          : {}),
      },
      enriched,
      {
        slaDays,
        reauditMonths,
      },
      new Date(),
    );
  }, [auditId, followUps.length, findings, actions, retestItems, slaDays, reauditMonths]);

  return (
    <div
      data-testid="follow-ups-section"
      className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4"
    >
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">Follow-up audit schedule</h3>
          <p className="mt-0.5 text-xs text-slate-700">
            {followUps.length > 0
              ? 'Proposed re-test and periodic re-audit rows created on report publish. Lead Auditors and Owners can adjust dates or start a follow-up audit pre-filled with the same target and highlighted failed items.'
              : 'Proposed follow-up dates will be persisted automatically as ScheduledAudit rows when this audit report is published.'}
          </p>
        </div>
      </div>

      {followUps.length > 0 ? (
        <div className="overflow-x-auto rounded-xl border border-slate-200 bg-white">
          <table
            data-testid="follow-ups-table"
            className="min-w-full divide-y divide-slate-200 text-left text-xs text-slate-900"
          >
            <caption className="sr-only">
              Scheduled follow-up audits with editable due dates and shortcuts to start follow-up
              audits
            </caption>
            <thead className="bg-slate-100">
              <tr>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Follow-up type
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Target(s)
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Scheduled date (UTC)
                </th>
                <th scope="col" className="px-3 py-2.5 font-semibold text-slate-900">
                  Action
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white">
              {followUps.map((followUp) => (
                <FollowUpTableRow
                  key={followUp.id}
                  followUp={followUp}
                  auditStatus={auditStatus}
                  canManageFollowUps={canManageFollowUps}
                  canCreateAudit={canCreateAudit}
                  onFollowUpUpdated={onFollowUpUpdated}
                />
              ))}
            </tbody>
          </table>
        </div>
      ) : proposedPreview.length > 0 ? (
        <div
          data-testid="follow-ups-proposed-preview"
          className="space-y-2 rounded-lg border border-dashed border-slate-300 bg-white p-3.5 text-xs"
        >
          <p className="font-semibold text-slate-900">
            Projected schedule on publish (preview — not yet persisted):
          </p>
          <ul className="space-y-1.5">
            {proposedPreview.map((proposal) => {
              const meta = FOLLOW_UP_KIND_META[proposal.kind];
              return (
                <li
                  key={proposal.kind}
                  data-testid={`follow-up-preview-item-${proposal.kind}`}
                  className="flex flex-wrap items-center justify-between gap-2"
                >
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${meta.badgeClassName}`}
                  >
                    {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                    <span>{meta.label}</span>
                  </span>
                  <span className="font-mono font-semibold text-slate-900">
                    {toUtcDateString(proposal.dueDate)}
                  </span>
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}
    </div>
  );
}
