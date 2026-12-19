'use client';

import { useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditActionResponse,
  type AuditFindingResponse,
  type AuditResponderInvitationResponse,
  type AuditResponderResponse,
  type CorrectiveActionPlanResponse,
} from '@auditdeck/api-client';
import {
  computeCapDeadlineInfo,
  isAuditAcceptingCaps,
  isAuditChecklistEditable,
  isFindingSharedWithAuditee,
  summarizeCorrectiveActionPlans,
  type AuditStatus,
  type CapDecision,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';
import { AuditRespondersManagerPanel } from './AuditRespondersManagerPanel';
import {
  CAP_DECISION_META,
  DEADLINE_STATUS_META,
  FINDING_CLASSIFICATION_META,
} from './workspace-labels';

export interface CorrectiveActionPlansWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly auditeeName: string;
  readonly publishedAt: string | null;
  readonly partyDetails: unknown;
  readonly findings: readonly AuditFindingResponse[];
  readonly correctiveActionPlans: readonly CorrectiveActionPlanResponse[];
  readonly responders: readonly AuditResponderResponse[];
  readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  readonly canShareFindingsWithAuditee: boolean;
  readonly canDecideCaps: boolean;
  readonly canManageResponders: boolean;
  readonly onCapsChange: (nextCaps: readonly CorrectiveActionPlanResponse[]) => void;
  readonly onFindingUpdated: (updatedFinding: AuditFindingResponse) => void;
  readonly onActionCreatedFromCap: (createdAction: AuditActionResponse) => void;
  readonly onRespondersChange: (next: {
    readonly responders: readonly AuditResponderResponse[];
    readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  }) => void;
  readonly onJumpToFinding: (findingId: string) => void;
  readonly onJumpToNextSteps: () => void;
  readonly onReturnToChecklist: () => void;
}

type CapFilterOption = 'ALL' | 'AWAITING_CAP' | CapDecision;

const FILTER_PILLS: ReadonlyArray<{ readonly key: CapFilterOption; readonly label: string }> =
  Object.freeze([
    { key: 'ALL', label: 'All shared findings' },
    { key: 'PENDING', label: 'Pending review' },
    { key: 'AWAITING_CAP', label: 'Awaiting supplier CAP' },
    { key: 'ACCEPTED', label: 'Accepted' },
    { key: 'REJECTED', label: 'Rejected' },
  ]);

function formatDateShort(iso: string | null): string | null {
  if (!iso) {
    return null;
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toISOString().slice(0, 10);
}

export function CorrectiveActionPlansWorkspacePanel({
  auditId,
  auditStatus,
  auditeeName,
  publishedAt,
  partyDetails,
  findings,
  correctiveActionPlans,
  responders,
  pendingInvitations,
  canShareFindingsWithAuditee,
  canDecideCaps,
  canManageResponders,
  onCapsChange,
  onFindingUpdated,
  onActionCreatedFromCap,
  onRespondersChange,
  onJumpToFinding,
  onJumpToNextSteps,
  onReturnToChecklist,
}: CorrectiveActionPlansWorkspacePanelProps) {
  const [filter, setFilter] = useState<CapFilterOption>('ALL');
  const [decisionCommentsByCapId, setDecisionCommentsByCapId] = useState<
    Readonly<Record<string, string>>
  >({});
  const [decidingCapId, setDecidingCapId] = useState<string | null>(null);
  const [togglingFindingId, setTogglingFindingId] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [lastCreatedActionTitle, setLastCreatedActionTitle] = useState<string | null>(null);

  const isChecklistEditable = isAuditChecklistEditable(auditStatus);
  const canDecideNow = canDecideCaps && isAuditAcceptingCaps(auditStatus);

  const deadlineInfo = useMemo(
    () =>
      computeCapDeadlineInfo({
        publishedAt,
        partyDetails,
      }),
    [publishedAt, partyDetails],
  );

  const summary = useMemo(
    () =>
      summarizeCorrectiveActionPlans({
        findings,
        caps: correctiveActionPlans,
      }),
    [findings, correctiveActionPlans],
  );

  const sharedFindings = useMemo(
    () => findings.filter((finding) => isFindingSharedWithAuditee(finding)),
    [findings],
  );

  const unsharedPublicFindings = useMemo(
    () => findings.filter((finding) => !finding.internalOnly && !finding.sharedWithAuditee),
    [findings],
  );

  const capsByFindingId = useMemo(() => {
    const grouped = new Map<string, CorrectiveActionPlanResponse[]>();
    for (const cap of correctiveActionPlans) {
      const list = grouped.get(cap.findingId) ?? [];
      list.push(cap);
      grouped.set(cap.findingId, list);
    }
    return grouped;
  }, [correctiveActionPlans]);

  const filteredSharedFindings = useMemo(() => {
    if (filter === 'ALL') {
      return sharedFindings;
    }
    return sharedFindings.filter((finding) => {
      const findingCaps = capsByFindingId.get(finding.id) ?? [];
      if (filter === 'AWAITING_CAP') {
        return !findingCaps.some(
          (cap) => cap.decision === 'PENDING' || cap.decision === 'ACCEPTED',
        );
      }
      return findingCaps.some((cap) => cap.decision === filter);
    });
  }, [sharedFindings, capsByFindingId, filter]);

  async function handleToggleShareFinding(finding: AuditFindingResponse, nextShared: boolean) {
    if (!canShareFindingsWithAuditee || !isChecklistEditable || finding.internalOnly) {
      return;
    }

    setErrorMessage(null);
    setStatusMessage(null);
    setLastCreatedActionTitle(null);
    setTogglingFindingId(finding.id);
    try {
      const { finding: updated } = await apiClient.findings.update(finding.id, {
        sharedWithAuditee: nextShared,
      });
      onFindingUpdated(updated);
      setStatusMessage(
        updated.sharedWithAuditee
          ? `Shared ${updated.code} with ${auditeeName} responders.`
          : `Unshared ${updated.code} from ${auditeeName} responders.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError ? err.message : 'Unable to update finding sharing right now.',
      );
    } finally {
      setTogglingFindingId(null);
    }
  }

  async function handleDecideCap(
    cap: CorrectiveActionPlanResponse,
    decision: 'ACCEPTED' | 'REJECTED',
  ) {
    if (!canDecideNow) {
      return;
    }

    const rawComment = decisionCommentsByCapId[cap.id] ?? '';
    const cleanComment = rawComment.trim();

    setErrorMessage(null);
    setStatusMessage(null);
    setLastCreatedActionTitle(null);
    setDecidingCapId(cap.id);
    try {
      const result = await apiClient.correctiveActionPlans.decide(cap.id, {
        decision,
        ...(cleanComment.length > 0 ? { decisionComment: cleanComment } : {}),
      });

      const nextCaps = correctiveActionPlans.map((existing) =>
        existing.id === result.correctiveActionPlan.id ? result.correctiveActionPlan : existing,
      );
      onCapsChange(nextCaps);

      if (result.createdAction) {
        onActionCreatedFromCap(result.createdAction);
        setLastCreatedActionTitle(result.createdAction.title);
        setStatusMessage(
          `Accepted corrective action plan for ${cap.findingCode} and created Next Steps action owned by ${result.createdAction.ownerName ?? cap.ownerName}.`,
        );
      } else {
        setStatusMessage(
          decision === 'ACCEPTED'
            ? `Accepted corrective action plan for ${cap.findingCode}.`
            : `Rejected corrective action plan for ${cap.findingCode}. The auditee responder can submit a revised plan.`,
        );
      }
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to record corrective action plan decision right now.',
      );
    } finally {
      setDecidingCapId(null);
    }
  }

  const deadlineBadgeMeta = deadlineInfo.status ? DEADLINE_STATUS_META[deadlineInfo.status] : null;

  return (
    <section
      aria-label="Second-party corrective action plans"
      data-testid="workspace-cap-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      {/* Header */}
      <div className="flex flex-wrap items-start justify-between gap-4 border-b border-slate-200 pb-4">
        <div className="space-y-1">
          <h2 className="text-lg font-semibold text-slate-900">
            Corrective action plans — {auditeeName}
          </h2>
          <p className="text-xs text-slate-700">
            Share findings with invited supplier responders, review submitted corrective action
            plans, and promote accepted plans into Next Steps actions owned by the auditee.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            data-testid="cap-jump-next-steps-btn"
            onClick={onJumpToNextSteps}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            View Next steps →
          </button>
          <button
            type="button"
            data-testid="cap-back-to-checklist-btn"
            onClick={onReturnToChecklist}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Back to checklist
          </button>
        </div>
      </div>

      {/* CAP submission deadline info (FR-94: publish date + correctiveActionDeadlineDays) */}
      <div
        data-testid="cap-deadline-banner"
        className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-slate-50 px-4 py-2.5 text-xs text-slate-800"
      >
        {deadlineInfo.dueDate && deadlineBadgeMeta ? (
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold text-slate-900">
              Supplier CAP response deadline: {deadlineInfo.dueDate}
            </span>
            <span className="text-slate-700">
              ({deadlineInfo.deadlineDays} days from report publication)
            </span>
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${deadlineBadgeMeta.className}`}
            >
              {deadlineBadgeMeta.icon ? (
                <span aria-hidden="true">{deadlineBadgeMeta.icon}</span>
              ) : null}
              <span>{deadlineBadgeMeta.label}</span>
            </span>
          </div>
        ) : (
          <span>
            <strong className="font-semibold text-slate-900">Supplier CAP deadline window:</strong>{' '}
            {deadlineInfo.deadlineDays} days from report publication (responders may also submit
            CAPs early as soon as findings are shared).
          </span>
        )}
      </div>

      {/* Summary metrics */}
      <div className="grid gap-3 sm:grid-cols-5">
        <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
          <p className="text-xs font-medium text-slate-700">Shared findings</p>
          <p
            data-testid="cap-summary-shared-count"
            className="mt-0.5 text-lg font-semibold text-slate-900"
          >
            {summary.sharedFindingsCount}
          </p>
        </div>
        <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
          <p className="text-xs font-medium text-slate-700">Awaiting supplier CAP</p>
          <p
            data-testid="cap-summary-awaiting-count"
            className="mt-0.5 text-lg font-semibold text-slate-900"
          >
            {summary.awaitingSubmissionCount}
          </p>
        </div>
        <div className="rounded-lg border border-amber-200 bg-amber-50/70 px-3 py-2">
          <p className="text-xs font-medium text-amber-950">Pending review</p>
          <p
            data-testid="cap-summary-pending-count"
            className="mt-0.5 text-lg font-semibold text-amber-950"
          >
            {summary.byDecision.PENDING}
          </p>
        </div>
        <div className="rounded-lg border border-emerald-200 bg-emerald-50/70 px-3 py-2">
          <p className="text-xs font-medium text-emerald-950">Accepted → Next steps</p>
          <p
            data-testid="cap-summary-accepted-count"
            className="mt-0.5 text-lg font-semibold text-emerald-950"
          >
            {summary.byDecision.ACCEPTED}
          </p>
        </div>
        <div className="rounded-lg border border-rose-200 bg-rose-50/70 px-3 py-2">
          <p className="text-xs font-medium text-rose-950">Rejected</p>
          <p
            data-testid="cap-summary-rejected-count"
            className="mt-0.5 text-lg font-semibold text-rose-950"
          >
            {summary.byDecision.REJECTED}
          </p>
        </div>
      </div>

      {/* Auditee responders manager */}
      <AuditRespondersManagerPanel
        auditId={auditId}
        auditStatus={auditStatus}
        responders={responders}
        pendingInvitations={pendingInvitations}
        canManageResponders={canManageResponders}
        idPrefix="cap-tab-responders"
        onRespondersChange={onRespondersChange}
      />

      {errorMessage ? (
        <div
          role="alert"
          data-testid="cap-panel-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {statusMessage ? (
        <div
          role="status"
          data-testid="cap-panel-status"
          className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-2.5 text-xs font-medium text-emerald-950"
        >
          <span>{statusMessage}</span>
          {lastCreatedActionTitle ? (
            <button
              type="button"
              data-testid="cap-status-view-next-steps-btn"
              onClick={onJumpToNextSteps}
              className="rounded-lg bg-emerald-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-emerald-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Open Next steps →
            </button>
          ) : null}
        </div>
      ) : null}

      {/* Quick share helper for unshared public findings */}
      {canShareFindingsWithAuditee && isChecklistEditable && unsharedPublicFindings.length > 0 ? (
        <div
          data-testid="cap-unshared-findings-helper"
          className="space-y-2.5 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div>
            <h3 className="text-xs font-semibold text-slate-900">
              Unshared public findings ({unsharedPublicFindings.length})
            </h3>
            <p className="text-xs text-slate-700">
              Share findings below so invited {auditeeName} responders can view them and submit
              corrective action plans.
            </p>
          </div>
          <ul className="space-y-2">
            {unsharedPublicFindings.map((finding) => {
              const sevMeta = SEVERITY_BADGE_META[finding.riskLevel];
              const isSharing = togglingFindingId === finding.id;
              return (
                <li
                  key={finding.id}
                  data-testid={`cap-unshared-finding-row-${finding.code}`}
                  className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-slate-200 bg-white px-3 py-2 text-xs"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <code className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono font-semibold text-slate-900">
                      {finding.code}
                    </code>
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${sevMeta.className}`}
                    >
                      {sevMeta.icon ? <span aria-hidden="true">{sevMeta.icon}</span> : null}
                      <span>{sevMeta.label}</span>
                    </span>
                    <span className="font-semibold text-slate-900">{finding.title}</span>
                  </div>

                  <button
                    type="button"
                    disabled={isSharing}
                    data-testid={`cap-share-finding-btn-${finding.code}`}
                    onClick={() => void handleToggleShareFinding(finding, true)}
                    className="rounded-lg bg-indigo-700 px-3 py-1.5 text-xs font-semibold text-white hover:bg-indigo-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {isSharing ? 'Sharing…' : 'Share with auditee'}
                  </button>
                </li>
              );
            })}
          </ul>
        </div>
      ) : null}

      {/* Filter pills */}
      <div
        className="flex flex-wrap items-center gap-2"
        role="group"
        aria-label="Filter corrective action plans"
      >
        {FILTER_PILLS.map((pill) => {
          const active = filter === pill.key;
          return (
            <button
              key={pill.key}
              type="button"
              data-testid={`cap-filter-${pill.key}`}
              aria-pressed={active}
              onClick={() => setFilter(pill.key)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                active
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
              }`}
            >
              {pill.label}
            </button>
          );
        })}
      </div>

      {/* Shared findings & CAP cards */}
      {sharedFindings.length === 0 ? (
        <p
          data-testid="cap-no-shared-findings"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-xs text-slate-700"
        >
          No findings have been shared with {auditeeName} yet. Toggle &ldquo;Share with
          auditee&rdquo; on any public finding to request a corrective action plan.
        </p>
      ) : filteredSharedFindings.length === 0 ? (
        <p
          data-testid="cap-filter-empty"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-xs text-slate-700"
        >
          No shared findings match the selected filter.
        </p>
      ) : (
        <ul data-testid="cap-shared-findings-list" className="space-y-4">
          {filteredSharedFindings.map((finding) => {
            const sevMeta = SEVERITY_BADGE_META[finding.riskLevel];
            const classMeta = finding.classification
              ? FINDING_CLASSIFICATION_META[finding.classification]
              : null;
            const findingCaps = capsByFindingId.get(finding.id) ?? [];
            const isToggling = togglingFindingId === finding.id;

            return (
              <li
                key={finding.id}
                data-testid={`cap-finding-card-${finding.code}`}
                className="space-y-3 rounded-xl border border-slate-200 bg-slate-50/60 p-4"
              >
                <div className="flex flex-wrap items-start justify-between gap-3">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="rounded border border-slate-300 bg-white px-2 py-0.5 font-mono text-xs font-semibold text-slate-900">
                        {finding.code}
                      </code>
                      {classMeta ? (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${classMeta.className}`}
                        >
                          {classMeta.icon ? <span aria-hidden="true">{classMeta.icon}</span> : null}
                          <span>{classMeta.label}</span>
                        </span>
                      ) : (
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${sevMeta.className}`}
                        >
                          {sevMeta.icon ? <span aria-hidden="true">{sevMeta.icon}</span> : null}
                          <span>{sevMeta.label}</span>
                        </span>
                      )}
                      <span className="inline-flex items-center gap-1 rounded-full border border-indigo-300 bg-indigo-50 px-2.5 py-0.5 text-xs font-semibold text-indigo-950">
                        <span aria-hidden="true">↗</span>
                        <span>Shared with auditee</span>
                      </span>
                    </div>

                    <h3 className="text-sm font-semibold text-slate-900">{finding.title}</h3>
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      data-testid={`cap-open-finding-btn-${finding.code}`}
                      onClick={() => onJumpToFinding(finding.id)}
                      className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Open finding
                    </button>

                    {canShareFindingsWithAuditee && isChecklistEditable ? (
                      <button
                        type="button"
                        disabled={isToggling}
                        data-testid={`cap-unshare-finding-btn-${finding.code}`}
                        onClick={() => void handleToggleShareFinding(finding, false)}
                        className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {isToggling ? 'Updating…' : 'Unshare'}
                      </button>
                    ) : null}
                  </div>
                </div>

                {findingCaps.length === 0 ? (
                  <p
                    data-testid={`cap-awaiting-submission-${finding.code}`}
                    className="rounded-lg border border-dashed border-slate-300 bg-white px-3.5 py-3 text-xs text-slate-700"
                  >
                    Awaiting corrective action plan submission from {auditeeName} responders.
                  </p>
                ) : (
                  <ul className="space-y-3">
                    {findingCaps.map((cap) => {
                      const decisionMeta = CAP_DECISION_META[cap.decision];
                      const targetShort = formatDateShort(cap.targetDate) ?? cap.targetDate;
                      const createdShort = formatDateShort(cap.createdAt) ?? cap.createdAt;
                      const isDeciding = decidingCapId === cap.id;
                      const commentValue = decisionCommentsByCapId[cap.id] ?? '';

                      return (
                        <li
                          key={cap.id}
                          data-testid={`cap-card-${cap.id}`}
                          className="space-y-3 rounded-lg border border-slate-200 bg-white p-4 text-xs"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2">
                              <span
                                data-testid={`cap-decision-badge-${cap.id}`}
                                className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${decisionMeta.className}`}
                              >
                                {decisionMeta.icon ? (
                                  <span aria-hidden="true">{decisionMeta.icon}</span>
                                ) : null}
                                <span>{decisionMeta.label}</span>
                              </span>
                              <span className="text-slate-700">
                                Action owner:{' '}
                                <strong className="font-semibold text-slate-950">
                                  {cap.ownerName}
                                </strong>
                              </span>
                              <span className="text-slate-700">
                                · Target date:{' '}
                                <strong className="font-mono font-semibold text-slate-950">
                                  {targetShort}
                                </strong>
                              </span>
                            </div>

                            <span className="text-slate-700">
                              Submitted by <strong>{cap.submittedBy.name}</strong> on {createdShort}
                            </span>
                          </div>

                          <div className="space-y-1">
                            <p className="font-semibold text-slate-900">
                              Planned corrective action
                            </p>
                            <p className="whitespace-pre-wrap text-slate-800">
                              {cap.plannedAction}
                            </p>
                          </div>

                          {cap.comment ? (
                            <div className="rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
                              <p className="font-semibold text-slate-900">Auditee comment</p>
                              <p className="mt-0.5 whitespace-pre-wrap text-slate-700">
                                {cap.comment}
                              </p>
                            </div>
                          ) : null}

                          {cap.decision === 'PENDING' && canDecideNow ? (
                            <div
                              data-testid={`cap-decision-controls-${cap.id}`}
                              className="space-y-2.5 border-t border-slate-200 pt-3"
                            >
                              <div>
                                <label
                                  htmlFor={`cap-decision-comment-${cap.id}`}
                                  className="block text-xs font-semibold text-slate-800"
                                >
                                  Lead auditor review comment (optional)
                                </label>
                                <textarea
                                  id={`cap-decision-comment-${cap.id}`}
                                  rows={2}
                                  disabled={isDeciding}
                                  value={commentValue}
                                  data-testid={`cap-decision-comment-input-${cap.id}`}
                                  onChange={(event) =>
                                    setDecisionCommentsByCapId((prev) => ({
                                      ...prev,
                                      [cap.id]: event.target.value,
                                    }))
                                  }
                                  placeholder="Record acceptance conditions or explain why a revised plan or date is required…"
                                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                />
                              </div>

                              <div className="flex flex-wrap items-center justify-end gap-2.5">
                                <button
                                  type="button"
                                  disabled={isDeciding}
                                  data-testid={`reject-cap-btn-${cap.id}`}
                                  onClick={() => void handleDecideCap(cap, 'REJECTED')}
                                  className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-1.5 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  {isDeciding ? 'Saving…' : 'Reject CAP'}
                                </button>
                                <button
                                  type="button"
                                  disabled={isDeciding}
                                  data-testid={`accept-cap-btn-${cap.id}`}
                                  onClick={() => void handleDecideCap(cap, 'ACCEPTED')}
                                  className="rounded-lg bg-emerald-800 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-900 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  {isDeciding
                                    ? 'Accepting…'
                                    : 'Accept CAP & create Next Steps action'}
                                </button>
                              </div>
                            </div>
                          ) : cap.decision !== 'PENDING' ? (
                            <div
                              data-testid={`cap-decision-outcome-${cap.id}`}
                              className={`rounded-lg border px-3 py-2 ${
                                cap.decision === 'ACCEPTED'
                                  ? 'border-emerald-200 bg-emerald-50/70 text-emerald-950'
                                  : 'border-rose-200 bg-rose-50/70 text-rose-950'
                              }`}
                            >
                              <p className="font-semibold">
                                {cap.decision === 'ACCEPTED' ? 'Accepted' : 'Rejected'}
                                {cap.decidedBy ? ` by ${cap.decidedBy.name}` : ''}
                              </p>
                              {cap.decisionComment ? (
                                <p className="mt-0.5 whitespace-pre-wrap">{cap.decisionComment}</p>
                              ) : null}
                            </div>
                          ) : null}
                        </li>
                      );
                    })}
                  </ul>
                )}
              </li>
            );
          })}
        </ul>
      )}
    </section>
  );
}
