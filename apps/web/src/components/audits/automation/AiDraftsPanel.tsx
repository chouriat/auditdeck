'use client';

import Link from 'next/link';
import { useId, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AiDraftFindingResponse,
  type AiDraftStateResponse,
} from '@auditdeck/api-client';

import { AutomationCard, buttonPrimary, buttonSecondary } from './automation-ui';

import type { AiDraftGenerateInput, AiDraftReviewInput, RiskLevel } from '@auditdeck/core';

export interface AiDraftsPanelProps {
  readonly auditId: string;
  readonly initialState: AiDraftStateResponse;
  readonly canManageSettings: boolean;
}

const RISK_LABELS: Readonly<Record<RiskLevel, string>> = {
  CRITICAL: 'Critical',
  HIGH: 'High',
  MEDIUM: 'Medium',
  LOW: 'Low',
};

export function AiDraftBadge() {
  return (
    <span
      data-testid="ai-draft-badge"
      className="inline-flex rounded-full border border-violet-300 bg-violet-50 px-2.5 py-0.5 text-xs font-semibold text-violet-950"
    >
      AI draft
    </span>
  );
}

function errorText(err: unknown): string {
  return err instanceof ApiClientError
    ? err.message
    : 'Something went wrong. Check your connection and try again.';
}

/** FR-82 / PLAN 8.3: draft, review and approve AI-written report text. */
export function AiDraftsPanel({ auditId, initialState, canManageSettings }: AiDraftsPanelProps) {
  const overviewId = useId();
  const [state, setState] = useState(initialState);
  const [overviewText, setOverviewText] = useState(initialState.summaryOverview ?? '');
  const [busy, setBusy] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);

  function apply(next: AiDraftStateResponse) {
    setState(next);
    setOverviewText(next.summaryOverview ?? '');
  }

  async function run(
    key: string,
    action: () => Promise<{ aiDrafts: AiDraftStateResponse }>,
    done: string,
  ) {
    setBusy(key);
    setError(null);
    setNotice(null);
    try {
      apply((await action()).aiDrafts);
      setNotice(done);
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(null);
    }
  }

  const generate = (key: string, input: AiDraftGenerateInput, done: string) =>
    run(key, () => apiClient.automation.generateAiDraft(auditId, input), done);
  const review = (key: string, input: AiDraftReviewInput, done: string) =>
    run(key, () => apiClient.automation.reviewAiDraft(auditId, input), done);

  const summaryEditable = state.editable && state.canEditSummary;
  const remediationEditable = state.editable && state.canEditRemediation;
  const overviewChanged = overviewText.trim() !== (state.summaryOverview ?? '').trim();
  const draftable = state.findings.filter((f) => f.remediation === null || f.remediationIsAiDraft);
  const writtenCount = state.findings.length - draftable.length;

  return (
    <AutomationCard
      testId="ai-drafts-panel"
      title="AI drafts"
      description="Draft the summary overview and remediation text from your findings. Only finding text is sent, never evidence. A report can't be published while any draft is unreviewed."
    >
      {!state.available ? (
        <p
          data-testid="ai-drafts-unavailable"
          className="rounded-lg border border-slate-200 bg-slate-50 px-4 py-3 text-sm text-slate-800"
        >
          {state.unavailableReason === 'org_setting_off' ? (
            <>
              AI drafts are switched off for your organization.{' '}
              {canManageSettings ? (
                <Link
                  href="/settings/organization"
                  className="font-semibold text-slate-900 underline underline-offset-2"
                >
                  Switch them on in Settings
                </Link>
              ) : (
                'An owner can switch them on in Settings.'
              )}
            </>
          ) : (
            'AI drafts are not set up on this server yet.'
          )}
        </p>
      ) : null}

      {error ? (
        <p
          role="alert"
          className="rounded-lg border border-red-300 bg-red-50 px-4 py-3 text-sm text-red-900"
        >
          {error}
        </p>
      ) : null}
      {notice ? (
        <p
          role="status"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-4 py-3 text-sm text-emerald-950"
        >
          {notice}
        </p>
      ) : null}

      <div className="space-y-3">
        <div className="flex flex-wrap items-center gap-2">
          <label htmlFor={overviewId} className="text-sm font-semibold text-slate-900">
            Summary overview
          </label>
          {state.summaryOverviewIsAiDraft ? <AiDraftBadge /> : null}
        </div>
        <p className="text-sm text-slate-700">
          A short paragraph at the top of the report&apos;s Audit Summary.
        </p>
        <textarea
          id={overviewId}
          data-testid="ai-summary-overview"
          rows={7}
          value={overviewText}
          readOnly={!summaryEditable}
          onChange={(e) => setOverviewText(e.target.value)}
          placeholder={
            summaryEditable ? 'Write the overview, or let AI draft it.' : 'No overview yet.'
          }
          className="block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 shadow-xs focus-visible:outline-2 focus-visible:outline-offset-0 focus-visible:outline-slate-900 read-only:bg-slate-50"
        />
        {summaryEditable ? (
          <div className="flex flex-wrap gap-2">
            {state.available &&
            (state.summaryOverview === null || state.summaryOverviewIsAiDraft) ? (
              <button
                type="button"
                className={state.summaryOverview === null ? buttonPrimary : buttonSecondary}
                disabled={busy !== null}
                onClick={() =>
                  void generate(
                    'summary',
                    { target: 'summary_overview' },
                    'Overview drafted. Read it, then edit or approve it.',
                  )
                }
              >
                {busy === 'summary'
                  ? 'Drafting…'
                  : state.summaryOverview === null
                    ? 'Draft with AI'
                    : 'Draft again'}
              </button>
            ) : null}
            {overviewChanged ? (
              <button
                type="button"
                className={buttonPrimary}
                disabled={busy !== null}
                onClick={() =>
                  void review(
                    'summary-save',
                    { action: 'edit', target: 'summary_overview', text: overviewText },
                    'Overview saved.',
                  )
                }
              >
                {busy === 'summary-save' ? 'Saving…' : 'Save overview'}
              </button>
            ) : null}
            {state.summaryOverviewIsAiDraft && !overviewChanged ? (
              <button
                type="button"
                className={buttonPrimary}
                disabled={busy !== null}
                onClick={() =>
                  void review(
                    'summary-approve',
                    { action: 'approve', target: 'summary_overview' },
                    'Overview approved.',
                  )
                }
              >
                Approve as written
              </button>
            ) : null}
            {state.summaryOverview !== null ? (
              <button
                type="button"
                className={buttonSecondary}
                disabled={busy !== null}
                onClick={() =>
                  void review(
                    'summary-discard',
                    { action: 'discard', target: 'summary_overview' },
                    'Overview cleared.',
                  )
                }
              >
                Clear
              </button>
            ) : null}
          </div>
        ) : null}
      </div>

      <div className="space-y-3 border-t border-slate-200 pt-5">
        <h3 className="text-sm font-semibold text-slate-900">Remediation text</h3>
        <p className="text-sm text-slate-700">
          {draftable.length === 0
            ? 'Every finding already has remediation text written by a person.'
            : `Findings without remediation, or with a draft to review.${writtenCount > 0 ? ` ${writtenCount} more already have text written by a person.` : ''}`}
        </p>
        {draftable.length > 0 ? (
          <ul className="divide-y divide-slate-200 rounded-lg border border-slate-200">
            {draftable.map((finding) => (
              <RemediationRow
                key={finding.id}
                finding={finding}
                editable={remediationEditable}
                available={state.available}
                busy={busy}
                onGenerate={() =>
                  void generate(
                    `rem-${finding.id}`,
                    { target: 'remediation', findingId: finding.id },
                    `Remediation drafted for ${finding.code}. Read it, then edit or approve it.`,
                  )
                }
                onReview={(action) =>
                  void review(
                    `rem-${action}-${finding.id}`,
                    { action, target: 'remediation', findingId: finding.id },
                    action === 'approve'
                      ? `Remediation approved for ${finding.code}.`
                      : `Draft removed from ${finding.code}.`,
                  )
                }
              />
            ))}
          </ul>
        ) : null}
        <p className="text-xs text-slate-600">
          To change a draft&apos;s wording, edit the finding&apos;s remediation in the audit. Your
          edit replaces the draft label.
        </p>
      </div>
    </AutomationCard>
  );
}

function RemediationRow({
  finding,
  editable,
  available,
  busy,
  onGenerate,
  onReview,
}: {
  readonly finding: AiDraftFindingResponse;
  readonly editable: boolean;
  readonly available: boolean;
  readonly busy: string | null;
  readonly onGenerate: () => void;
  readonly onReview: (action: 'approve' | 'discard') => void;
}) {
  return (
    <li data-testid={`ai-remediation-${finding.code}`} className="space-y-2 px-4 py-3">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <p className="text-sm text-slate-900">
          <span className="font-semibold">{finding.code}</span> {finding.title}
          <span className="ml-2 text-xs text-slate-600">{RISK_LABELS[finding.riskLevel]}</span>
        </p>
        {finding.remediationIsAiDraft ? <AiDraftBadge /> : null}
      </div>
      {finding.remediation ? (
        <p className="whitespace-pre-line rounded-lg bg-slate-50 px-3 py-2 text-sm text-slate-800">
          {finding.remediation}
        </p>
      ) : null}
      {editable ? (
        <div className="flex flex-wrap gap-2">
          {available ? (
            <button
              type="button"
              className={finding.remediation ? buttonSecondary : buttonPrimary}
              disabled={busy !== null}
              onClick={onGenerate}
            >
              {busy === `rem-${finding.id}`
                ? 'Drafting…'
                : finding.remediation
                  ? 'Draft again'
                  : 'Draft remediation'}
            </button>
          ) : null}
          {finding.remediationIsAiDraft ? (
            <>
              <button
                type="button"
                className={buttonPrimary}
                disabled={busy !== null}
                onClick={() => onReview('approve')}
              >
                Approve as written
              </button>
              <button
                type="button"
                className={buttonSecondary}
                disabled={busy !== null}
                onClick={() => onReview('discard')}
              >
                Remove draft
              </button>
            </>
          ) : null}
        </div>
      ) : null}
    </li>
  );
}
