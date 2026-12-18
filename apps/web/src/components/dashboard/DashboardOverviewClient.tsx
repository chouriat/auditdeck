'use client';

import Link from 'next/link';
import { useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type DashboardQuery,
  type DashboardSummaryResponse,
} from '@auditdeck/api-client';
import {
  AuditObjectiveValues,
  AuditPartyValues,
  AuditStatusValues,
  type AuditObjective,
  type AuditParty,
  type AuditStatus,
  type RiskLevel,
  type Role,
} from '@auditdeck/core';

import {
  ACTION_STATUS_META,
  AUDIT_STATUS_META,
  DEADLINE_STATUS_META,
} from '../audits/workspace/workspace-labels';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  EVENT_TRIGGER_LABELS,
  SEVERITY_BADGE_META,
} from '../templates/template-labels';

export interface DashboardOverviewClientProps {
  readonly userName: string;
  readonly role: Role;
  readonly canCreateAudit: boolean;
  readonly canViewAuditees: boolean;
  readonly canViewTemplates: boolean;
  readonly canViewOrgSettings: boolean;
  readonly initialDashboard: DashboardSummaryResponse;
}

const ORDERED_RISK_LEVELS: readonly RiskLevel[] = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];

const SEVERITY_BAR_CLASS: Record<RiskLevel, string> = {
  CRITICAL: 'bg-rose-700',
  HIGH: 'bg-orange-600',
  MEDIUM: 'bg-highlight',
  LOW: 'bg-slate-300',
};

const ROLE_LABELS: Readonly<Record<Role, string>> = Object.freeze({
  OWNER: 'owner',
  LEAD_AUDITOR: 'lead auditor',
  AUDITOR: 'auditor',
  VIEWER: 'client viewer',
  AUDITEE_RESPONDER: 'auditee responder',
});

interface FilterDraftState {
  readonly party: AuditParty | null;
  readonly objective: AuditObjective | null;
  readonly status: AuditStatus | null;
  readonly q: string;
}

function buildQueryFromState(state: FilterDraftState): DashboardQuery {
  const trimmedQ = state.q.trim();
  return {
    ...(state.party !== null ? { party: state.party } : {}),
    ...(state.objective !== null ? { objective: state.objective } : {}),
    ...(state.status !== null ? { status: state.status } : {}),
    ...(trimmedQ.length > 0 ? { q: trimmedQ } : {}),
  };
}

function syncBrowserUrl(state: FilterDraftState): void {
  if (typeof window === 'undefined') {
    return;
  }
  const params = new URLSearchParams();
  if (state.party !== null) {
    params.set('party', state.party);
  }
  if (state.objective !== null) {
    params.set('objective', state.objective);
  }
  if (state.status !== null) {
    params.set('status', state.status);
  }
  if (state.q.trim().length > 0) {
    params.set('q', state.q.trim());
  }
  const qs = params.toString();
  const nextUrl = qs.length > 0 ? `/?${qs}` : '/';
  window.history.replaceState(null, '', nextUrl);
}

export function DashboardOverviewClient({
  userName,
  role,
  canCreateAudit,
  initialDashboard,
}: DashboardOverviewClientProps) {
  const [summary, setSummary] = useState<DashboardSummaryResponse>(initialDashboard);
  const [filters, setFilters] = useState<FilterDraftState>({
    party: initialDashboard.filters.party,
    objective: initialDashboard.filters.objective,
    status: initialDashboard.filters.status,
    q: initialDashboard.filters.q ?? '',
  });
  const [isLoading, setIsLoading] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const requestSeqRef = useRef(0);

  const hasActiveFilter =
    filters.party !== null ||
    filters.objective !== null ||
    filters.status !== null ||
    filters.q.trim().length > 0;

  async function applyFilters(nextState: FilterDraftState): Promise<void> {
    setFilters(nextState);
    syncBrowserUrl(nextState);
    const seq = requestSeqRef.current + 1;
    requestSeqRef.current = seq;
    setIsLoading(true);
    setErrorMessage(null);

    try {
      const nextSummary = await apiClient.dashboard.get(buildQueryFromState(nextState));
      if (requestSeqRef.current === seq) {
        setSummary(nextSummary);
      }
    } catch (err) {
      if (requestSeqRef.current === seq) {
        setErrorMessage(
          err instanceof ApiClientError ? err.message : 'Unable to refresh dashboard metrics.',
        );
      }
    } finally {
      if (requestSeqRef.current === seq) {
        setIsLoading(false);
      }
    }
  }

  return (
    <main className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
      <div className="flex flex-wrap items-end justify-between gap-x-6 gap-y-5">
        <div>
          <h1 className="text-[34px] leading-tight text-slate-900">Dashboard</h1>
          <p className="mt-1.5 text-base text-slate-600">
            Signed in as <strong className="font-semibold text-slate-900">{userName}</strong>,{' '}
            {ROLE_LABELS[role]}.{' '}
            {summary.counts.openAudits === 1
              ? '1 audit is open'
              : `${summary.counts.openAudits} audits are open`}
            {summary.counts.overdueActions > 0
              ? ` and ${summary.counts.overdueActions} corrective action${
                  summary.counts.overdueActions === 1 ? ' is' : 's are'
                } past due.`
              : '.'}
          </p>
        </div>

        {canCreateAudit ? (
          <div className="flex flex-wrap items-center gap-2.5">
            <Link
              href="/audits/new?objective=EVENT_DRIVEN"
              data-testid="dashboard-start-event-driven-btn"
              className="inline-flex items-center justify-center rounded-md border border-slate-300 bg-white px-4 py-2.5 text-[15px] font-semibold text-slate-900 hover:border-slate-400 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              Start event-driven audit
            </Link>
            <Link
              href="/audits/new"
              className="inline-flex items-center justify-center rounded-md bg-brand px-5 py-2.5 text-[15px] font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-signal"
            >
              New audit
            </Link>
          </div>
        ) : null}
      </div>

      {errorMessage ? (
        <div
          role="alert"
          className="mt-6 rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {/* Summary metrics (FR-70, FR-103, PLAN 6.5) */}
      <section
        aria-label="Audit summary metrics"
        className="mt-8 grid overflow-hidden rounded-xl border border-slate-200 bg-white md:grid-cols-2 xl:grid-cols-[1fr_1.15fr_1.3fr]"
      >
        <div className="p-6">
          <p className="text-sm text-slate-600">Audits</p>
          <p className="mt-1.5 flex items-baseline gap-3">
            <span
              data-testid="dashboard-total-audits-count"
              className="tabular text-4xl leading-none font-bold tracking-tight text-slate-900"
            >
              {summary.counts.totalAudits}
            </span>
            <span className="text-sm text-slate-600">
              <strong
                data-testid="dashboard-open-audits-count"
                className="font-semibold text-slate-900"
              >
                {summary.counts.openAudits}
              </strong>{' '}
              open
            </span>
          </p>
          <dl
            className="mt-5 grid grid-cols-2 gap-x-6 gap-y-1.5 text-sm"
            aria-label="Audits by status"
          >
            {AuditStatusValues.map((status) => (
              <div
                key={status}
                data-testid={`dashboard-status-count-${status}`}
                className="flex items-baseline justify-between gap-2"
              >
                <dt className="text-slate-600">{AUDIT_STATUS_META[status].label}</dt>
                <dd className="tabular font-semibold text-slate-900">
                  {summary.counts.auditsByStatus[status]}
                </dd>
              </div>
            ))}
          </dl>
        </div>

        <div className="border-t border-slate-200 p-6 md:border-t-0 md:border-l">
          <p className="text-sm text-slate-600">Open findings</p>
          <p
            data-testid="dashboard-open-findings-count"
            className="tabular mt-1.5 text-4xl leading-none font-bold tracking-tight text-slate-900"
          >
            {summary.counts.totalOpenFindings}
          </p>
          <dl className="mt-5 space-y-2.5 text-sm" aria-label="Open findings by risk level">
            {ORDERED_RISK_LEVELS.map((level) => {
              const count = summary.counts.openFindingsByRiskLevel[level];
              const share =
                summary.counts.totalOpenFindings > 0
                  ? Math.round((count / summary.counts.totalOpenFindings) * 100)
                  : 0;
              return (
                <div
                  key={level}
                  data-testid={`dashboard-risk-count-${level}`}
                  className="grid grid-cols-[4.5rem_1fr_2rem] items-center gap-3"
                >
                  <dt className="text-slate-700">{SEVERITY_BADGE_META[level].label}</dt>
                  <span aria-hidden="true" className="h-2 rounded-sm bg-slate-100">
                    <span
                      className={`block h-2 rounded-sm ${SEVERITY_BAR_CLASS[level]}`}
                      style={{ width: `${share}%` }}
                    />
                  </span>
                  <dd className="tabular text-right font-semibold text-slate-900">{count}</dd>
                </div>
              );
            })}
          </dl>
        </div>

        <dl className="grid grid-cols-2 border-t border-slate-200 md:col-span-2 xl:col-span-1 xl:border-t-0 xl:border-l">
          {(
            [
              ['Overdue actions', summary.counts.overdueActions, 'dashboard-overdue-actions-count'],
              [
                'Upcoming follow-ups',
                summary.counts.upcomingFollowUps,
                'dashboard-upcoming-followups-count',
              ],
              [
                'Overdue deadlines',
                summary.counts.overdueEventDeadlines,
                'dashboard-overdue-deadlines-count',
              ],
              [
                'Action plans awaiting decision',
                summary.counts.openCapsAwaitingDecision,
                'dashboard-open-caps-count',
              ],
            ] as const
          ).map(([label, value, testId], index) => (
            <div
              key={testId}
              className={`flex flex-col-reverse justify-end gap-1.5 p-6 ${index % 2 === 1 ? 'border-l border-slate-200' : ''} ${index >= 2 ? 'border-t border-slate-200' : ''}`}
            >
              <dt className="text-sm text-slate-600">{label}</dt>
              <dd
                data-testid={testId}
                className={`tabular text-[28px] leading-none font-bold tracking-tight ${
                  value > 0 && label.startsWith('Overdue') ? 'text-rose-700' : 'text-slate-900'
                }`}
              >
                {value}
              </dd>
            </div>
          ))}
        </dl>
      </section>

      {/* Filters and open audit counts by party & objective (FR-103, PLAN 6.5) */}
      <section
        aria-label="Dashboard filters and audit counts by type"
        data-testid="dashboard-filters-panel"
        className="mt-8 space-y-4 rounded-xl border border-slate-200 bg-white p-5"
      >
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div>
            <h2 className="text-lg font-bold text-slate-900">Filter by audit type</h2>
            <p className="text-xs text-slate-700">
              Open audits per party and objective across your accessible audits.
            </p>
          </div>
          {hasActiveFilter ? (
            <button
              type="button"
              data-testid="dashboard-clear-filters"
              onClick={() => {
                void applyFilters({ party: null, objective: null, status: null, q: '' });
              }}
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Clear filters
            </button>
          ) : null}
        </div>

        <div className="space-y-2">
          <p className="text-xs font-semibold text-slate-800">Audit party</p>
          <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by audit party">
            <button
              type="button"
              data-testid="dashboard-party-filter-ALL"
              aria-pressed={filters.party === null}
              onClick={() => {
                void applyFilters({ ...filters, party: null });
              }}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                filters.party === null
                  ? 'border-ink bg-ink text-white'
                  : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
              }`}
            >
              <span>All parties</span>
              <span
                className={`text-[12px] font-normal ${filters.party === null ? 'text-slate-200' : 'text-slate-500'}`}
              >
                {summary.facets.openAudits} open
              </span>
            </button>

            {AuditPartyValues.map((party) => {
              const isSelected = filters.party === party;
              const counts = summary.facets.byParty[party];
              return (
                <button
                  key={party}
                  type="button"
                  data-testid={`dashboard-party-filter-${party}`}
                  aria-pressed={isSelected}
                  onClick={() => {
                    void applyFilters({
                      ...filters,
                      party: isSelected ? null : party,
                    });
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                    isSelected
                      ? 'border-ink bg-ink text-white'
                      : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                  }`}
                >
                  <span>{AUDIT_PARTY_LABELS[party]}</span>
                  <span
                    data-testid={`dashboard-party-open-count-${party}`}
                    className={`text-[12px] font-normal ${isSelected ? 'text-slate-200' : 'text-slate-500'}`}
                  >
                    {counts.open} open / {counts.total}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="space-y-2">
          <p className="text-xs font-semibold text-slate-800">Audit objective</p>
          <div className="flex flex-wrap gap-2" role="group" aria-label="Filter by audit objective">
            <button
              type="button"
              data-testid="dashboard-objective-filter-ALL"
              aria-pressed={filters.objective === null}
              onClick={() => {
                void applyFilters({ ...filters, objective: null });
              }}
              className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                filters.objective === null
                  ? 'border-ink bg-ink text-white'
                  : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
              }`}
            >
              <span>All objectives</span>
            </button>

            {AuditObjectiveValues.map((objective) => {
              const isSelected = filters.objective === objective;
              const counts = summary.facets.byObjective[objective];
              return (
                <button
                  key={objective}
                  type="button"
                  data-testid={`dashboard-objective-filter-${objective}`}
                  aria-pressed={isSelected}
                  onClick={() => {
                    void applyFilters({
                      ...filters,
                      objective: isSelected ? null : objective,
                    });
                  }}
                  className={`inline-flex items-center gap-1.5 rounded-md border px-3 py-1.5 text-[13px] font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                    isSelected
                      ? 'border-ink bg-ink text-white'
                      : 'border-slate-300 bg-white text-slate-800 hover:bg-slate-50'
                  }`}
                >
                  <span>{AUDIT_OBJECTIVE_LABELS[objective]}</span>
                  <span
                    data-testid={`dashboard-objective-open-count-${objective}`}
                    className={`text-[12px] font-normal ${isSelected ? 'text-slate-200' : 'text-slate-500'}`}
                  >
                    {counts.open} open / {counts.total}
                  </span>
                </button>
              );
            })}
          </div>
        </div>

        <form
          onSubmit={(event) => {
            event.preventDefault();
            void applyFilters(filters);
          }}
          className="grid gap-3 pt-1 sm:grid-cols-[1fr_auto_auto]"
        >
          <div>
            <label
              htmlFor="dashboard-search-input"
              className="block text-xs font-semibold text-slate-800"
            >
              Search audits
            </label>
            <input
              id="dashboard-search-input"
              data-testid="dashboard-search-input"
              type="search"
              value={filters.q}
              onChange={(event) => {
                const nextQ = event.target.value;
                void applyFilters({ ...filters, q: nextQ });
              }}
              placeholder="Search by audit title, auditee, or target…"
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="dashboard-status-filter"
              className="block text-xs font-semibold text-slate-800"
            >
              Audit status
            </label>
            <select
              id="dashboard-status-filter"
              data-testid="dashboard-status-filter"
              value={filters.status ?? ''}
              onChange={(event) => {
                const raw = event.target.value;
                const nextStatus = raw.length > 0 ? (raw as AuditStatus) : null;
                void applyFilters({ ...filters, status: nextStatus });
              }}
              className="mt-1 w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              <option value="">All statuses</option>
              {AuditStatusValues.map((status) => (
                <option key={status} value={status}>
                  {AUDIT_STATUS_META[status].label}
                </option>
              ))}
            </select>
          </div>

          <div className="flex items-end">
            <span
              aria-live="polite"
              className="inline-flex h-9 items-center text-xs font-medium text-slate-700"
            >
              {isLoading ? 'Updating…' : `${summary.audits.length} matching`}
            </span>
          </div>
        </form>
      </section>

      {/* Overdue event-driven deadlines (FR-103, PLAN 6.5) */}
      {summary.overdueEventDeadlines.length > 0 ? (
        <section
          aria-label="Overdue event-driven deadlines"
          data-testid="dashboard-overdue-deadlines-list"
          className="mt-8 space-y-3 rounded-xl border border-rose-300 bg-white p-5"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Overdue event-driven deadlines ({summary.overdueEventDeadlines.length})
            </h2>
            <p className="text-xs text-slate-700">
              Unpublished event-driven audits whose completion deadline has passed.
            </p>
          </div>

          <ul className="divide-y divide-slate-200">
            {summary.overdueEventDeadlines.map((item) => {
              const deadlineMeta = DEADLINE_STATUS_META.OVERDUE;
              const statusMeta = AUDIT_STATUS_META[item.status];
              return (
                <li
                  key={item.auditId}
                  data-testid={`dashboard-overdue-deadline-row-${item.auditId}`}
                  className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${deadlineMeta.className}`}
                      >
                        {deadlineMeta.icon ? (
                          <span aria-hidden="true">{deadlineMeta.icon}</span>
                        ) : null}
                        <span>{deadlineMeta.label}</span>
                      </span>
                      <Link
                        href={`/audits/${item.auditId}`}
                        className="font-semibold text-slate-900 underline decoration-slate-400 underline-offset-2 hover:decoration-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {item.title}
                      </Link>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${statusMeta.className}`}
                      >
                        {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
                        <span>{statusMeta.label}</span>
                      </span>
                    </div>
                    <p className="text-slate-700">
                      {item.auditeeName}
                      {item.trigger ? ` · Trigger: ${EVENT_TRIGGER_LABELS[item.trigger]}` : ''} ·
                      Completion deadline{' '}
                      <strong className="font-mono">{item.deadline.slice(0, 10)}</strong>
                    </p>
                  </div>

                  <Link
                    href={`/audits/${item.auditId}`}
                    className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Open audit
                  </Link>
                </li>
              );
            })}
          </ul>
        </section>
      ) : null}

      {/* Open corrective action plans awaiting Lead Auditor decision (FR-94, PLAN 6.5) */}
      {summary.openCapsAwaitingDecision.length > 0 ? (
        <section
          aria-label="Open corrective action plans awaiting decision"
          data-testid="dashboard-open-caps-list"
          className="mt-8 space-y-3 rounded-xl border border-amber-300 bg-white p-5"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Open corrective action plans awaiting decision (
              {summary.openCapsAwaitingDecision.length})
            </h2>
            <p className="text-xs text-slate-700">
              Second-party auditee corrective action plans pending Lead Auditor review.
            </p>
          </div>

          <ul className="divide-y divide-slate-200">
            {summary.openCapsAwaitingDecision.map((cap) => {
              const riskMeta = SEVERITY_BADGE_META[cap.findingRiskLevel];
              return (
                <li
                  key={cap.id}
                  data-testid={`dashboard-open-cap-row-${cap.id}`}
                  className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 font-semibold text-amber-950">
                        <span>Awaiting decision</span>
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${riskMeta.className}`}
                      >
                        {riskMeta.icon ? <span aria-hidden="true">{riskMeta.icon}</span> : null}
                        <span>{riskMeta.label}</span>
                      </span>
                      <span className="font-mono font-semibold text-slate-900">
                        {cap.findingCode}
                      </span>
                      <span className="font-semibold text-slate-900">{cap.findingTitle}</span>
                    </div>
                    <p className="text-slate-700">
                      {cap.plannedAction} · Owner: <strong>{cap.ownerName}</strong> · Target{' '}
                      <strong className="font-mono">{cap.targetDate.slice(0, 10)}</strong> · Audit:{' '}
                      {cap.auditTitle} ({cap.auditeeName})
                    </p>
                  </div>

                  <Link
                    href={`/audits/${cap.auditId}`}
                    className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Review in audit
                  </Link>
                </li>
              );
            })}
          </ul>
        </section>
      ) : null}

      {/* Overdue remediation actions (FR-70) */}
      {summary.overdueActions.length > 0 ? (
        <section
          aria-label="Overdue remediation actions"
          data-testid="dashboard-overdue-actions-list"
          className="mt-8 space-y-3 rounded-xl border border-slate-200 bg-white p-5"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Overdue actions ({summary.overdueActions.length})
            </h2>
            <p className="text-xs text-slate-700">
              Remediation actions past their UTC due date that are not yet marked Done.
            </p>
          </div>

          <ul className="divide-y divide-slate-200">
            {summary.overdueActions.map((action) => {
              const statusMeta = ACTION_STATUS_META[action.status];
              return (
                <li
                  key={action.id}
                  data-testid={`dashboard-overdue-action-row-${action.id}`}
                  className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
                >
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="inline-flex items-center gap-1 rounded-full border border-rose-300 bg-rose-50 px-2.5 py-0.5 font-semibold text-rose-950">
                        <span>Overdue</span>
                      </span>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${statusMeta.className}`}
                      >
                        {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
                        <span>{statusMeta.label}</span>
                      </span>
                      <span className="font-semibold text-slate-900">{action.title}</span>
                    </div>
                    <p className="text-slate-700">
                      Due <strong className="font-mono">{action.dueDate.slice(0, 10)}</strong>
                      {action.ownerName ? ` · Owner: ${action.ownerName}` : ''} ·{' '}
                      {action.auditTitle} ({action.auditeeName})
                    </p>
                  </div>

                  <Link
                    href={`/audits/${action.auditId}`}
                    className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Open audit
                  </Link>
                </li>
              );
            })}
          </ul>
        </section>
      ) : null}

      {/* Upcoming follow-up audits (FR-52, FR-70) */}
      {summary.upcomingFollowUps.length > 0 ? (
        <section
          aria-label="Upcoming follow-up audits"
          data-testid="dashboard-follow-ups-list"
          className="mt-8 space-y-3 rounded-xl border border-slate-200 bg-white p-5"
        >
          <div>
            <h2 className="text-base font-semibold text-slate-900">
              Upcoming follow-up audits ({summary.upcomingFollowUps.length})
            </h2>
            <p className="text-xs text-slate-700">
              Scheduled re-test and periodic re-audit dates created from published audit reports.
            </p>
          </div>

          <ul className="divide-y divide-slate-200">
            {summary.upcomingFollowUps.map((followUp) => (
              <li
                key={followUp.id}
                data-testid={`dashboard-follow-up-row-${followUp.kind}`}
                className="flex flex-wrap items-center justify-between gap-3 py-3 text-xs"
              >
                <div className="space-y-0.5">
                  <div className="flex flex-wrap items-center gap-2">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${
                        followUp.kind === 'RETEST'
                          ? 'border-amber-300 bg-amber-50 text-amber-950'
                          : 'border-indigo-300 bg-indigo-50 text-indigo-950'
                      }`}
                    >
                      <span>
                        {followUp.kind === 'RETEST'
                          ? 'Re-test follow-up'
                          : 'Periodic full re-audit'}
                      </span>
                    </span>
                    <span className="font-semibold text-slate-900">
                      {followUp.targets.map((t) => t.name).join(', ')}
                    </span>
                  </div>
                  <p className="text-slate-700">
                    Due <strong className="font-mono">{followUp.dueDate.slice(0, 10)}</strong>
                    {followUp.sourceAudit ? ` · Source: ${followUp.sourceAudit.title}` : ''}
                  </p>
                </div>

                {canCreateAudit ? (
                  <Link
                    href={`/audits/new?followUpId=${encodeURIComponent(followUp.id)}`}
                    data-testid={`dashboard-start-follow-up-btn-${followUp.kind}`}
                    className="inline-flex items-center justify-center rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Start follow-up audit
                  </Link>
                ) : null}
              </li>
            ))}
          </ul>
        </section>
      ) : null}

      {/* Audits list or Empty states */}
      {summary.facets.totalAudits === 0 ? (
        <section
          data-testid="empty-dashboard"
          aria-label="Empty dashboard"
          className="mt-8 rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center"
        >
          <p aria-hidden="true" className="text-2xl">
            ◇
          </p>
          <h2 className="mt-2 text-lg font-semibold text-slate-900">No audits yet</h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-slate-700">
            {role === 'AUDITOR'
              ? 'No audits are currently assigned to you in this workspace.'
              : 'No security audits have been created in this workspace yet.'}
          </p>
        </section>
      ) : summary.audits.length === 0 ? (
        <section
          data-testid="dashboard-no-filter-matches"
          aria-label="No matching audits"
          className="mt-8 rounded-xl border border-dashed border-slate-300 bg-white p-10 text-center"
        >
          <p aria-hidden="true" className="text-2xl">
            ⌕
          </p>
          <h2 className="mt-2 text-lg font-semibold text-slate-900">No matching audits</h2>
          <p className="mx-auto mt-1 max-w-md text-sm text-slate-700">
            No audits match the selected party, objective, status, or search filter.
          </p>
        </section>
      ) : (
        <section
          aria-label="Audits list"
          data-testid="dashboard-audits-list"
          className="mt-8 overflow-hidden rounded-xl border border-slate-200 bg-white"
        >
          <h2 className="border-b border-slate-200 px-5 py-4 text-lg font-bold text-slate-900">
            Audits
          </h2>
          <ul className="divide-y divide-slate-200">
            {summary.audits.map((audit) => {
              const statusMeta = AUDIT_STATUS_META[audit.status];
              const deadlineMeta = audit.deadline
                ? DEADLINE_STATUS_META[audit.deadline.status]
                : null;

              return (
                <li key={audit.id}>
                  <Link
                    href={`/audits/${audit.id}`}
                    data-testid={`dashboard-audit-row-${audit.id}`}
                    className="flex flex-wrap items-center justify-between gap-4 px-5 py-4 hover:bg-slate-50 focus-visible:outline-2 focus-visible:-outline-offset-2 focus-visible:outline-signal"
                  >
                    <div className="min-w-0 space-y-1">
                      <p className="text-[15px] font-semibold text-slate-900">{audit.title}</p>
                      <p className="text-sm text-slate-600">
                        {audit.auditee.name}, {AUDIT_PARTY_LABELS[audit.party].toLowerCase()}
                        {audit.targets.length > 0
                          ? `. Targets: ${audit.targets.map((t) => t.name).join(', ')}`
                          : ''}
                      </p>
                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 pt-0.5 text-[13px]">
                        <span className="text-slate-600">
                          {audit.objectives
                            .map((objective) => AUDIT_OBJECTIVE_LABELS[objective])
                            .join(', ')}
                        </span>
                        {audit.deadline && deadlineMeta ? (
                          <span className="font-medium text-slate-800">
                            {deadlineMeta.label}: {audit.deadline.deadline.slice(0, 10)}
                          </span>
                        ) : null}
                        {audit.openFindingCount > 0 ? (
                          <span className="font-medium text-orange-800">
                            {audit.openFindingCount} open finding
                            {audit.openFindingCount === 1 ? '' : 's'}
                          </span>
                        ) : null}
                        {audit.overdueActionCount > 0 ? (
                          <span className="font-medium text-rose-700">
                            {audit.overdueActionCount} overdue action
                            {audit.overdueActionCount === 1 ? '' : 's'}
                          </span>
                        ) : null}
                      </div>
                    </div>

                    <span
                      className={`inline-flex items-center rounded border px-2.5 py-1 text-[13px] font-semibold ${statusMeta.className}`}
                    >
                      {statusMeta.label}
                    </span>
                  </Link>
                </li>
              );
            })}
          </ul>
        </section>
      )}
    </main>
  );
}
