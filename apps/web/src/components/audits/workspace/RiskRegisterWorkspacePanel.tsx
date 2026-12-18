'use client';

import { useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AssetResponse,
  type AuditActionResponse,
  type AuditFindingResponse,
  type RiskEntryResponse,
} from '@auditdeck/api-client';
import {
  aboveAppetite,
  isAuditChecklistEditable,
  riskEntryLevels,
  RiskStatusValues,
  summarizeRiskRegisterMatrix,
  type AuditStatus,
  type GateRiskEntryInput,
  type RiskLevel,
  type RiskRegisterSingleMatrixSummary,
  type RiskStatus,
  type RiskTreatment,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';
import { IMPACT_SCALE_OPTIONS, LIKELIHOOD_SCALE_OPTIONS } from './workspace-labels';

export interface RiskRegisterWorkspacePanelProps {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly riskAppetite: number;
  readonly risks: readonly RiskEntryResponse[];
  readonly assets: readonly AssetResponse[];
  readonly findings: readonly AuditFindingResponse[];
  readonly canManageRisks: boolean;
  readonly canAcceptRisks: boolean;
  readonly canManageActions: boolean;
  readonly onRisksChange: (
    nextRisks: readonly RiskEntryResponse[],
    nextGateRisks: readonly GateRiskEntryInput[],
  ) => void;
  readonly onActionsReplaced: (nextActions: readonly AuditActionResponse[]) => void;
  readonly onOpenAssets?: (() => void) | undefined;
  readonly onOpenNextSteps?: (() => void) | undefined;
  readonly onReturnToChecklist: () => void;
}

const RISK_TREATMENT_LABELS: Readonly<Record<RiskTreatment, string>> = Object.freeze({
  MITIGATE: 'Mitigate',
  TRANSFER: 'Transfer',
  AVOID: 'Avoid',
  ACCEPT: 'Accept',
});

const RISK_STATUS_META: Readonly<
  Record<
    RiskStatus,
    {
      readonly icon: string;
      readonly label: string;
      readonly className: string;
    }
  >
> = Object.freeze({
  OPEN: {
    icon: '',
    label: 'Open',
    className: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  TREATING: {
    icon: '',
    label: 'Treating',
    className: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  CLOSED: {
    icon: '',
    label: 'Closed',
    className: 'border-emerald-300 bg-emerald-50 text-emerald-950',
  },
});

const CELL_SURFACE_CLASSES: Readonly<
  Record<
    RiskLevel,
    {
      readonly populated: string;
      readonly empty: string;
    }
  >
> = Object.freeze({
  CRITICAL: {
    populated: 'border-rose-500 bg-rose-100 text-rose-950 ring-1 ring-rose-500',
    empty: 'border-rose-300 bg-rose-50 text-rose-950',
  },
  HIGH: {
    populated: 'border-amber-500 bg-amber-100 text-amber-950 ring-1 ring-amber-500',
    empty: 'border-amber-300 bg-amber-50 text-amber-950',
  },
  MEDIUM: {
    populated: 'border-indigo-500 bg-indigo-100 text-indigo-950 ring-1 ring-indigo-500',
    empty: 'border-indigo-300 bg-indigo-50 text-indigo-950',
  },
  LOW: {
    populated: 'border-slate-500 bg-slate-200 text-slate-950 ring-1 ring-slate-500',
    empty: 'border-slate-300 bg-slate-100 text-slate-900',
  },
});

function formatRiskApiError(err: unknown, fallback: string): string {
  if (err instanceof ApiClientError) {
    const fieldMessages = err.fields ? Object.values(err.fields).filter((m) => m.length > 0) : [];
    if (fieldMessages.length > 0) {
      return `${err.message}: ${fieldMessages.join('; ')}`;
    }
    return err.message;
  }
  if (err instanceof Error) {
    return err.message;
  }
  return fallback;
}

function RiskMatrixCard({
  title,
  testIdPrefix,
  summary,
}: {
  readonly title: string;
  readonly testIdPrefix: 'risk-inherent' | 'risk-residual';
  readonly summary: RiskRegisterSingleMatrixSummary;
}) {
  return (
    <div
      data-testid={`${testIdPrefix}-matrix`}
      className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div>
          <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
          <p className="text-xs text-slate-700">
            Total: <strong>{summary.totalRisks}</strong> · Above appetite ({summary.appetite}):{' '}
            <strong data-testid={`${testIdPrefix}-above-appetite-total`}>
              {summary.aboveAppetiteCount}
            </strong>
          </p>
        </div>
      </div>

      <div
        role="region"
        aria-label={`${title} 5 by 5 grid`}
        tabIndex={0}
        className="overflow-x-auto focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
      >
        <div className="min-w-[26rem] space-y-1.5">
          <div className="grid grid-cols-[5.5rem_repeat(5,minmax(0,1fr))] items-end gap-1.5">
            <div className="px-1.5 py-1 text-xs font-semibold text-slate-700">L ↑ / I →</div>
            {IMPACT_SCALE_OPTIONS.map((opt) => (
              <div
                key={opt.value}
                className="rounded border border-slate-200 bg-white px-1.5 py-1 text-center text-xs font-semibold text-slate-900"
              >
                I{opt.value}
              </div>
            ))}
          </div>

          {summary.rowsDescending.map((row) => (
            <div
              key={row.likelihood}
              className="grid grid-cols-[5.5rem_repeat(5,minmax(0,1fr))] items-stretch gap-1.5"
            >
              <div className="flex items-center rounded border border-slate-200 bg-white px-2 py-1 text-xs font-semibold text-slate-900">
                L{row.likelihood}
              </div>
              {row.cells.map((cell) => {
                const meta = SEVERITY_BADGE_META[cell.level];
                const surface =
                  cell.count > 0
                    ? CELL_SURFACE_CLASSES[cell.level].populated
                    : CELL_SURFACE_CLASSES[cell.level].empty;
                return (
                  <div
                    key={`${cell.likelihood}-${cell.impact}`}
                    data-testid={`${testIdPrefix}-cell-${cell.likelihood}-${cell.impact}`}
                    className={`flex min-h-14 flex-col justify-between rounded-lg border p-1.5 text-xs ${surface}`}
                  >
                    <div className="flex items-center justify-between gap-1">
                      {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                      <span className="font-mono text-xs">{cell.score}</span>
                    </div>
                    <div className="flex items-baseline justify-between gap-1">
                      <span
                        data-testid={`${testIdPrefix}-count-${cell.likelihood}-${cell.impact}`}
                        className="text-base font-bold"
                      >
                        {cell.count}
                      </span>
                      {cell.aboveAppetite ? (
                        <span
                          title={`Exceeds risk appetite (${summary.appetite})`}
                          className="font-semibold"
                        >
                          !
                        </span>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
          ))}
        </div>
      </div>

      {/* Screen-reader tabular summary */}
      <table className="sr-only">
        <caption>{title} cell counts</caption>
        <thead>
          <tr>
            <th scope="col">Likelihood</th>
            <th scope="col">Impact</th>
            <th scope="col">Score</th>
            <th scope="col">Level</th>
            <th scope="col">Count</th>
          </tr>
        </thead>
        <tbody>
          {summary.rowsDescending.flatMap((row) =>
            row.cells.map((cell) => (
              <tr key={`sr-${cell.likelihood}-${cell.impact}`}>
                <td>{cell.likelihood}</td>
                <td>{cell.impact}</td>
                <td>{cell.score}</td>
                <td>{cell.level}</td>
                <td>{cell.count}</td>
              </tr>
            )),
          )}
        </tbody>
      </table>
    </div>
  );
}

export function RiskRegisterWorkspacePanel({
  auditId,
  auditStatus,
  riskAppetite,
  risks,
  assets,
  findings,
  canManageRisks,
  canAcceptRisks,
  canManageActions,
  onRisksChange,
  onActionsReplaced,
  onOpenAssets,
  onOpenNextSteps,
  onReturnToChecklist,
}: RiskRegisterWorkspacePanelProps) {
  const isEditable = isAuditChecklistEditable(auditStatus);
  const canEdit = canManageRisks && isEditable;
  const canCreateMitigationActions =
    canManageActions && auditStatus !== 'CLOSED' && auditStatus !== 'ARCHIVED';

  const [editingRiskId, setEditingRiskId] = useState<string | null>(null);
  const [title, setTitle] = useState('');
  const [selectedAssetIds, setSelectedAssetIds] = useState<readonly string[]>([]);
  const [threat, setThreat] = useState('');
  const [vulnerability, setVulnerability] = useState('');
  const [existingControls, setExistingControls] = useState('');
  const [inherentLikelihood, setInherentLikelihood] = useState<number>(4);
  const [inherentImpact, setInherentImpact] = useState<number>(4);
  const [residualLikelihood, setResidualLikelihood] = useState<number>(3);
  const [residualImpact, setResidualImpact] = useState<number>(3);
  const [treatment, setTreatment] = useState<RiskTreatment | ''>('');
  const [treatmentDetails, setTreatmentDetails] = useState('');
  const [ownerName, setOwnerName] = useState('');
  const [dueDate, setDueDate] = useState('');
  const [acceptedByExternal, setAcceptedByExternal] = useState('');
  const [status, setStatus] = useState<RiskStatus>('OPEN');
  const [selectedFindingIds, setSelectedFindingIds] = useState<readonly string[]>([]);

  const [submitting, setSubmitting] = useState(false);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [creatingActions, setCreatingActions] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);

  const inherentSummary = useMemo(
    () => summarizeRiskRegisterMatrix(risks, 'inherent', riskAppetite),
    [risks, riskAppetite],
  );
  const residualSummary = useMemo(
    () => summarizeRiskRegisterMatrix(risks, 'residual', riskAppetite),
    [risks, riskAppetite],
  );

  const untreatedAboveAppetiteCount = useMemo(
    () => risks.filter((r) => r.aboveAppetite && r.treatment === null).length,
    [risks],
  );
  const mitigatedOpenCount = useMemo(
    () => risks.filter((r) => r.treatment === 'MITIGATE' && r.status !== 'CLOSED').length,
    [risks],
  );

  const draftPreview = useMemo(() => {
    const levels = riskEntryLevels({
      inherentLikelihood,
      inherentImpact,
      residualLikelihood,
      residualImpact,
    });
    const exceeds = aboveAppetite(
      {
        residualLikelihood,
        residualImpact,
      },
      riskAppetite,
    );
    return {
      ...levels,
      aboveAppetite: exceeds,
    };
  }, [inherentLikelihood, inherentImpact, residualLikelihood, residualImpact, riskAppetite]);

  function resetForm() {
    setEditingRiskId(null);
    setTitle('');
    setSelectedAssetIds([]);
    setThreat('');
    setVulnerability('');
    setExistingControls('');
    setInherentLikelihood(4);
    setInherentImpact(4);
    setResidualLikelihood(3);
    setResidualImpact(3);
    setTreatment('');
    setTreatmentDetails('');
    setOwnerName('');
    setDueDate('');
    setAcceptedByExternal('');
    setStatus('OPEN');
    setSelectedFindingIds([]);
  }

  function startEditRisk(risk: RiskEntryResponse) {
    setEditingRiskId(risk.id);
    setTitle(risk.title);
    setSelectedAssetIds(risk.assetIds);
    setThreat(risk.threat);
    setVulnerability(risk.vulnerability);
    setExistingControls(risk.existingControls ?? '');
    setInherentLikelihood(risk.inherentLikelihood);
    setInherentImpact(risk.inherentImpact);
    setResidualLikelihood(risk.residualLikelihood);
    setResidualImpact(risk.residualImpact);
    setTreatment(risk.treatment ?? '');
    setTreatmentDetails(risk.treatmentDetails ?? '');
    setOwnerName(risk.ownerName ?? '');
    setDueDate(risk.dueDate ? risk.dueDate.slice(0, 10) : '');
    setAcceptedByExternal(risk.acceptedByExternal ?? '');
    setStatus(risk.status);
    setSelectedFindingIds(risk.findingIds);
    setErrorMessage(null);
    setNoticeMessage(null);
  }

  function toggleAssetSelection(assetId: string, checked: boolean) {
    setSelectedAssetIds((prev) =>
      checked ? [...new Set([...prev, assetId])] : prev.filter((id) => id !== assetId),
    );
  }

  function toggleFindingSelection(findingId: string, checked: boolean) {
    setSelectedFindingIds((prev) =>
      checked ? [...new Set([...prev, findingId])] : prev.filter((id) => id !== findingId),
    );
  }

  async function handleSubmitRisk(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEdit) {
      return;
    }

    const cleanTitle = title.trim();
    const cleanThreat = threat.trim();
    const cleanVulnerability = vulnerability.trim();
    if (cleanTitle.length === 0 || cleanThreat.length === 0 || cleanVulnerability.length === 0) {
      setErrorMessage('Risk title, threat, and vulnerability are required.');
      return;
    }

    const resolvedTreatment: RiskTreatment | null = treatment === '' ? null : treatment;
    const cleanExternalApprover = acceptedByExternal.trim();

    setErrorMessage(null);
    setNoticeMessage(null);
    setSubmitting(true);
    try {
      if (editingRiskId === null) {
        const created = await apiClient.audits.createRisk(auditId, {
          title: cleanTitle,
          assetIds: [...selectedAssetIds],
          threat: cleanThreat,
          vulnerability: cleanVulnerability,
          existingControls: existingControls.trim().length > 0 ? existingControls.trim() : null,
          inherentLikelihood,
          inherentImpact,
          residualLikelihood,
          residualImpact,
          treatment: resolvedTreatment,
          treatmentDetails: treatmentDetails.trim().length > 0 ? treatmentDetails.trim() : null,
          ownerName: ownerName.trim().length > 0 ? ownerName.trim() : null,
          dueDate: dueDate.trim().length > 0 ? dueDate.trim() : null,
          ...(resolvedTreatment === 'ACCEPT' && cleanExternalApprover.length > 0
            ? { acceptedByExternal: cleanExternalApprover }
            : {}),
          status,
          findingIds: [...selectedFindingIds],
        });
        onRisksChange(created.risks, created.gateRiskEntries);
        resetForm();
        setNoticeMessage(`Recorded risk ${created.risk.code} (${created.risk.title}).`);
      } else {
        const updated = await apiClient.risks.update(editingRiskId, {
          title: cleanTitle,
          assetIds: [...selectedAssetIds],
          threat: cleanThreat,
          vulnerability: cleanVulnerability,
          existingControls: existingControls.trim().length > 0 ? existingControls.trim() : null,
          inherentLikelihood,
          inherentImpact,
          residualLikelihood,
          residualImpact,
          treatment: resolvedTreatment,
          treatmentDetails: treatmentDetails.trim().length > 0 ? treatmentDetails.trim() : null,
          ownerName: ownerName.trim().length > 0 ? ownerName.trim() : null,
          dueDate: dueDate.trim().length > 0 ? dueDate.trim() : null,
          ...(resolvedTreatment === 'ACCEPT'
            ? {
                acceptedByExternal: cleanExternalApprover.length > 0 ? cleanExternalApprover : null,
              }
            : {}),
          status,
          findingIds: [...selectedFindingIds],
        });
        onRisksChange(updated.risks, updated.gateRiskEntries);
        resetForm();
        setNoticeMessage(`Updated risk ${updated.risk.code}.`);
      }
    } catch (err) {
      setErrorMessage(formatRiskApiError(err, 'Unable to save risk entry right now.'));
    } finally {
      setSubmitting(false);
    }
  }

  async function handleDeleteRisk(risk: RiskEntryResponse) {
    if (!canEdit || deletingId !== null) {
      return;
    }
    setErrorMessage(null);
    setNoticeMessage(null);
    setDeletingId(risk.id);
    try {
      const removed = await apiClient.risks.delete(risk.id);
      onRisksChange(removed.risks, removed.gateRiskEntries);
      if (editingRiskId === risk.id) {
        resetForm();
      }
      setNoticeMessage(`Deleted risk ${risk.code}.`);
    } catch (err) {
      setErrorMessage(formatRiskApiError(err, 'Unable to delete risk entry right now.'));
    } finally {
      setDeletingId(null);
    }
  }

  async function handleCreateActionsFromMitigations() {
    if (!canCreateMitigationActions || creatingActions) {
      return;
    }
    setErrorMessage(null);
    setNoticeMessage(null);
    setCreatingActions(true);
    try {
      const result = await apiClient.audits.createActionsFromRisks(auditId);
      onActionsReplaced(result.actions);
      if (result.createdCount > 0) {
        setNoticeMessage(
          `Created ${result.createdCount} remediation action${result.createdCount === 1 ? '' : 's'} from mitigated risks${result.skippedCoveredRiskCount > 0 ? ` (${result.skippedCoveredRiskCount} already covered)` : ''}.`,
        );
      } else {
        setNoticeMessage(
          result.skippedCoveredRiskCount > 0
            ? `All ${result.skippedCoveredRiskCount} mitigated risk${result.skippedCoveredRiskCount === 1 ? ' is' : 's are'} already covered in Next steps.`
            : 'No open MITIGATE risks found to convert into remediation actions.',
        );
      }
    } catch (err) {
      setErrorMessage(
        formatRiskApiError(err, 'Unable to create remediation actions from mitigated risks.'),
      );
    } finally {
      setCreatingActions(false);
    }
  }

  const inherentDraftMeta = SEVERITY_BADGE_META[draftPreview.inherentLevel];
  const residualDraftMeta = SEVERITY_BADGE_META[draftPreview.residualLevel];

  return (
    <section
      aria-label="Audit risk register"
      data-testid="workspace-risk-register-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Risk register ({risks.length})</h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Inherent and residual 5×5 risk scoring against organizational risk appetite (
            <strong>{riskAppetite} / 25</strong>), treatment planning, Lead/Owner risk acceptance,
            and one-click Next steps action generation.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canCreateMitigationActions ? (
            <button
              type="button"
              disabled={creatingActions || mitigatedOpenCount === 0}
              data-testid="create-actions-from-mitigations-btn"
              onClick={() => void handleCreateActionsFromMitigations()}
              className="min-h-7 rounded-lg border border-indigo-400 bg-indigo-50 px-3.5 py-1.5 text-xs font-semibold text-indigo-950 hover:bg-indigo-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {creatingActions
                ? 'Creating actions…'
                : `Create actions from mitigations (${mitigatedOpenCount})`}
            </button>
          ) : null}

          {onOpenAssets ? (
            <button
              type="button"
              data-testid="risk-open-assets-btn"
              onClick={onOpenAssets}
              className="min-h-7 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Assets ({assets.length})
            </button>
          ) : null}

          {onOpenNextSteps ? (
            <button
              type="button"
              data-testid="risk-open-next-steps-btn"
              onClick={onOpenNextSteps}
              className="min-h-7 rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              View Next steps →
            </button>
          ) : null}

          <button
            type="button"
            data-testid="risk-return-checklist-btn"
            onClick={onReturnToChecklist}
            className="min-h-7 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            ← Return to checklist
          </button>
        </div>
      </div>

      {/* Appetite summary banner */}
      <div
        data-testid="risk-appetite-banner"
        className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border px-4 py-3 text-xs ${
          untreatedAboveAppetiteCount > 0
            ? 'border-amber-300 bg-amber-50 text-amber-950'
            : 'border-emerald-300 bg-emerald-50 text-emerald-950'
        }`}
      >
        <div className="space-y-0.5">
          <p className="font-semibold">
            <span aria-hidden="true">{untreatedAboveAppetiteCount > 0 ? '⚠ ' : '✓ '}</span>
            Risk appetite threshold: {riskAppetite} / 25
          </p>
          <p>
            Residual risks above appetite:{' '}
            <strong data-testid="risk-above-appetite-count">
              {residualSummary.aboveAppetiteCount}
            </strong>
            {untreatedAboveAppetiteCount > 0
              ? ` (${untreatedAboveAppetiteCount} untreated — treatment is required before report publication)`
              : ' (all residual risks above appetite have a recorded treatment)'}
          </p>
        </div>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="risk-register-error"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="risk-register-notice"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      {/* Paired Inherent & Residual 5×5 Matrices */}
      <div className="grid gap-4 lg:grid-cols-2">
        <RiskMatrixCard
          title="Inherent Risk Matrix (5×5)"
          testIdPrefix="risk-inherent"
          summary={inherentSummary}
        />
        <RiskMatrixCard
          title="Residual Risk Matrix (5×5)"
          testIdPrefix="risk-residual"
          summary={residualSummary}
        />
      </div>

      {/* Add / Edit Risk Form */}
      {canEdit ? (
        <form
          data-testid="risk-entry-form"
          onSubmit={(event) => void handleSubmitRisk(event)}
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-900">
              {editingRiskId === null ? 'Add risk entry' : 'Edit risk entry'}
            </h3>
            {editingRiskId !== null ? (
              <button
                type="button"
                data-testid="risk-cancel-edit-btn"
                onClick={resetForm}
                className="min-h-7 rounded-lg border border-slate-300 bg-white px-3 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel edit
              </button>
            ) : null}
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label
                htmlFor="risk-title-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Risk title *
              </label>
              <input
                id="risk-title-input"
                data-testid="risk-title-input"
                type="text"
                required
                value={title}
                onChange={(event) => setTitle(event.target.value)}
                placeholder="e.g. Unauthorized privileged access to customer billing database"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="risk-threat-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Threat *
              </label>
              <textarea
                id="risk-threat-input"
                data-testid="risk-threat-input"
                rows={2}
                required
                value={threat}
                onChange={(event) => setThreat(event.target.value)}
                placeholder="e.g. Credential stuffing or spear-phishing targeting database admins"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="risk-vulnerability-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Vulnerability *
              </label>
              <textarea
                id="risk-vulnerability-input"
                data-testid="risk-vulnerability-input"
                rows={2}
                required
                value={vulnerability}
                onChange={(event) => setVulnerability(event.target.value)}
                placeholder="e.g. Legacy admin bastion permits password + SMS OTP without hardware MFA"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="risk-existing-controls-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Existing controls
              </label>
              <input
                id="risk-existing-controls-input"
                data-testid="risk-existing-controls-input"
                type="text"
                value={existingControls}
                onChange={(event) => setExistingControls(event.target.value)}
                placeholder="e.g. VPN network segmentation and session recording"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          {/* Inherent & Residual 5×5 Scoring */}
          <div className="grid gap-3 rounded-xl border border-slate-200 bg-white p-3.5 sm:grid-cols-2">
            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900">Inherent risk</span>
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${inherentDraftMeta.className}`}
                >
                  {inherentDraftMeta.icon ? (
                    <span aria-hidden="true">{inherentDraftMeta.icon}</span>
                  ) : null}
                  <span>
                    {inherentDraftMeta.label} ({draftPreview.inherentScore})
                  </span>
                </span>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="risk-inherent-likelihood-select"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Inherent likelihood
                  </label>
                  <select
                    id="risk-inherent-likelihood-select"
                    data-testid="risk-inherent-likelihood-select"
                    value={inherentLikelihood}
                    onChange={(event) => setInherentLikelihood(Number(event.target.value))}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {LIKELIHOOD_SCALE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="risk-inherent-impact-select"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Inherent impact
                  </label>
                  <select
                    id="risk-inherent-impact-select"
                    data-testid="risk-inherent-impact-select"
                    value={inherentImpact}
                    onChange={(event) => setInherentImpact(Number(event.target.value))}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {IMPACT_SCALE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>

            <div className="space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-900">Residual risk</span>
                <div className="flex flex-wrap items-center gap-1.5">
                  <span
                    className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${residualDraftMeta.className}`}
                  >
                    {residualDraftMeta.icon ? (
                      <span aria-hidden="true">{residualDraftMeta.icon}</span>
                    ) : null}
                    <span>
                      {residualDraftMeta.label} ({draftPreview.residualScore})
                    </span>
                  </span>
                  {draftPreview.aboveAppetite ? (
                    <span className="inline-flex items-center gap-1 rounded-full border border-amber-400 bg-amber-50 px-2.5 py-0.5 text-xs font-semibold text-amber-950">
                      <span aria-hidden="true">⚠</span>
                      <span>Above appetite</span>
                    </span>
                  ) : null}
                </div>
              </div>
              <div className="grid gap-2 sm:grid-cols-2">
                <div>
                  <label
                    htmlFor="risk-residual-likelihood-select"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Residual likelihood
                  </label>
                  <select
                    id="risk-residual-likelihood-select"
                    data-testid="risk-residual-likelihood-select"
                    value={residualLikelihood}
                    onChange={(event) => setResidualLikelihood(Number(event.target.value))}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {LIKELIHOOD_SCALE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
                <div>
                  <label
                    htmlFor="risk-residual-impact-select"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Residual impact
                  </label>
                  <select
                    id="risk-residual-impact-select"
                    data-testid="risk-residual-impact-select"
                    value={residualImpact}
                    onChange={(event) => setResidualImpact(Number(event.target.value))}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {IMPACT_SCALE_OPTIONS.map((opt) => (
                      <option key={opt.value} value={opt.value}>
                        {opt.label}
                      </option>
                    ))}
                  </select>
                </div>
              </div>
            </div>
          </div>

          {/* Treatment, Owner, Due Date, Status & Acceptance */}
          <div className="grid gap-3 sm:grid-cols-4">
            <div>
              <label
                htmlFor="risk-treatment-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Treatment
              </label>
              <select
                id="risk-treatment-select"
                data-testid="risk-treatment-select"
                value={treatment}
                onChange={(event) => setTreatment(event.target.value as RiskTreatment | '')}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                <option value="">— Untreated —</option>
                <option value="MITIGATE">Mitigate</option>
                <option value="TRANSFER">Transfer</option>
                <option value="AVOID">Avoid</option>
                <option value="ACCEPT">
                  {canAcceptRisks ? 'Accept' : 'Accept (Lead / Owner only)'}
                </option>
              </select>
            </div>

            <div>
              <label
                htmlFor="risk-owner-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Treatment owner
              </label>
              <input
                id="risk-owner-input"
                data-testid="risk-owner-input"
                type="text"
                value={ownerName}
                onChange={(event) => setOwnerName(event.target.value)}
                placeholder="e.g. IAM Engineering"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="risk-due-date-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Target due date
              </label>
              <input
                id="risk-due-date-input"
                data-testid="risk-due-date-input"
                type="date"
                value={dueDate}
                onChange={(event) => setDueDate(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="risk-status-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Status
              </label>
              <select
                id="risk-status-select"
                data-testid="risk-status-select"
                value={status}
                onChange={(event) => setStatus(event.target.value as RiskStatus)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {RiskStatusValues.map((val) => (
                  <option key={val} value={val}>
                    {RISK_STATUS_META[val].label}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="grid gap-3 sm:grid-cols-2">
            <div className={treatment === 'ACCEPT' ? '' : 'sm:col-span-2'}>
              <label
                htmlFor="risk-treatment-details-input"
                className="block text-xs font-semibold text-slate-800"
              >
                Treatment plan / justification
              </label>
              <textarea
                id="risk-treatment-details-input"
                data-testid="risk-treatment-details-input"
                rows={2}
                value={treatmentDetails}
                onChange={(event) => setTreatmentDetails(event.target.value)}
                placeholder="Describe planned mitigation controls, transfer mechanism, or risk acceptance rationale."
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            {treatment === 'ACCEPT' ? (
              <div>
                <label
                  htmlFor="risk-accepted-external-input"
                  className="block text-xs font-semibold text-slate-800"
                >
                  External risk approver (optional)
                </label>
                <input
                  id="risk-accepted-external-input"
                  data-testid="risk-accepted-external-input"
                  type="text"
                  value={acceptedByExternal}
                  onChange={(event) => setAcceptedByExternal(event.target.value)}
                  placeholder="Leave blank to record your Lead/Owner sign-off"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
                {!canAcceptRisks ? (
                  <p className="mt-1 text-xs font-medium text-amber-900">
                    Risk acceptance requires Organization Owner or Lead Auditor permission.
                  </p>
                ) : null}
              </div>
            ) : null}
          </div>

          {/* Linked Assets & Linked Findings */}
          {assets.length > 0 ? (
            <fieldset className="space-y-1.5">
              <legend className="text-xs font-semibold text-slate-800">
                Affected auditee assets ({selectedAssetIds.length} selected)
              </legend>
              <div className="flex flex-wrap gap-2">
                {assets.map((asset) => {
                  const checked = selectedAssetIds.includes(asset.id);
                  return (
                    <label
                      key={asset.id}
                      htmlFor={`risk-asset-cb-${asset.id}`}
                      className="inline-flex min-h-7 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 hover:bg-slate-50"
                    >
                      <input
                        id={`risk-asset-cb-${asset.id}`}
                        data-testid={`risk-asset-checkbox-${asset.id}`}
                        type="checkbox"
                        checked={checked}
                        onChange={(event) => toggleAssetSelection(asset.id, event.target.checked)}
                      />
                      <span>
                        {asset.name} ({asset.type})
                      </span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          ) : null}

          {findings.length > 0 ? (
            <fieldset className="space-y-1.5">
              <legend className="text-xs font-semibold text-slate-800">
                Linked audit findings ({selectedFindingIds.length} selected)
              </legend>
              <div className="flex flex-wrap gap-2">
                {findings.map((finding) => {
                  const checked = selectedFindingIds.includes(finding.id);
                  return (
                    <label
                      key={finding.id}
                      htmlFor={`risk-finding-cb-${finding.id}`}
                      className="inline-flex min-h-7 cursor-pointer items-center gap-1.5 rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900 hover:bg-slate-50"
                    >
                      <input
                        id={`risk-finding-cb-${finding.id}`}
                        data-testid={`risk-finding-checkbox-${finding.id}`}
                        type="checkbox"
                        checked={checked}
                        onChange={(event) =>
                          toggleFindingSelection(finding.id, event.target.checked)
                        }
                      />
                      <span>
                        <code>{finding.code}</code> {finding.title}
                      </span>
                    </label>
                  );
                })}
              </div>
            </fieldset>
          ) : null}

          <div className="flex justify-end">
            <button
              type="submit"
              disabled={submitting}
              data-testid="risk-submit-btn"
              className="min-h-7 rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {submitting ? 'Saving…' : editingRiskId === null ? 'Add risk entry' : 'Save risk'}
            </button>
          </div>
        </form>
      ) : null}

      {/* Risks Table */}
      {risks.length === 0 ? (
        <div
          data-testid="risk-register-empty-state"
          className="rounded-xl border border-dashed border-slate-300 bg-slate-50 px-4 py-8 text-center text-sm text-slate-700"
        >
          No risk entries recorded yet. Add risks above to populate the inherent and residual 5×5
          matrices and risk treatment plan.
        </div>
      ) : (
        <div
          role="region"
          aria-label="Audit risk register entries table"
          tabIndex={0}
          className="overflow-x-auto rounded-xl border border-slate-200 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <table
            data-testid="risk-register-table"
            className="min-w-full divide-y divide-slate-200 text-xs"
          >
            <thead className="bg-slate-50 text-left font-semibold text-slate-800">
              <tr>
                <th scope="col" className="px-3 py-2.5">
                  Code
                </th>
                <th scope="col" className="px-3 py-2.5">
                  Risk &amp; Assets
                </th>
                <th scope="col" className="px-3 py-2.5">
                  Inherent
                </th>
                <th scope="col" className="px-3 py-2.5">
                  Residual
                </th>
                <th scope="col" className="px-3 py-2.5">
                  Treatment &amp; Approval
                </th>
                <th scope="col" className="px-3 py-2.5">
                  Status
                </th>
                {canEdit ? (
                  <th scope="col" className="px-3 py-2.5 text-right">
                    Actions
                  </th>
                ) : null}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 bg-white text-slate-900">
              {risks.map((risk) => {
                const inhMeta = SEVERITY_BADGE_META[risk.inherentLevel];
                const resMeta = SEVERITY_BADGE_META[risk.residualLevel];
                const statusMeta = RISK_STATUS_META[risk.status];
                const approverName = risk.acceptedBy?.name ?? risk.acceptedByExternal;

                return (
                  <tr key={risk.id} data-testid={`risk-row-${risk.code}`}>
                    <td className="px-3 py-3 align-top font-mono font-semibold">{risk.code}</td>
                    <td className="px-3 py-3 align-top">
                      <p className="font-semibold text-slate-900">{risk.title}</p>
                      <p className="mt-0.5 text-slate-700">
                        <strong>Threat:</strong> {risk.threat} · <strong>Vulnerability:</strong>{' '}
                        {risk.vulnerability}
                      </p>
                      {risk.assets.length > 0 ? (
                        <p className="mt-0.5 text-slate-700">
                          <strong>Assets:</strong> {risk.assets.map((a) => a.name).join(', ')}
                        </p>
                      ) : null}
                    </td>
                    <td className="px-3 py-3 align-top">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${inhMeta.className}`}
                      >
                        {inhMeta.icon ? <span aria-hidden="true">{inhMeta.icon}</span> : null}
                        <span>
                          {inhMeta.label} ({risk.inherentScore})
                        </span>
                      </span>
                    </td>
                    <td className="space-y-1 px-3 py-3 align-top">
                      <div>
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${resMeta.className}`}
                        >
                          {resMeta.icon ? <span aria-hidden="true">{resMeta.icon}</span> : null}
                          <span>
                            {resMeta.label} ({risk.residualScore})
                          </span>
                        </span>
                      </div>
                      {risk.aboveAppetite ? (
                        <div>
                          <span
                            data-testid={`risk-above-appetite-badge-${risk.code}`}
                            className="inline-flex items-center gap-1 rounded-full border border-amber-400 bg-amber-50 px-2 py-0.5 font-semibold text-amber-950"
                          >
                            <span aria-hidden="true">⚠</span>
                            <span>Above appetite</span>
                          </span>
                        </div>
                      ) : null}
                    </td>
                    <td className="px-3 py-3 align-top">
                      {risk.treatment ? (
                        <div className="space-y-0.5">
                          <span className="font-semibold text-slate-900">
                            {RISK_TREATMENT_LABELS[risk.treatment]}
                          </span>
                          {risk.ownerName ? (
                            <p className="text-slate-700">Owner: {risk.ownerName}</p>
                          ) : null}
                          {risk.dueDate ? (
                            <p className="text-slate-700">Due: {risk.dueDate.slice(0, 10)}</p>
                          ) : null}
                          {risk.treatment === 'ACCEPT' && approverName ? (
                            <p
                              data-testid={`risk-approver-${risk.code}`}
                              className="text-emerald-900"
                            >
                              ✓ Accepted by {approverName}
                            </p>
                          ) : null}
                        </div>
                      ) : (
                        <span className="font-medium text-amber-900">Untreated</span>
                      )}
                    </td>
                    <td className="px-3 py-3 align-top">
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${statusMeta.className}`}
                      >
                        {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
                        <span>{statusMeta.label}</span>
                      </span>
                    </td>
                    {canEdit ? (
                      <td className="px-3 py-3 text-right align-top">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            data-testid={`risk-edit-btn-${risk.code}`}
                            onClick={() => startEditRisk(risk)}
                            className="min-h-7 rounded-md border border-slate-300 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            Edit
                          </button>
                          {risk.treatment !== 'ACCEPT' || canAcceptRisks ? (
                            <button
                              type="button"
                              disabled={deletingId === risk.id}
                              data-testid={`risk-delete-btn-${risk.code}`}
                              onClick={() => void handleDeleteRisk(risk)}
                              className="min-h-7 rounded-md border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-semibold text-rose-950 hover:bg-rose-100 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                            >
                              {deletingId === risk.id ? 'Deleting…' : 'Delete'}
                            </button>
                          ) : null}
                        </div>
                      </td>
                    ) : null}
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}
