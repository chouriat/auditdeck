'use client';

import { useEffect, useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditDetailEnvelopeResponse,
  type AuditDetailResponse,
  type AuditFindingResponse,
} from '@auditdeck/api-client';
import {
  AuditOpinionValues,
  doesProfileIncludeOpinion,
  doesProfileRequireIndependenceDeclaration,
  doesProfileUseConformityScheme,
  FindingClassificationValues,
  summarizeFindingClassifications,
  type AuditOpinion,
  type ResolvedProfile,
} from '@auditdeck/core';

import { AUDIT_OPINION_META, FINDING_CLASSIFICATION_META } from './workspace-labels';

export interface ExternalAuditOpinionWorkspacePanelProps {
  readonly audit: AuditDetailResponse;
  readonly profile: ResolvedProfile;
  readonly findings: readonly AuditFindingResponse[];
  readonly isEditableAudit: boolean;
  readonly canRecordOpinion: boolean;
  readonly canUpdateAudit: boolean;
  readonly onAuditEnvelopeUpdated: (envelope: AuditDetailEnvelopeResponse) => void;
  readonly onOpenFinding: (findingId: string) => void;
  readonly onOpenAllFindings: () => void;
  readonly onReturnToChecklist: () => void;
}

function readPartyText(
  partyDetails: Readonly<Record<string, unknown>>,
  key: string,
): string | null {
  if (!Object.hasOwn(partyDetails, key)) {
    return null;
  }
  const val = partyDetails[key];
  return typeof val === 'string' && val.trim().length > 0 ? val.trim() : null;
}

function readPartyDateRange(
  partyDetails: Readonly<Record<string, unknown>>,
  key: string,
): { readonly start: string; readonly end: string } | null {
  if (!Object.hasOwn(partyDetails, key)) {
    return null;
  }
  const raw = partyDetails[key];
  if (typeof raw !== 'object' || raw === null || Array.isArray(raw)) {
    return null;
  }
  const rec = raw as Record<string, unknown>;
  const start = typeof rec['start'] === 'string' ? rec['start'].trim() : '';
  const end = typeof rec['end'] === 'string' ? rec['end'].trim() : '';
  if (start.length === 0 || end.length === 0) {
    return null;
  }
  return { start, end };
}

function formatEnumLabel(value: string): string {
  return value
    .split('_')
    .map((part) => (part.length > 0 ? part[0]! + part.slice(1).toLowerCase() : ''))
    .join(' ');
}

function formatOpinionTimestamp(iso: string | undefined): string | null {
  if (!iso) {
    return null;
  }
  const parsed = new Date(iso);
  if (Number.isNaN(parsed.getTime())) {
    return iso;
  }
  return parsed.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

export function ExternalAuditOpinionWorkspacePanel({
  audit,
  profile,
  findings,
  isEditableAudit,
  canRecordOpinion,
  canUpdateAudit,
  onAuditEnvelopeUpdated,
  onOpenFinding,
  onOpenAllFindings,
  onReturnToChecklist,
}: ExternalAuditOpinionWorkspacePanelProps) {
  const requiresIndependence = doesProfileRequireIndependenceDeclaration(profile);
  const includesOpinion = doesProfileIncludeOpinion(profile);
  const usesConformityScheme = doesProfileUseConformityScheme(profile);

  const currentIndependenceDeclaration =
    readPartyText(audit.partyDetails, 'independenceDeclaration') ?? '';
  const assessorFirm = readPartyText(audit.partyDetails, 'assessorFirm');
  const accreditation = readPartyText(audit.partyDetails, 'accreditation');
  const engagementType = readPartyText(audit.partyDetails, 'engagementType');
  const samplingMethod = readPartyText(audit.partyDetails, 'samplingMethod');
  const periodUnderReview = readPartyDateRange(audit.partyDetails, 'periodUnderReview');

  // Independence declaration form state
  const [independenceDraft, setIndependenceDraft] = useState(currentIndependenceDeclaration);
  const [savingIndependence, setSavingIndependence] = useState(false);
  const [independenceError, setIndependenceError] = useState<string | null>(null);
  const [independenceNotice, setIndependenceNotice] = useState<string | null>(null);

  useEffect(() => {
    setIndependenceDraft(currentIndependenceDeclaration);
  }, [currentIndependenceDeclaration]);

  // Formal opinion form state
  const [opinionValue, setOpinionValue] = useState<AuditOpinion | ''>(
    () => audit.opinion?.value ?? '',
  );
  const [opinionStatement, setOpinionStatement] = useState<string>(
    () => audit.opinion?.statement ?? '',
  );
  const [savingOpinion, setSavingOpinion] = useState(false);
  const [opinionError, setOpinionError] = useState<string | null>(null);
  const [opinionNotice, setOpinionNotice] = useState<string | null>(null);

  useEffect(() => {
    setOpinionValue(audit.opinion?.value ?? '');
    setOpinionStatement(audit.opinion?.statement ?? '');
  }, [audit.opinion?.value, audit.opinion?.statement]);

  const permittedOpinionValues = useMemo<readonly AuditOpinion[]>(() => {
    const schemeOpinions = profile.findingSchemeDef.opinions;
    return schemeOpinions && schemeOpinions.length > 0 ? schemeOpinions : AuditOpinionValues;
  }, [profile.findingSchemeDef.opinions]);

  const classificationSummary = useMemo(
    () => summarizeFindingClassifications(findings),
    [findings],
  );

  const unclassifiedFindings = useMemo(
    () => findings.filter((f) => f.status !== 'FALSE_POSITIVE' && f.classification === null),
    [findings],
  );

  const canEditIndependence = canUpdateAudit && isEditableAudit;
  const canEditOpinion = canRecordOpinion && isEditableAudit;
  const hasRecordedIndependence = currentIndependenceDeclaration.length > 0;

  async function handleSaveIndependence(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditIndependence) {
      return;
    }

    const cleanDeclaration = independenceDraft.trim();
    if (cleanDeclaration.length === 0) {
      setIndependenceError('Independence and conflict-of-interest declaration is required.');
      return;
    }

    setIndependenceError(null);
    setIndependenceNotice(null);
    setSavingIndependence(true);
    try {
      const updatedEnvelope = await apiClient.audits.update(audit.id, {
        partyDetails: {
          independenceDeclaration: cleanDeclaration,
        },
      });
      onAuditEnvelopeUpdated(updatedEnvelope);
      setIndependenceNotice('Saved independence declaration.');
    } catch (err) {
      setIndependenceError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to save independence declaration right now.',
      );
    } finally {
      setSavingIndependence(false);
    }
  }

  async function handleSaveOpinion(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditOpinion) {
      return;
    }

    const cleanStatement = opinionStatement.trim();
    if (opinionValue === '') {
      setOpinionError('Select an audit opinion value before saving.');
      return;
    }
    if (cleanStatement.length === 0) {
      setOpinionError('Provide an opinion statement summarizing the basis for the opinion.');
      return;
    }

    setOpinionError(null);
    setOpinionNotice(null);
    setSavingOpinion(true);
    try {
      const updatedEnvelope = await apiClient.audits.recordOpinion(audit.id, {
        value: opinionValue,
        statement: cleanStatement,
      });
      onAuditEnvelopeUpdated(updatedEnvelope);
      setOpinionNotice(
        `Recorded audit opinion: ${AUDIT_OPINION_META[opinionValue].label} (${opinionValue}).`,
      );
    } catch (err) {
      setOpinionError(
        err instanceof ApiClientError ? err.message : 'Unable to save audit opinion right now.',
      );
    } finally {
      setSavingOpinion(false);
    }
  }

  return (
    <section
      aria-label="External audit opinion and attestation"
      data-testid="workspace-opinion-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">
            Opinion &amp; assessor attestation
          </h2>
          <p className="mt-0.5 text-xs text-slate-700">
            External engagement independence declaration (required before leaving DRAFT), conformity
            classification readiness, and formal assessor opinion.
          </p>
        </div>

        <button
          type="button"
          data-testid="opinion-return-checklist-btn"
          onClick={onReturnToChecklist}
          className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          ← Return to checklist
        </button>
      </div>

      {/* 1. ASSESSOR ATTESTATION & INDEPENDENCE DECLARATION (DRAFT -> IN_PROGRESS gate) */}
      {requiresIndependence || assessorFirm || periodUnderReview ? (
        <div
          data-testid="assessor-attestation-section"
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                1. Assessor statement &amp; independence declaration
              </h3>
              <p className="mt-0.5 text-xs text-slate-700">
                Required before moving the audit from DRAFT to IN_PROGRESS and rendered on the
                report cover and assessor statement section.
              </p>
            </div>

            {requiresIndependence ? (
              <span
                data-testid="independence-declaration-status"
                className={`inline-flex items-center gap-1 rounded-full border px-3 py-0.5 text-xs font-semibold ${
                  hasRecordedIndependence
                    ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                    : 'border-amber-300 bg-amber-50 text-amber-950'
                }`}
              >
                <span aria-hidden="true">{hasRecordedIndependence ? '✓' : '⚠'}</span>
                <span>
                  {hasRecordedIndependence
                    ? 'Independence recorded'
                    : 'Required before leaving DRAFT'}
                </span>
              </span>
            ) : null}
          </div>

          <dl className="grid gap-3 rounded-lg border border-slate-200 bg-white p-3.5 text-xs sm:grid-cols-2 lg:grid-cols-4">
            <div>
              <dt className="font-semibold text-slate-700">Assessing firm</dt>
              <dd className="mt-0.5 font-medium text-slate-900">{assessorFirm ?? '—'}</dd>
            </div>
            <div>
              <dt className="font-semibold text-slate-700">Accreditation</dt>
              <dd className="mt-0.5 font-medium text-slate-900">
                {accreditation ? `${formatEnumLabel(accreditation)} (${accreditation})` : '—'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-slate-700">Engagement type</dt>
              <dd className="mt-0.5 font-medium text-slate-900">
                {engagementType ? `${formatEnumLabel(engagementType)} (${engagementType})` : '—'}
              </dd>
            </div>
            <div>
              <dt className="font-semibold text-slate-700">Period under review</dt>
              <dd
                data-testid="attestation-period-under-review"
                className="mt-0.5 font-mono font-medium text-slate-900"
              >
                {periodUnderReview ? `${periodUnderReview.start} → ${periodUnderReview.end}` : '—'}
              </dd>
            </div>
            {samplingMethod ? (
              <div className="sm:col-span-2 lg:col-span-4">
                <dt className="font-semibold text-slate-700">Sampling method</dt>
                <dd className="mt-0.5 text-slate-900">{samplingMethod}</dd>
              </div>
            ) : null}
          </dl>

          {requiresIndependence ? (
            canEditIndependence ? (
              <form
                data-testid="independence-declaration-form"
                onSubmit={(event) => void handleSaveIndependence(event)}
                className="space-y-3"
              >
                {independenceError ? (
                  <p
                    role="alert"
                    data-testid="independence-declaration-error"
                    className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
                  >
                    {independenceError}
                  </p>
                ) : null}

                {independenceNotice ? (
                  <p
                    role="status"
                    data-testid="independence-declaration-notice"
                    className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-950"
                  >
                    {independenceNotice}
                  </p>
                ) : null}

                <div>
                  <label
                    htmlFor="workspace-independence-declaration-input"
                    className="block text-xs font-semibold text-slate-800"
                  >
                    Independence and conflict-of-interest declaration *
                  </label>
                  <textarea
                    id="workspace-independence-declaration-input"
                    rows={3}
                    required
                    disabled={savingIndependence}
                    value={independenceDraft}
                    data-testid="workspace-independence-declaration-input"
                    onChange={(event) => {
                      setIndependenceDraft(event.target.value);
                      if (independenceError) {
                        setIndependenceError(null);
                      }
                    }}
                    placeholder="Confirm the assessing firm and engagement team have no financial, operational, or advisory conflicts with the auditee…"
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={savingIndependence}
                    data-testid="save-independence-declaration-btn"
                    className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {savingIndependence ? 'Saving…' : 'Save independence declaration'}
                  </button>
                </div>
              </form>
            ) : (
              <div className="rounded-lg border border-slate-200 bg-white p-3.5 text-xs">
                <p className="font-semibold text-slate-800">
                  Independence and conflict-of-interest declaration
                </p>
                <p
                  data-testid="independence-declaration-readonly"
                  className="mt-1 whitespace-pre-wrap text-slate-900"
                >
                  {hasRecordedIndependence
                    ? currentIndependenceDeclaration
                    : 'Not yet recorded — Lead Auditor or Organization Owner must record the independence declaration before starting the audit.'}
                </p>
              </div>
            )
          ) : null}
        </div>
      ) : null}

      {/* 2. CONFORMITY CLASSIFICATION READINESS (all_findings_classified gate) */}
      {usesConformityScheme ? (
        <div
          data-testid="conformity-classification-readiness-section"
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                2. Finding conformity classifications
              </h3>
              <p className="mt-0.5 text-xs text-slate-700">
                Every reportable (non-false-positive) finding must carry a conformity classification
                before publishing.
              </p>
            </div>

            {classificationSummary.unclassifiedCount === 0 ? (
              <span
                data-testid="all-findings-classified-badge"
                className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-3 py-0.5 text-xs font-semibold text-emerald-950"
              >
                <span aria-hidden="true">✓</span>
                <span>
                  All reportable findings classified ({classificationSummary.classifiedCount}/
                  {classificationSummary.reportableCount})
                </span>
              </span>
            ) : (
              <span
                data-testid="unclassified-findings-badge"
                className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-3 py-0.5 text-xs font-semibold text-amber-950"
              >
                <span aria-hidden="true">⚠</span>
                <span>
                  {classificationSummary.unclassifiedCount} unclassified{' '}
                  {classificationSummary.unclassifiedCount === 1 ? 'finding' : 'findings'}
                </span>
              </span>
            )}
          </div>

          <div className="grid gap-2.5 sm:grid-cols-2 lg:grid-cols-4">
            {FindingClassificationValues.map((clsKey) => {
              const meta = FINDING_CLASSIFICATION_META[clsKey];
              const count = classificationSummary.countsByClassification[clsKey];
              return (
                <div
                  key={clsKey}
                  data-testid={`conformity-count-card-${clsKey}`}
                  className="rounded-lg border border-slate-200 bg-white p-3 text-xs"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span
                      className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${meta.className}`}
                    >
                      {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                      <span>{meta.label}</span>
                    </span>
                    <span className="text-base font-bold text-slate-900">{count}</span>
                  </div>
                </div>
              );
            })}
          </div>

          {unclassifiedFindings.length > 0 ? (
            <div
              data-testid="unclassified-findings-callout"
              className="space-y-2 rounded-lg border border-amber-300 bg-amber-50 p-3 text-xs text-amber-950"
            >
              <p className="font-semibold">
                <span aria-hidden="true">⚠ </span>
                Classify the following findings to clear the publish gate:
              </p>
              <ul className="flex flex-wrap gap-2">
                {unclassifiedFindings.map((finding) => (
                  <li key={finding.id}>
                    <button
                      type="button"
                      data-testid={`opinion-classify-finding-${finding.code}`}
                      onClick={() => onOpenFinding(finding.id)}
                      className="inline-flex items-center gap-1.5 rounded-lg border border-amber-400 bg-white px-2.5 py-1 font-semibold text-amber-950 hover:bg-amber-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      <code className="font-mono">{finding.code}</code>
                      <span className="max-w-52 truncate">{finding.title}</span>
                      <span aria-hidden="true">→</span>
                    </button>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <div className="flex justify-end">
              <button
                type="button"
                onClick={onOpenAllFindings}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Open findings ({findings.length}) →
              </button>
            </div>
          )}
        </div>
      ) : null}

      {/* 3. FORMAL EXTERNAL AUDIT OPINION (opinion_recorded gate, Lead/Owner only) */}
      {includesOpinion ? (
        <div
          data-testid="formal-opinion-section"
          className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-900">
                3. Formal external audit opinion
              </h3>
              <p className="mt-0.5 text-xs text-slate-700">
                Before publishing, the Lead Auditor or Organization Owner records the engagement
                opinion and opinion statement.
              </p>
            </div>

            {audit.opinion ? (
              <span
                data-testid="audit-opinion-status"
                className={`inline-flex items-center gap-1 rounded-full border px-3 py-0.5 text-xs font-semibold ${AUDIT_OPINION_META[audit.opinion.value].className}`}
              >
                {AUDIT_OPINION_META[audit.opinion.value].icon ? (
                  <span aria-hidden="true">{AUDIT_OPINION_META[audit.opinion.value].icon}</span>
                ) : null}
                <span>
                  {AUDIT_OPINION_META[audit.opinion.value].label} ({audit.opinion.value})
                </span>
              </span>
            ) : (
              <span
                data-testid="audit-opinion-status"
                className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-3 py-0.5 text-xs font-semibold text-amber-950"
              >
                <span aria-hidden="true">⚠</span>
                <span>Opinion pending — required before publishing</span>
              </span>
            )}
          </div>

          {audit.opinion ? (
            <div
              data-testid="opinion-recorded-summary"
              className="space-y-2 rounded-lg border border-slate-200 bg-white p-3.5 text-xs"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span
                  className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${AUDIT_OPINION_META[audit.opinion.value].className}`}
                >
                  {AUDIT_OPINION_META[audit.opinion.value].icon ? (
                    <span aria-hidden="true">{AUDIT_OPINION_META[audit.opinion.value].icon}</span>
                  ) : null}
                  <span>
                    {AUDIT_OPINION_META[audit.opinion.value].label} ({audit.opinion.value})
                  </span>
                </span>
                <span className="text-slate-700">
                  Recorded by{' '}
                  <strong className="text-slate-900">
                    {audit.opinionDecidedBy?.name ?? audit.lead.name}
                  </strong>
                  {audit.opinion.decidedAt
                    ? ` · ${formatOpinionTimestamp(audit.opinion.decidedAt)}`
                    : ''}
                </span>
              </div>
              <p className="whitespace-pre-wrap text-slate-900">{audit.opinion.statement}</p>
            </div>
          ) : null}

          {canEditOpinion ? (
            <form
              data-testid="audit-opinion-form"
              onSubmit={(event) => void handleSaveOpinion(event)}
              className="space-y-3 rounded-lg border border-slate-200 bg-white p-4"
            >
              {opinionError ? (
                <p
                  role="alert"
                  data-testid="audit-opinion-error"
                  className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
                >
                  {opinionError}
                </p>
              ) : null}

              {opinionNotice ? (
                <p
                  role="status"
                  data-testid="audit-opinion-notice"
                  className="rounded-lg border border-emerald-300 bg-emerald-50 px-3 py-1.5 text-xs font-medium text-emerald-950"
                >
                  {opinionNotice}
                </p>
              ) : null}

              <div>
                <label
                  htmlFor="audit-opinion-value-select"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Audit opinion *
                </label>
                <select
                  id="audit-opinion-value-select"
                  required
                  disabled={savingOpinion}
                  value={opinionValue}
                  data-testid="audit-opinion-value-select"
                  onChange={(event) => {
                    setOpinionValue(event.target.value as AuditOpinion | '');
                    if (opinionError) {
                      setOpinionError(null);
                    }
                  }}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <option value="">Select formal opinion…</option>
                  {permittedOpinionValues.map((val) => {
                    const meta = AUDIT_OPINION_META[val];
                    return (
                      <option key={val} value={val}>
                        {meta.label} ({val}) — {meta.summary}
                      </option>
                    );
                  })}
                </select>
              </div>

              <div>
                <label
                  htmlFor="audit-opinion-statement-input"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Opinion statement *
                </label>
                <textarea
                  id="audit-opinion-statement-input"
                  rows={4}
                  required
                  disabled={savingOpinion}
                  value={opinionStatement}
                  data-testid="audit-opinion-statement-input"
                  onChange={(event) => {
                    setOpinionStatement(event.target.value);
                    if (opinionError) {
                      setOpinionError(null);
                    }
                  }}
                  placeholder="State the scope, standards/criteria assessed, basis for the opinion, and any exceptions or qualifications…"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div className="flex justify-end">
                <button
                  type="submit"
                  disabled={savingOpinion}
                  data-testid="save-audit-opinion-btn"
                  className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {savingOpinion
                    ? 'Saving…'
                    : audit.opinion
                      ? 'Update audit opinion'
                      : 'Save audit opinion'}
                </button>
              </div>
            </form>
          ) : !canRecordOpinion ? (
            <p
              data-testid="audit-opinion-readonly-note"
              className="rounded-lg border border-slate-200 bg-white px-3.5 py-2.5 text-xs text-slate-700"
            >
              Only the Lead Auditor or Organization Owner can record or update the formal external
              audit opinion.
            </p>
          ) : null}
        </div>
      ) : null}
    </section>
  );
}
