'use client';

import Link from 'next/link';
import { useEffect, useMemo, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditCommentResponse,
  type AuditDetailResponse,
  type AuditEvidenceResponse,
  type AuditFindingResponse,
  type AuditItemResponse,
} from '@auditdeck/api-client';
import {
  ALLOWED_FINDING_TRANSITIONS,
  can,
  canTransitionFinding,
  cvss4Severity,
  CweIdRegex,
  doesFindingRequireCvssForProfile,
  doesFindingRequireReproStepsForProfile,
  doesProfileSupportAuditResponders,
  doesProfileUseConformityScheme,
  EVIDENCE_FILE_INPUT_ACCEPT,
  filterFindingsByMatrixCell,
  FindingClassificationValues,
  FindingStatusValues,
  formatEvidenceByteSize,
  isFindingSharedWithAuditee,
  MAX_EVIDENCE_SIZE_BYTES,
  MAX_LONG_TEXT_LENGTH,
  parseCvss4Vector,
  RETEST_OUTCOME_LABELS,
  riskLevel,
  riskScore,
  RiskLevelValues,
  SCANNER_LABELS,
  scoreCvss4,
  type DraftFindingPrefill,
  type FindingClassification,
  type FindingLocation,
  type FindingStatus,
  type ResolvedProfile,
  type RiskLevel,
  type RiskMatrixCellSelection,
  type Role,
  type ScannerName,
} from '@auditdeck/core';

import { SEVERITY_BADGE_META } from '../../templates/template-labels';
import { CVSS4_SEVERITY_META, Cvss4CalculatorSection } from './Cvss4CalculatorSection';
import {
  FindingProofSection,
  toEditableFindingLocations,
  type EditableFindingLocation,
} from './FindingProofSection';
import {
  FINDING_CLASSIFICATION_META,
  FINDING_STATUS_META,
  IMPACT_SCALE_OPTIONS,
  LIKELIHOOD_SCALE_OPTIONS,
} from './workspace-labels';

export interface FindingsWorkspacePanelProps {
  readonly audit: AuditDetailResponse;
  readonly profile?:
    | (Pick<ResolvedProfile, 'findingScheme' | 'findingSchemeDef'> &
        Partial<Pick<ResolvedProfile, 'modules' | 'publishGates'>>)
    | undefined;
  readonly items: readonly AuditItemResponse[];
  readonly findings: readonly AuditFindingResponse[];
  readonly comments: readonly AuditCommentResponse[];
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly actorRole: Role;
  readonly isEditableAudit: boolean;
  readonly canCreateFindings: boolean;
  readonly canUpdateFindings: boolean;
  readonly canDeleteFindings: boolean;
  readonly canVerifyFindings: boolean;
  readonly canManageEvidence: boolean;
  readonly pendingDraft: {
    readonly prefill: DraftFindingPrefill;
    readonly sourceItemKey: string;
  } | null;
  readonly focusedFindingId: string | null;
  readonly matrixCellFilter?: RiskMatrixCellSelection | null;
  /** Only findings that this scanner reported. */
  readonly scannerFilter?: ScannerName | null;
  readonly onClearScannerFilter?: () => void;
  readonly onConsumePendingDraft: () => void;
  readonly onConsumeFocusedFinding: () => void;
  readonly onClearMatrixCellFilter?: () => void;
  readonly onBackToRiskMatrix?: () => void;
  readonly onFindingCreated: (created: AuditFindingResponse) => void;
  readonly onFindingUpdated: (
    updated: AuditFindingResponse,
    previousLinkedItemIds: readonly string[],
  ) => void;
  readonly onFindingDeleted: (deletedId: string, previousLinkedItemIds: readonly string[]) => void;
  readonly onFindingVerified: (
    verified: AuditFindingResponse,
    createdComment: AuditCommentResponse | null,
  ) => void;
  readonly onEvidenceCreated: (created: AuditEvidenceResponse) => void;
  readonly onEvidenceUpdated: (updated: AuditEvidenceResponse) => void;
  readonly onEvidenceDownloaded: () => void;
  readonly onReturnToChecklist: () => void;
}

type EditorMode = 'create' | 'edit';

async function computeBrowserSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

export function FindingsWorkspacePanel({
  audit,
  profile,
  items,
  findings,
  comments,
  evidenceList,
  actorRole,
  isEditableAudit,
  canCreateFindings,
  canUpdateFindings,
  canDeleteFindings,
  canVerifyFindings,
  canManageEvidence,
  pendingDraft,
  focusedFindingId,
  matrixCellFilter = null,
  scannerFilter = null,
  onClearScannerFilter,
  onConsumePendingDraft,
  onConsumeFocusedFinding,
  onClearMatrixCellFilter,
  onBackToRiskMatrix,
  onFindingCreated,
  onFindingUpdated,
  onFindingDeleted,
  onFindingVerified,
  onEvidenceCreated,
  onEvidenceUpdated,
  onEvidenceDownloaded,
  onReturnToChecklist,
}: FindingsWorkspacePanelProps) {
  const areaOptions = useMemo(() => {
    const seen = new Set<string>();
    const list: Array<{ readonly key: string; readonly label: string }> = [];
    for (const tpl of audit.templates) {
      for (const area of tpl.content.areas) {
        if (!seen.has(area.key)) {
          seen.add(area.key);
          list.push({
            key: area.key,
            label: `${area.key} — ${area.title}`,
          });
        }
      }
    }
    return list;
  }, [audit.templates]);

  const defaultAreaKey = areaOptions[0]?.key ?? items[0]?.areaKey ?? '';
  const initialFinding =
    pendingDraft !== null
      ? null
      : focusedFindingId
        ? (findings.find((f) => f.id === focusedFindingId) ?? findings[0] ?? null)
        : (findings.find((f) => scannerFilter === null || f.scanner === scannerFilter) ??
          findings[0] ??
          null);

  const [riskFilter, setRiskFilter] = useState<'ALL' | RiskLevel>('ALL');
  const [editorMode, setEditorMode] = useState<EditorMode>(() =>
    pendingDraft !== null || initialFinding === null ? 'create' : 'edit',
  );
  const [selectedFindingId, setSelectedFindingId] = useState<string | null>(
    () => initialFinding?.id ?? findings[0]?.id ?? null,
  );
  const [prefillSourceItemKey, setPrefillSourceItemKey] = useState<string | null>(
    () => pendingDraft?.sourceItemKey ?? null,
  );

  // Form fields
  const [title, setTitle] = useState(
    () => pendingDraft?.prefill.title ?? initialFinding?.title ?? '',
  );
  const [areaKey, setAreaKey] = useState(
    () => pendingDraft?.prefill.areaKey ?? initialFinding?.areaKey ?? defaultAreaKey,
  );
  const [affectedAsset, setAffectedAsset] = useState(() => initialFinding?.affectedAsset ?? '');
  const [likelihood, setLikelihood] = useState<number>(
    () => pendingDraft?.prefill.likelihood ?? initialFinding?.likelihood ?? 3,
  );
  const [impact, setImpact] = useState<number>(
    () => pendingDraft?.prefill.impact ?? initialFinding?.impact ?? 3,
  );
  const [status, setStatus] = useState<FindingStatus>(() => initialFinding?.status ?? 'OPEN');
  const [description, setDescription] = useState(
    () => pendingDraft?.prefill.description ?? initialFinding?.description ?? '',
  );
  const [stepsToReproduce, setStepsToReproduce] = useState(
    () => initialFinding?.stepsToReproduce ?? '',
  );
  const [remediation, setRemediation] = useState(
    () => pendingDraft?.prefill.remediation ?? initialFinding?.remediation ?? '',
  );
  const [cvssVector, setCvssVector] = useState(() => initialFinding?.cvssVector ?? '');
  const [partialCvssCount, setPartialCvssCount] = useState(0);
  const [cweId, setCweId] = useState(() => initialFinding?.cweId ?? '');
  const [locations, setLocations] = useState<readonly EditableFindingLocation[]>(() =>
    toEditableFindingLocations(initialFinding?.affectedLocations),
  );
  const [proofRequest, setProofRequest] = useState(() => initialFinding?.proofRequest ?? '');
  const [proofResponse, setProofResponse] = useState(() => initialFinding?.proofResponse ?? '');
  const [classification, setClassification] = useState<FindingClassification | ''>(
    () => initialFinding?.classification ?? '',
  );
  const [referencesText, setReferencesText] = useState(() =>
    pendingDraft
      ? pendingDraft.prefill.references.join('\n')
      : (initialFinding?.references.join('\n') ?? ''),
  );
  const [linkedItemIds, setLinkedItemIds] = useState<readonly string[]>(() =>
    pendingDraft
      ? [...pendingDraft.prefill.linkedItemIds]
      : initialFinding
        ? [...initialFinding.linkedItemIds]
        : [],
  );
  const [internalOnly, setInternalOnly] = useState(() => initialFinding?.internalOnly ?? false);
  const [sharedWithAuditee, setSharedWithAuditee] = useState(
    () => (initialFinding?.sharedWithAuditee ?? false) && !(initialFinding?.internalOnly ?? false),
  );
  const [togglingShareFinding, setTogglingShareFinding] = useState(false);

  const [savingFinding, setSavingFinding] = useState(false);
  const [deletingFinding, setDeletingFinding] = useState(false);
  const [confirmingDelete, setConfirmingDelete] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);
  const [formNotice, setFormNotice] = useState<string | null>(null);

  // Manual verification state (FR-43 / PLAN 5.2)
  const [verificationNote, setVerificationNote] = useState('');
  const [verifyingFinding, setVerifyingFinding] = useState(false);
  const [verificationError, setVerificationError] = useState<string | null>(null);

  // Finding evidence upload, toggle & download state
  const [uploadInternalOnly, setUploadInternalOnly] = useState(false);
  const [uploadingEvidence, setUploadingEvidence] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);
  const [togglingEvidenceId, setTogglingEvidenceId] = useState<string | null>(null);
  const [downloadingEvidenceId, setDownloadingEvidenceId] = useState<string | null>(null);
  const evidenceInputRef = useRef<HTMLInputElement | null>(null);

  const isConformityScheme = useMemo(
    () => (profile ? doesProfileUseConformityScheme(profile) : false),
    [profile],
  );

  const supportsAuditeeSharing = useMemo(
    () =>
      Boolean(profile?.modules && doesProfileSupportAuditResponders({ modules: profile.modules })),
    [profile],
  );

  const canShareFindingsWithAuditee = useMemo(
    () => can(actorRole, 'finding.shareWithAuditee'),
    [actorRole],
  );

  const classificationOptions = useMemo(() => {
    const profileClassifications = profile?.findingSchemeDef.classifications;
    if (profileClassifications && profileClassifications.length > 0) {
      return profileClassifications.map((c) => ({
        key: c.key,
        label: c.label,
        help: c.help,
      }));
    }
    return FindingClassificationValues.map((key) => ({
      key,
      label: FINDING_CLASSIFICATION_META[key].label,
      help: FINDING_CLASSIFICATION_META[key].help,
    }));
  }, [profile]);

  const selectedFinding = useMemo(
    () => (selectedFindingId ? (findings.find((f) => f.id === selectedFindingId) ?? null) : null),
    [findings, selectedFindingId],
  );

  function loadFindingIntoForm(finding: AuditFindingResponse) {
    setTitle(finding.title);
    setAreaKey(finding.areaKey);
    setAffectedAsset(finding.affectedAsset ?? '');
    setLikelihood(finding.likelihood);
    setImpact(finding.impact);
    setStatus(finding.status);
    setDescription(finding.description);
    setStepsToReproduce(finding.stepsToReproduce ?? '');
    setRemediation(finding.remediation ?? '');
    setCvssVector(finding.cvssVector ?? '');
    setPartialCvssCount(0);
    setCweId(finding.cweId ?? '');
    setLocations(toEditableFindingLocations(finding.affectedLocations));
    setProofRequest(finding.proofRequest ?? '');
    setProofResponse(finding.proofResponse ?? '');
    setClassification(finding.classification ?? '');
    setReferencesText(finding.references.join('\n'));
    setLinkedItemIds([...finding.linkedItemIds]);
    setInternalOnly(finding.internalOnly);
    setSharedWithAuditee(finding.sharedWithAuditee && !finding.internalOnly);
    setConfirmingDelete(false);
    setFormError(null);
    setEvidenceError(null);
    setVerificationNote('');
    setVerificationError(null);
  }

  function openBlankCreateForm() {
    onClearMatrixCellFilter?.();
    setEditorMode('create');
    setPrefillSourceItemKey(null);
    setTitle('');
    setAreaKey(defaultAreaKey);
    setAffectedAsset('');
    setLikelihood(3);
    setImpact(3);
    setStatus('OPEN');
    setDescription('');
    setStepsToReproduce('');
    setRemediation('');
    setCvssVector('');
    setPartialCvssCount(0);
    setCweId('');
    setLocations([]);
    setProofRequest('');
    setProofResponse('');
    setClassification('');
    setReferencesText('');
    setLinkedItemIds([]);
    setInternalOnly(false);
    setSharedWithAuditee(false);
    setConfirmingDelete(false);
    setFormError(null);
    setFormNotice(null);
    setEvidenceError(null);
    setVerificationNote('');
    setVerificationError(null);
  }

  // Apply incoming prefill from failed checklist item (FR-34 / PLAN 5.1)
  useEffect(() => {
    if (!pendingDraft) {
      return;
    }
    const { prefill, sourceItemKey } = pendingDraft;
    setEditorMode('create');
    setPrefillSourceItemKey(sourceItemKey);
    setTitle(prefill.title);
    setAreaKey(prefill.areaKey);
    setAffectedAsset('');
    setLikelihood(prefill.likelihood);
    setImpact(prefill.impact);
    setStatus('OPEN');
    setDescription(prefill.description);
    setStepsToReproduce('');
    setRemediation(prefill.remediation);
    setCvssVector('');
    setPartialCvssCount(0);
    setCweId('');
    setLocations([]);
    setProofRequest('');
    setProofResponse('');
    setClassification('');
    setReferencesText(prefill.references.join('\n'));
    setLinkedItemIds([...prefill.linkedItemIds]);
    setInternalOnly(false);
    setSharedWithAuditee(false);
    setConfirmingDelete(false);
    setFormError(null);
    setFormNotice(null);
    setEvidenceError(null);
    setVerificationNote('');
    setVerificationError(null);
    onConsumePendingDraft();
  }, [pendingDraft, onConsumePendingDraft]);

  // Apply incoming focused finding selection from checklist item drawer
  useEffect(() => {
    if (!focusedFindingId) {
      return;
    }
    const match = findings.find((f) => f.id === focusedFindingId);
    if (match) {
      setSelectedFindingId(match.id);
      setEditorMode('edit');
      setPrefillSourceItemKey(null);
      loadFindingIntoForm(match);
    }
    onConsumeFocusedFinding();
  }, [focusedFindingId, findings, onConsumeFocusedFinding]);

  // Apply incoming Risk Matrix cell drill-down filter (FR-42 / PLAN 5.3)
  useEffect(() => {
    if (!matrixCellFilter) {
      return;
    }
    setRiskFilter('ALL');
    const cellMatches = filterFindingsByMatrixCell(findings, matrixCellFilter, {
      openOnly: true,
    });
    const firstMatch = cellMatches[0];
    if (firstMatch) {
      setSelectedFindingId(firstMatch.id);
      setEditorMode('edit');
      setPrefillSourceItemKey(null);
      loadFindingIntoForm(firstMatch);
    }
  }, [matrixCellFilter, findings]);

  const cellFilteredBaseFindings = useMemo(
    () =>
      matrixCellFilter
        ? filterFindingsByMatrixCell(findings, matrixCellFilter, { openOnly: true })
        : scannerFilter
          ? findings.filter((f) => f.scanner === scannerFilter)
          : findings,
    [findings, matrixCellFilter, scannerFilter],
  );

  const filteredFindings = useMemo(
    () =>
      riskFilter === 'ALL'
        ? cellFilteredBaseFindings
        : cellFilteredBaseFindings.filter((f) => f.riskLevel === riskFilter),
    [cellFilteredBaseFindings, riskFilter],
  );

  const activeCellBannerMeta = useMemo(() => {
    if (!matrixCellFilter) {
      return null;
    }
    const cellScore = riskScore(matrixCellFilter.likelihood, matrixCellFilter.impact);
    const cellLevel = riskLevel(cellScore);
    return {
      likelihood: matrixCellFilter.likelihood,
      impact: matrixCellFilter.impact,
      score: cellScore,
      level: cellLevel,
      badge: SEVERITY_BADGE_META[cellLevel],
    };
  }, [matrixCellFilter]);

  // Live risk computation via @auditdeck/core (`riskScore` & `riskLevel`)
  const liveScore = useMemo(() => riskScore(likelihood, impact), [likelihood, impact]);
  const liveRiskLevel = useMemo(() => riskLevel(liveScore), [liveScore]);
  const liveRiskBadgeMeta = SEVERITY_BADGE_META[liveRiskLevel];

  const effectiveFormStatus: FindingStatus = editorMode === 'edit' ? status : 'OPEN';

  const requiresCvssForCurrentFinding = useMemo(
    () =>
      Boolean(
        profile?.publishGates &&
        doesFindingRequireCvssForProfile(
          { publishGates: profile.publishGates },
          {
            likelihood,
            impact,
            status: effectiveFormStatus,
          },
        ),
      ),
    [profile?.publishGates, likelihood, impact, effectiveFormStatus],
  );

  const requiresReproStepsForCurrentFinding = useMemo(
    () =>
      Boolean(
        profile?.publishGates &&
        doesFindingRequireReproStepsForProfile(
          { publishGates: profile.publishGates },
          {
            likelihood,
            impact,
            status: effectiveFormStatus,
          },
        ),
      ),
    [profile?.publishGates, likelihood, impact, effectiveFormStatus],
  );

  const liveCvssSummary = useMemo(() => {
    const clean = cvssVector.trim();
    if (clean.length === 0) {
      return null;
    }
    const parsed = parseCvss4Vector(clean);
    if (!parsed.ok) {
      return null;
    }
    const score = scoreCvss4(clean);
    return {
      score,
      severity: cvss4Severity(score),
    };
  }, [cvssVector]);

  const cvssCalculatorResetKey =
    editorMode === 'create'
      ? `create-${prefillSourceItemKey ?? 'blank'}`
      : (selectedFinding?.id ?? 'none');

  const canSaveInCurrentMode =
    isEditableAudit && (editorMode === 'create' ? canCreateFindings : canUpdateFindings);

  const permittedStatusOptions = useMemo((): readonly FindingStatus[] => {
    if (editorMode === 'create' || !selectedFinding) {
      return ['OPEN'];
    }
    const current = selectedFinding.status;
    const nextAllowed = (ALLOWED_FINDING_TRANSITIONS[current] ?? []).filter(
      (candidate) => canTransitionFinding(current, candidate, actorRole).allowed,
    );
    return FindingStatusValues.filter((st) => st === current || nextAllowed.includes(st));
  }, [editorMode, selectedFinding, actorRole]);

  const selectedFindingEvidence = useMemo(
    () =>
      editorMode === 'edit' && selectedFinding
        ? evidenceList.filter((ev) => ev.findingId === selectedFinding.id)
        : [],
    [editorMode, selectedFinding, evidenceList],
  );

  const selectedFindingComments = useMemo(
    () =>
      editorMode === 'edit' && selectedFinding
        ? comments.filter((comment) => comment.findingId === selectedFinding.id)
        : [],
    [editorMode, selectedFinding, comments],
  );

  const requiresVerificationNote = useMemo(
    () =>
      !can(actorRole, 'finding.verify', {
        isAssignedToAudit: true,
        hasVerificationNote: false,
      }),
    [actorRole],
  );

  async function handleVerifySelectedFinding() {
    if (!selectedFinding || !canVerifyFindings || !isEditableAudit) {
      return;
    }

    const cleanNote = verificationNote.trim();
    if (requiresVerificationNote && cleanNote.length === 0) {
      setVerificationError(
        'A verification note is required when an Auditor marks a finding as manually verified.',
      );
      return;
    }

    setVerificationError(null);
    setFormNotice(null);
    setVerifyingFinding(true);
    try {
      const { finding: verifiedFinding, comment: createdComment } = await apiClient.findings.verify(
        selectedFinding.id,
        cleanNote.length > 0 ? { note: cleanNote } : {},
      );
      onFindingVerified(verifiedFinding, createdComment);
      setVerificationNote('');
      setFormNotice(`Manually verified finding ${verifiedFinding.code}.`);
    } catch (err) {
      setVerificationError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to mark finding as manually verified right now.',
      );
    } finally {
      setVerifyingFinding(false);
    }
  }

  function handleSelectFindingRow(finding: AuditFindingResponse) {
    setSelectedFindingId(finding.id);
    setEditorMode('edit');
    setPrefillSourceItemKey(null);
    setFormNotice(null);
    loadFindingIntoForm(finding);
  }

  function handleToggleLinkedItem(itemId: string, checked: boolean) {
    setLinkedItemIds((prev) => {
      if (checked) {
        return prev.includes(itemId) ? prev : [...prev, itemId];
      }
      return prev.filter((id) => id !== itemId);
    });
  }

  async function handleSubmitFinding(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canSaveInCurrentMode) {
      return;
    }

    const cleanTitle = title.trim();
    const cleanDescription = description.trim();
    const cleanArea = areaKey.trim();
    const cleanAsset = affectedAsset.trim();
    const cleanSteps = stepsToReproduce.trim();
    const cleanRemediation = remediation.trim();
    const cleanCvssVector = cvssVector.trim();
    const cleanCweId = cweId.trim();
    const cleanReferences = referencesText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);

    if (cleanTitle.length === 0 || cleanDescription.length === 0 || cleanArea.length === 0) {
      setFormError('Title, area, and description are required.');
      return;
    }

    if (partialCvssCount > 0 && cleanCvssVector.length === 0) {
      setFormError('Complete all 11 CVSS 4.0 base metrics or clear the selection before saving.');
      return;
    }

    const cvssVectorChanged =
      editorMode === 'create' || cleanCvssVector !== (selectedFinding?.cvssVector ?? '').trim();

    if (cleanCvssVector.length > 0 && (cvssVectorChanged || requiresCvssForCurrentFinding)) {
      const parsedVec = parseCvss4Vector(cleanCvssVector);
      if (!parsedVec.ok) {
        setFormError(parsedVec.message);
        return;
      }
    }

    if (cleanCweId.length > 0 && !CweIdRegex.test(cleanCweId)) {
      setFormError('Weakness identifier must match CWE-<number> (for example, CWE-89).');
      return;
    }

    const nonBlankLocationRows = locations.filter(
      (row) => row.url.trim().length > 0 || row.method !== '' || row.parameter.trim().length > 0,
    );
    const normalizedLocations: FindingLocation[] = [];
    for (const row of nonBlankLocationRows) {
      const cleanUrl = row.url.trim();
      const cleanParam = row.parameter.trim();
      if (cleanUrl.length === 0) {
        setFormError('Each affected location requires a URL or path.');
        return;
      }
      if (/[\r\n]/.test(cleanUrl) || /[\r\n]/.test(cleanParam)) {
        setFormError('Affected location URLs and parameters must be single-line text.');
        return;
      }
      normalizedLocations.push({
        url: cleanUrl,
        ...(row.method !== '' ? { method: row.method } : {}),
        ...(cleanParam.length > 0 ? { parameter: cleanParam } : {}),
      });
    }

    if (proofRequest.length > MAX_LONG_TEXT_LENGTH || proofResponse.length > MAX_LONG_TEXT_LENGTH) {
      setFormError(
        `HTTP request and response proof must each be at most ${MAX_LONG_TEXT_LENGTH} characters.`,
      );
      return;
    }

    setFormError(null);
    setFormNotice(null);
    setSavingFinding(true);

    try {
      if (editorMode === 'create') {
        const { finding: created } = await apiClient.audits.createFinding(audit.id, {
          title: cleanTitle,
          description: cleanDescription,
          ...(cleanAsset.length > 0 ? { affectedAsset: cleanAsset } : {}),
          areaKey: cleanArea,
          linkedItemIds: [...linkedItemIds],
          likelihood,
          impact,
          ...(cleanCvssVector.length > 0 ? { cvssVector: cleanCvssVector } : {}),
          ...(cleanCweId.length > 0 ? { cweId: cleanCweId } : {}),
          ...(normalizedLocations.length > 0 ? { affectedLocations: normalizedLocations } : {}),
          ...(proofRequest.trim().length > 0 ? { proofRequest } : {}),
          ...(proofResponse.trim().length > 0 ? { proofResponse } : {}),
          ...(isConformityScheme && classification !== '' ? { classification } : {}),
          ...(supportsAuditeeSharing && canShareFindingsWithAuditee
            ? { sharedWithAuditee: sharedWithAuditee && !internalOnly }
            : {}),
          ...(cleanSteps.length > 0 ? { stepsToReproduce: cleanSteps } : {}),
          ...(cleanRemediation.length > 0 ? { remediation: cleanRemediation } : {}),
          references: cleanReferences,
          internalOnly,
        });

        onFindingCreated(created);
        setSelectedFindingId(created.id);
        setEditorMode('edit');
        setPrefillSourceItemKey(null);
        loadFindingIntoForm(created);
        setFormNotice(`Created finding ${created.code}.`);
      } else if (selectedFinding) {
        const previousLinkedIds = selectedFinding.linkedItemIds;
        const { finding: updated } = await apiClient.findings.update(selectedFinding.id, {
          title: cleanTitle,
          description: cleanDescription,
          affectedAsset: cleanAsset.length > 0 ? cleanAsset : null,
          areaKey: cleanArea,
          linkedItemIds: [...linkedItemIds],
          likelihood,
          impact,
          ...(cvssVectorChanged || requiresCvssForCurrentFinding
            ? { cvssVector: cleanCvssVector.length > 0 ? cleanCvssVector : null }
            : {}),
          cweId: cleanCweId.length > 0 ? cleanCweId : null,
          affectedLocations: normalizedLocations,
          proofRequest: proofRequest.trim().length > 0 ? proofRequest : null,
          proofResponse: proofResponse.trim().length > 0 ? proofResponse : null,
          ...(isConformityScheme
            ? { classification: classification !== '' ? classification : null }
            : {}),
          ...(supportsAuditeeSharing && canShareFindingsWithAuditee
            ? { sharedWithAuditee: sharedWithAuditee && !internalOnly }
            : {}),
          stepsToReproduce: cleanSteps.length > 0 ? cleanSteps : null,
          remediation: cleanRemediation.length > 0 ? cleanRemediation : null,
          references: cleanReferences,
          internalOnly,
          ...(status !== selectedFinding.status ? { status } : {}),
        });

        onFindingUpdated(updated, previousLinkedIds);
        loadFindingIntoForm(updated);
        setFormNotice(`Saved changes to ${updated.code}.`);
      }
    } catch (err) {
      setFormError(
        err instanceof ApiClientError ? err.message : 'Unable to save finding right now.',
      );
    } finally {
      setSavingFinding(false);
    }
  }

  async function handleQuickToggleShareWithAuditee() {
    if (
      !selectedFinding ||
      !supportsAuditeeSharing ||
      !canShareFindingsWithAuditee ||
      !isEditableAudit ||
      selectedFinding.internalOnly
    ) {
      return;
    }

    const nextShared = !selectedFinding.sharedWithAuditee;
    setFormError(null);
    setFormNotice(null);
    setTogglingShareFinding(true);
    try {
      const { finding: updated } = await apiClient.findings.update(selectedFinding.id, {
        sharedWithAuditee: nextShared,
      });
      onFindingUpdated(updated, selectedFinding.linkedItemIds);
      setSharedWithAuditee(updated.sharedWithAuditee && !updated.internalOnly);
      setFormNotice(
        updated.sharedWithAuditee
          ? `Shared finding ${updated.code} with auditee responders.`
          : `Unshared finding ${updated.code} from auditee responders.`,
      );
    } catch (err) {
      setFormError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to update auditee sharing on this finding right now.',
      );
    } finally {
      setTogglingShareFinding(false);
    }
  }

  async function handleConfirmDeleteFinding() {
    if (!selectedFinding || !canDeleteFindings || !isEditableAudit) {
      return;
    }

    const targetId = selectedFinding.id;
    const targetCode = selectedFinding.code;
    const previousLinkedIds = selectedFinding.linkedItemIds;

    setFormError(null);
    setFormNotice(null);
    setDeletingFinding(true);
    try {
      await apiClient.findings.delete(targetId);
      const remaining = findings.filter((f) => f.id !== targetId);
      onFindingDeleted(targetId, previousLinkedIds);
      setConfirmingDelete(false);
      if (remaining[0]) {
        setSelectedFindingId(remaining[0].id);
        setEditorMode('edit');
        loadFindingIntoForm(remaining[0]);
      } else {
        setSelectedFindingId(null);
        openBlankCreateForm();
      }
      setFormNotice(`Deleted finding ${targetCode}.`);
    } catch (err) {
      setFormError(
        err instanceof ApiClientError ? err.message : 'Unable to delete finding right now.',
      );
    } finally {
      setDeletingFinding(false);
    }
  }

  async function handleFindingEvidenceUpload(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canManageEvidence || !selectedFinding) {
      return;
    }

    const targetFindingId = selectedFinding.id;
    setEvidenceError(null);

    if (file.size === 0) {
      setEvidenceError('Evidence file must not be empty.');
      event.target.value = '';
      return;
    }
    if (file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setEvidenceError('Evidence file exceeds maximum size of 25 MB.');
      event.target.value = '';
      return;
    }

    setUploadingEvidence(true);
    try {
      const arrayBuffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(arrayBuffer);

      const presigned = await apiClient.evidence.presign({
        auditId: audit.id,
        findingId: targetFindingId,
        fileName: file.name,
        ...(file.type.trim().length > 0 ? { contentType: file.type.trim() } : {}),
        size: file.size,
        sha256,
        internalOnly: uploadInternalOnly,
      });

      const putResponse = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: arrayBuffer,
      });
      if (!putResponse.ok) {
        throw new Error(`Direct upload to object storage failed (status ${putResponse.status}).`);
      }

      const { evidence: confirmed } = await apiClient.evidence.confirm({
        uploadToken: presigned.uploadToken,
        internalOnly: uploadInternalOnly,
      });

      onEvidenceCreated(confirmed);
    } catch (err) {
      setEvidenceError(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload evidence right now.',
      );
    } finally {
      setUploadingEvidence(false);
      if (evidenceInputRef.current) {
        evidenceInputRef.current.value = '';
      }
    }
  }

  async function handleToggleEvidenceInternalOnly(entry: AuditEvidenceResponse) {
    if (!canManageEvidence) {
      return;
    }
    setEvidenceError(null);
    setTogglingEvidenceId(entry.id);
    try {
      const { evidence: updated } = await apiClient.evidence.update(entry.id, {
        internalOnly: !entry.internalOnly,
      });
      onEvidenceUpdated(updated);
    } catch (err) {
      setEvidenceError(
        err instanceof ApiClientError ? err.message : 'Unable to update evidence visibility.',
      );
    } finally {
      setTogglingEvidenceId(null);
    }
  }

  async function handleDownloadEvidence(entry: AuditEvidenceResponse) {
    setEvidenceError(null);
    setDownloadingEvidenceId(entry.id);
    try {
      const { downloadUrl, fileName } = await apiClient.evidence.getDownloadUrl(entry.id);
      const anchor = document.createElement('a');
      anchor.href = downloadUrl;
      anchor.download = fileName;
      anchor.rel = 'noopener noreferrer';
      document.body.appendChild(anchor);
      anchor.click();
      anchor.remove();
      onEvidenceDownloaded();
    } catch (err) {
      setEvidenceError(
        err instanceof ApiClientError ? err.message : 'Unable to download evidence right now.',
      );
    } finally {
      setDownloadingEvidenceId(null);
    }
  }

  return (
    <section
      aria-label="Audit findings"
      data-testid="workspace-top-view-findings"
      className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
        <div>
          <h2 className="text-lg font-semibold text-slate-900">Findings ({findings.length})</h2>
          <p className="mt-0.5 text-xs text-slate-700">
            Vulnerabilities, weaknesses, and nonconformities scored on the 5×5 likelihood × impact
            risk matrix.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {canCreateFindings && isEditableAudit ? (
            <button
              type="button"
              data-testid="new-finding-btn"
              onClick={openBlankCreateForm}
              className="rounded-lg border border-slate-900 bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              + New finding
            </button>
          ) : null}

          <button
            type="button"
            data-testid="findings-return-checklist-btn"
            onClick={onReturnToChecklist}
            className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Back to checklist
          </button>
        </div>
      </div>

      {/* Active Risk Matrix Cell Filter Banner (FR-42 / PLAN 5.3) */}
      {activeCellBannerMeta ? (
        <div
          data-testid="findings-cell-filter-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-indigo-300 bg-indigo-50 px-4 py-2.5 text-xs text-indigo-950"
        >
          <div className="flex flex-wrap items-center gap-2">
            <span className="font-semibold">
              Filtered by Risk Matrix cell ({activeCellBannerMeta.likelihood},
              {activeCellBannerMeta.impact}):
            </span>
            <span
              className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 font-semibold ${activeCellBannerMeta.badge.className}`}
            >
              {activeCellBannerMeta.badge.icon ? (
                <span aria-hidden="true">{activeCellBannerMeta.badge.icon}</span>
              ) : null}
              <span>
                {activeCellBannerMeta.badge.label} · Score {activeCellBannerMeta.score} (Likelihood{' '}
                {activeCellBannerMeta.likelihood} × Impact {activeCellBannerMeta.impact})
              </span>
            </span>
            <span className="font-medium">
              Showing {cellFilteredBaseFindings.length} open{' '}
              {cellFilteredBaseFindings.length === 1 ? 'finding' : 'findings'}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {onClearMatrixCellFilter ? (
              <button
                type="button"
                data-testid="clear-cell-filter-btn"
                onClick={onClearMatrixCellFilter}
                className="rounded-lg border border-indigo-400 bg-white px-2.5 py-1 text-xs font-semibold text-indigo-950 hover:bg-indigo-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Clear cell filter
              </button>
            ) : null}
            {onBackToRiskMatrix ? (
              <button
                type="button"
                data-testid="back-to-risk-matrix-btn"
                onClick={onBackToRiskMatrix}
                className="rounded-lg bg-brand px-2.5 py-1 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Back to risk matrix
              </button>
            ) : null}
          </div>
        </div>
      ) : null}

      {scannerFilter && !matrixCellFilter ? (
        <div
          data-testid="findings-scanner-filter-banner"
          className="flex flex-wrap items-center justify-between gap-3 rounded-xl border border-brand-soft bg-highlight-soft px-4 py-2.5 text-sm text-slate-900"
        >
          <p>
            Showing findings reported by{' '}
            <span className="font-semibold">{SCANNER_LABELS[scannerFilter]}</span>. They stay
            internal until you make them visible.
          </p>
          <button
            type="button"
            onClick={onClearScannerFilter}
            className="rounded-lg border border-slate-300 bg-white px-3 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Show all findings
          </button>
        </div>
      ) : null}

      {/* Risk level filter bar */}
      <div className="flex flex-wrap items-center gap-1.5">
        <button
          type="button"
          data-testid="findings-filter-ALL"
          aria-pressed={riskFilter === 'ALL'}
          onClick={() => setRiskFilter('ALL')}
          className={`rounded-lg border px-2.5 py-1 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
            riskFilter === 'ALL'
              ? 'border-slate-900 bg-slate-900 text-white'
              : 'border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
          }`}
        >
          All ({findings.length})
        </button>
        {RiskLevelValues.map((lvl) => {
          const count = findings.filter((f) => f.riskLevel === lvl).length;
          const isActive = riskFilter === lvl;
          const meta = SEVERITY_BADGE_META[lvl];
          return (
            <button
              key={lvl}
              type="button"
              data-testid={`findings-filter-${lvl}`}
              aria-pressed={isActive}
              onClick={() => setRiskFilter(lvl)}
              className={`inline-flex items-center gap-1 rounded-lg border px-2.5 py-1 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                isActive
                  ? 'border-slate-900 bg-slate-900 text-white'
                  : 'border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
              }`}
            >
              {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
              <span>
                {meta.label} ({count})
              </span>
            </button>
          );
        })}
      </div>

      <div className="grid items-start gap-5 lg:grid-cols-[22rem_minmax(0,1fr)]">
        {/* LEFT COLUMN: Findings List */}
        <div className="space-y-2 rounded-xl border border-slate-200 bg-slate-50 p-3.5">
          <h3 className="text-xs font-semibold text-slate-700">
            Recorded findings ({filteredFindings.length})
          </h3>

          {filteredFindings.length === 0 ? (
            <p
              data-testid="findings-empty-state"
              className="rounded-lg border border-dashed border-slate-300 bg-white p-5 text-center text-xs text-slate-700"
            >
              {findings.length === 0
                ? 'No findings recorded on this audit yet. Mark a checklist item Fail/Partial or click "+ New finding".'
                : matrixCellFilter
                  ? `No open findings in Risk Matrix cell (${matrixCellFilter.likelihood},${matrixCellFilter.impact}).`
                  : 'No findings match the selected risk level filter.'}
            </p>
          ) : (
            <ul data-testid="findings-list" className="space-y-2">
              {filteredFindings.map((finding) => {
                const isSelected = editorMode === 'edit' && selectedFinding?.id === finding.id;
                const sevMeta = SEVERITY_BADGE_META[finding.riskLevel];
                const statusMeta = FINDING_STATUS_META[finding.status];
                return (
                  <li key={finding.id}>
                    <button
                      type="button"
                      data-testid={`finding-row-${finding.code}`}
                      aria-current={isSelected ? 'true' : undefined}
                      onClick={() => handleSelectFindingRow(finding)}
                      className={`w-full space-y-2 rounded-xl border p-3 text-left transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                        isSelected
                          ? 'border-slate-900 bg-white ring-1 ring-slate-900'
                          : 'border-slate-200 bg-white hover:border-slate-300'
                      }`}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <code className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono text-xs font-semibold text-slate-900">
                            {finding.code}
                          </code>
                          {finding.cweId ? (
                            <code
                              data-testid={`finding-row-cwe-${finding.code}`}
                              className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-800"
                            >
                              {finding.cweId}
                            </code>
                          ) : null}
                        </div>
                        <div className="flex flex-wrap items-center gap-1.5">
                          {finding.cvssScore !== null ? (
                            <span
                              data-testid={`finding-row-cvss-${finding.code}`}
                              className={`inline-flex items-center rounded-full border px-2 py-0.5 text-xs font-semibold ${
                                finding.cvssSeverity
                                  ? CVSS4_SEVERITY_META[finding.cvssSeverity].className
                                  : 'border-slate-300 bg-slate-100 text-slate-800'
                              }`}
                            >
                              CVSS {finding.cvssScore.toFixed(1)}
                              {finding.cvssSeverity
                                ? ` · ${CVSS4_SEVERITY_META[finding.cvssSeverity].label}`
                                : ''}
                            </span>
                          ) : null}
                          <span
                            data-testid={`finding-row-risk-${finding.code}`}
                            className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${sevMeta.className}`}
                          >
                            {sevMeta.icon ? <span aria-hidden="true">{sevMeta.icon}</span> : null}
                            <span>
                              {sevMeta.label} · {finding.riskScore} ({finding.likelihood}×
                              {finding.impact})
                            </span>
                          </span>
                        </div>
                      </div>

                      <p className="text-sm font-semibold text-slate-900">{finding.title}</p>

                      <div className="flex flex-wrap items-center gap-1.5 text-xs text-slate-700">
                        <span
                          className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${statusMeta.className}`}
                        >
                          {statusMeta.icon ? (
                            <span aria-hidden="true">{statusMeta.icon}</span>
                          ) : null}
                          <span>{statusMeta.label}</span>
                        </span>
                        <span className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-slate-800">
                          Area {finding.areaKey}
                        </span>
                        {finding.linkedItems.map((li) => (
                          <code
                            key={li.id}
                            className="rounded border border-indigo-300 bg-indigo-50 px-1.5 py-0.5 font-mono text-indigo-950"
                          >
                            {li.itemKey}
                          </code>
                        ))}
                        {finding.internalOnly ? (
                          <span className="rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-semibold text-amber-950">
                            Internal
                          </span>
                        ) : supportsAuditeeSharing && isFindingSharedWithAuditee(finding) ? (
                          <span
                            data-testid={`finding-row-shared-${finding.code}`}
                            className="inline-flex items-center gap-1 rounded-full border border-indigo-300 bg-indigo-50 px-2 py-0.5 font-semibold text-indigo-950"
                          >
                            <span>Shared with auditee</span>
                          </span>
                        ) : null}
                        {finding.manuallyVerified ? (
                          <span
                            data-testid={`finding-row-verified-${finding.code}`}
                            className="inline-flex items-center gap-1 rounded-full border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-semibold text-emerald-950"
                          >
                            <span>
                              Verified
                              {finding.verifiedBy ? ` · ${finding.verifiedBy.name}` : ''}
                            </span>
                          </span>
                        ) : (finding.riskLevel === 'HIGH' || finding.riskLevel === 'CRITICAL') &&
                          finding.status !== 'FALSE_POSITIVE' ? (
                          <span
                            data-testid={`finding-row-unverified-${finding.code}`}
                            className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-semibold text-amber-950"
                          >
                            <span>Needs verification</span>
                          </span>
                        ) : null}
                        {isConformityScheme ? (
                          finding.classification !== null ? (
                            <span
                              data-testid={`finding-row-classification-${finding.code}`}
                              className={`inline-flex items-center gap-1 rounded-full border px-2 py-0.5 font-semibold ${FINDING_CLASSIFICATION_META[finding.classification].className}`}
                            >
                              <span aria-hidden="true">
                                {FINDING_CLASSIFICATION_META[finding.classification].icon}
                              </span>
                              <span>
                                {FINDING_CLASSIFICATION_META[finding.classification].label}
                              </span>
                            </span>
                          ) : finding.status !== 'FALSE_POSITIVE' ? (
                            <span
                              data-testid={`finding-row-unclassified-${finding.code}`}
                              className="inline-flex items-center gap-1 rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 font-semibold text-amber-950"
                            >
                              <span>Unclassified</span>
                            </span>
                          ) : null
                        ) : null}
                        {finding.latestRetest ? (
                          <span
                            data-testid={`finding-row-retest-${finding.code}`}
                            className="inline-flex items-center rounded-full border border-slate-300 bg-slate-100 px-2 py-0.5 font-semibold text-slate-900"
                          >
                            Re-test: {RETEST_OUTCOME_LABELS[finding.latestRetest.outcome]}
                          </span>
                        ) : null}
                      </div>
                    </button>
                  </li>
                );
              })}
            </ul>
          )}
        </div>

        {/* RIGHT COLUMN: Finding Editor + Evidence */}
        <div
          data-testid="finding-editor-panel"
          className="space-y-5 rounded-xl border border-slate-200 bg-white p-5"
        >
          {editorMode === 'edit' && !selectedFinding ? (
            <p className="py-8 text-center text-sm text-slate-700">
              Select a finding from the list or click &ldquo;+ New finding&rdquo; to create one.
            </p>
          ) : (
            <>
              <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
                <div className="space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    {editorMode === 'edit' && selectedFinding ? (
                      <code
                        data-testid="editor-finding-code"
                        className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-900"
                      >
                        {selectedFinding.code}
                      </code>
                    ) : (
                      <span className="rounded border border-indigo-300 bg-indigo-50 px-2 py-0.5 text-xs font-semibold text-indigo-950">
                        New finding
                      </span>
                    )}
                    <h3 className="text-base font-semibold text-slate-900">
                      {editorMode === 'create'
                        ? prefillSourceItemKey
                          ? `Create finding from ${prefillSourceItemKey}`
                          : 'Create new finding'
                        : selectedFinding?.title}
                    </h3>
                  </div>

                  {prefillSourceItemKey ? (
                    <p
                      data-testid="finding-prefill-banner"
                      className="text-xs font-medium text-indigo-950"
                    >
                      Pre-filled from checklist item <strong>{prefillSourceItemKey}</strong> via{' '}
                      <code>severityToLikelihoodImpact</code>. Adjust any field before saving.
                    </p>
                  ) : null}
                </div>

                {/* LIVE RISK & CVSS BADGES */}
                <div className="flex flex-wrap items-center gap-2">
                  {liveCvssSummary ? (
                    <div
                      data-testid="finding-live-cvss-badge"
                      className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${CVSS4_SEVERITY_META[liveCvssSummary.severity].className}`}
                    >
                      <span>
                        CVSS {liveCvssSummary.score.toFixed(1)} ·{' '}
                        {CVSS4_SEVERITY_META[liveCvssSummary.severity].label}
                      </span>
                    </div>
                  ) : null}
                  <div
                    data-testid="finding-live-risk-badge"
                    className={`inline-flex items-center gap-1.5 rounded-full border px-3.5 py-1 text-xs font-semibold ${liveRiskBadgeMeta.className}`}
                  >
                    {liveRiskBadgeMeta.icon ? (
                      <span aria-hidden="true">{liveRiskBadgeMeta.icon}</span>
                    ) : null}
                    <span>
                      {liveRiskBadgeMeta.label} · Score {liveScore} ({likelihood}×{impact})
                    </span>
                  </div>
                </div>
              </div>

              {editorMode === 'edit' && selectedFinding?.latestRetest ? (
                <div
                  data-testid="finding-latest-retest-banner"
                  className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-slate-200 bg-slate-50 px-3.5 py-2.5 text-xs text-slate-900"
                >
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-semibold text-slate-800">Latest re-test result:</span>
                    <span
                      data-testid="finding-latest-retest-outcome"
                      className="inline-flex items-center rounded-full border border-slate-300 bg-white px-2.5 py-0.5 font-semibold text-slate-900"
                    >
                      {RETEST_OUTCOME_LABELS[selectedFinding.latestRetest.outcome]}
                    </span>
                    <span className="text-slate-700">in</span>
                    <Link
                      href={`/audits/${encodeURIComponent(selectedFinding.latestRetest.retestAuditId)}`}
                      data-testid="finding-latest-retest-link"
                      className="font-semibold text-slate-900 underline hover:text-slate-700 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      {selectedFinding.latestRetest.retestAuditTitle}
                    </Link>
                  </div>
                </div>
              ) : null}

              {formError ? (
                <div
                  role="alert"
                  data-testid="finding-form-error"
                  className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
                >
                  {formError}
                </div>
              ) : null}

              {formNotice ? (
                <div
                  role="status"
                  data-testid="finding-form-notice"
                  className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2 text-xs font-medium text-emerald-950"
                >
                  {formNotice}
                </div>
              ) : null}

              {/* MANUAL VERIFICATION PANEL (FR-43 / PLAN 5.2) */}
              {editorMode === 'edit' && selectedFinding ? (
                <div
                  data-testid="finding-verification-panel"
                  className={`space-y-3 rounded-xl border p-4 text-xs ${
                    selectedFinding.manuallyVerified
                      ? 'border-emerald-300 bg-emerald-50/60 text-slate-900'
                      : (selectedFinding.riskLevel === 'HIGH' ||
                            selectedFinding.riskLevel === 'CRITICAL') &&
                          selectedFinding.status !== 'FALSE_POSITIVE'
                        ? 'border-amber-300 bg-amber-50/70 text-slate-900'
                        : 'border-slate-200 bg-slate-50 text-slate-800'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="space-y-0.5">
                      <h4 className="font-semibold text-slate-900">Manual verification</h4>
                      <p className="text-slate-700">
                        High and Critical findings must be manually verified before publishing the
                        audit report.
                      </p>
                    </div>

                    <span
                      data-testid="finding-verification-status"
                      className={`inline-flex items-center gap-1 rounded-full border px-3 py-0.5 text-xs font-semibold ${
                        selectedFinding.manuallyVerified
                          ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                          : (selectedFinding.riskLevel === 'HIGH' ||
                                selectedFinding.riskLevel === 'CRITICAL') &&
                              selectedFinding.status !== 'FALSE_POSITIVE'
                            ? 'border-amber-300 bg-amber-50 text-amber-950'
                            : 'border-slate-300 bg-white text-slate-800'
                      }`}
                    >
                      <span>
                        {selectedFinding.manuallyVerified
                          ? 'Manually verified'
                          : (selectedFinding.riskLevel === 'HIGH' ||
                                selectedFinding.riskLevel === 'CRITICAL') &&
                              selectedFinding.status !== 'FALSE_POSITIVE'
                            ? 'Verification required'
                            : 'Not manually verified'}
                      </span>
                    </span>
                  </div>

                  {selectedFinding.manuallyVerified ? (
                    <p data-testid="finding-verified-by" className="text-xs text-slate-800">
                      Verified by{' '}
                      <strong className="font-semibold text-slate-950">
                        {selectedFinding.verifiedBy?.name ?? 'Audit team'}
                      </strong>
                      . Modifying the finding&rsquo;s title, description, asset, area, affected
                      locations, reproduction steps, HTTP proof, or 5×5 risk rating will require
                      re-verification.
                    </p>
                  ) : null}

                  {verificationError ? (
                    <p
                      role="alert"
                      data-testid="finding-verification-error"
                      className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
                    >
                      {verificationError}
                    </p>
                  ) : null}

                  {!selectedFinding.manuallyVerified && canVerifyFindings && isEditableAudit ? (
                    <div className="space-y-2.5 border-t border-slate-200/80 pt-2.5">
                      <div>
                        <label
                          htmlFor="finding-verification-note-input"
                          className="block text-xs font-semibold text-slate-800"
                        >
                          {requiresVerificationNote
                            ? 'Verification note (required for Auditors) *'
                            : 'Verification note (optional for Lead Auditor / Owner)'}
                        </label>
                        <textarea
                          id="finding-verification-note-input"
                          rows={2}
                          disabled={verifyingFinding}
                          value={verificationNote}
                          data-testid="finding-verification-note-input"
                          onChange={(event) => {
                            setVerificationNote(event.target.value);
                            if (verificationError) {
                              setVerificationError(null);
                            }
                          }}
                          placeholder="Summarize how you reproduced and confirmed this finding…"
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>

                      <div className="flex justify-end">
                        <button
                          type="button"
                          disabled={verifyingFinding}
                          data-testid="verify-finding-btn"
                          onClick={() => void handleVerifySelectedFinding()}
                          className="rounded-lg bg-emerald-800 px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-emerald-900 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {verifyingFinding ? 'Verifying…' : 'Mark as manually verified'}
                        </button>
                      </div>
                    </div>
                  ) : null}

                  {selectedFindingComments.length > 0 ? (
                    <div className="space-y-1.5 border-t border-slate-200/80 pt-2.5">
                      <p className="font-semibold text-slate-900">
                        Verification &amp; finding notes ({selectedFindingComments.length})
                      </p>
                      <ul data-testid="finding-comments-list" className="space-y-1.5">
                        {selectedFindingComments.map((comment) => (
                          <li
                            key={comment.id}
                            className="rounded-lg border border-slate-200 bg-white px-3 py-2"
                          >
                            <p className="font-semibold text-slate-900">{comment.author.name}</p>
                            <p className="mt-0.5 whitespace-pre-wrap text-slate-800">
                              {comment.body}
                            </p>
                          </li>
                        ))}
                      </ul>
                    </div>
                  ) : null}
                </div>
              ) : null}

              {/* AUDITEE SHARING PANEL (FR-94 / PLAN 5.7) */}
              {editorMode === 'edit' && selectedFinding && supportsAuditeeSharing ? (
                <div
                  data-testid="finding-auditee-sharing-panel"
                  className={`flex flex-wrap items-center justify-between gap-3 rounded-xl border p-4 text-xs ${
                    isFindingSharedWithAuditee(selectedFinding)
                      ? 'border-indigo-300 bg-indigo-50/70 text-slate-900'
                      : 'border-slate-200 bg-slate-50 text-slate-800'
                  }`}
                >
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h4 className="font-semibold text-slate-900">Share with auditee</h4>
                      <span
                        data-testid="finding-auditee-sharing-status"
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                          selectedFinding.internalOnly
                            ? 'border-amber-300 bg-amber-50 text-amber-950'
                            : isFindingSharedWithAuditee(selectedFinding)
                              ? 'border-indigo-300 bg-indigo-50 text-indigo-950'
                              : 'border-slate-300 bg-white text-slate-800'
                        }`}
                      >
                        <span>
                          {selectedFinding.internalOnly
                            ? 'Internal only (hidden)'
                            : isFindingSharedWithAuditee(selectedFinding)
                              ? 'Shared with auditee'
                              : 'Not shared with auditee'}
                        </span>
                      </span>
                    </div>
                    <p className="text-slate-700">
                      {selectedFinding.internalOnly
                        ? 'Uncheck "Internal only" below before sharing this finding with auditee responders.'
                        : 'Shared findings appear in the Auditee Responder Portal so suppliers can submit corrective action plans.'}
                    </p>
                  </div>

                  {canShareFindingsWithAuditee &&
                  isEditableAudit &&
                  !selectedFinding.internalOnly ? (
                    <button
                      type="button"
                      disabled={togglingShareFinding}
                      data-testid="toggle-share-with-auditee-btn"
                      aria-pressed={selectedFinding.sharedWithAuditee}
                      onClick={() => void handleQuickToggleShareWithAuditee()}
                      className={`rounded-lg px-3.5 py-1.5 text-xs font-semibold disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                        selectedFinding.sharedWithAuditee
                          ? 'border border-slate-300 bg-white text-slate-800 hover:bg-slate-100'
                          : 'bg-indigo-700 text-white hover:bg-indigo-800'
                      }`}
                    >
                      {togglingShareFinding
                        ? 'Updating…'
                        : selectedFinding.sharedWithAuditee
                          ? 'Unshare from auditee'
                          : 'Share with auditee'}
                    </button>
                  ) : null}
                </div>
              ) : null}

              <form
                data-testid="finding-editor-form"
                onSubmit={(event) => void handleSubmitFinding(event)}
                className="space-y-4"
              >
                <div className="grid gap-3 sm:grid-cols-3">
                  <div className="sm:col-span-2">
                    <label
                      htmlFor="finding-title-input"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Finding title *
                    </label>
                    <input
                      id="finding-title-input"
                      type="text"
                      required
                      disabled={!canSaveInCurrentMode}
                      value={title}
                      data-testid="finding-title-input"
                      onChange={(event) => setTitle(event.target.value)}
                      placeholder="e.g. Role and permission enforcement (vertical access control)"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  <div>
                    <label
                      htmlFor="finding-area-select"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Area *
                    </label>
                    <select
                      id="finding-area-select"
                      disabled={!canSaveInCurrentMode}
                      value={areaKey}
                      data-testid="finding-area-select"
                      onChange={(event) => setAreaKey(event.target.value)}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      {areaOptions.map((opt) => (
                        <option key={opt.key} value={opt.key}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <div className="grid gap-3 sm:grid-cols-3">
                  <div>
                    <label
                      htmlFor="finding-likelihood-select"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Likelihood (1–5) *
                    </label>
                    <select
                      id="finding-likelihood-select"
                      disabled={!canSaveInCurrentMode}
                      value={likelihood}
                      data-testid="finding-likelihood-select"
                      onChange={(event) => setLikelihood(Number(event.target.value))}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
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
                      htmlFor="finding-impact-select"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Impact (1–5) *
                    </label>
                    <select
                      id="finding-impact-select"
                      disabled={!canSaveInCurrentMode}
                      value={impact}
                      data-testid="finding-impact-select"
                      onChange={(event) => setImpact(Number(event.target.value))}
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      {IMPACT_SCALE_OPTIONS.map((opt) => (
                        <option key={opt.value} value={opt.value}>
                          {opt.label}
                        </option>
                      ))}
                    </select>
                  </div>

                  {editorMode === 'edit' ? (
                    <div>
                      <label
                        htmlFor="finding-status-select"
                        className="block text-xs font-semibold text-slate-800"
                      >
                        Finding status
                      </label>
                      <select
                        id="finding-status-select"
                        disabled={!canSaveInCurrentMode}
                        value={status}
                        data-testid="finding-status-select"
                        onChange={(event) => setStatus(event.target.value as FindingStatus)}
                        className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {permittedStatusOptions.map((st) => (
                          <option key={st} value={st}>
                            {FINDING_STATUS_META[st].label} ({st})
                          </option>
                        ))}
                      </select>
                    </div>
                  ) : (
                    <div>
                      <label
                        htmlFor="finding-affected-asset-input"
                        className="block text-xs font-semibold text-slate-800"
                      >
                        Affected asset / URL
                      </label>
                      <input
                        id="finding-affected-asset-input"
                        type="text"
                        disabled={!canSaveInCurrentMode}
                        value={affectedAsset}
                        data-testid="finding-affected-asset-input"
                        onChange={(event) => setAffectedAsset(event.target.value)}
                        placeholder="e.g. https://portal.example/admin"
                        className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      />
                    </div>
                  )}
                </div>

                {editorMode === 'edit' ? (
                  <div>
                    <label
                      htmlFor="finding-affected-asset-input"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Affected asset / URL
                    </label>
                    <input
                      id="finding-affected-asset-input"
                      type="text"
                      disabled={!canSaveInCurrentMode}
                      value={affectedAsset}
                      data-testid="finding-affected-asset-input"
                      onChange={(event) => setAffectedAsset(event.target.value)}
                      placeholder="e.g. https://portal.example/admin"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>
                ) : null}

                {isConformityScheme ? (
                  <div
                    data-testid="finding-classification-field"
                    className="rounded-lg border border-slate-200 bg-slate-50 p-3"
                  >
                    <label
                      htmlFor="finding-classification-select"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      Conformity classification
                    </label>
                    <select
                      id="finding-classification-select"
                      disabled={!canSaveInCurrentMode}
                      value={classification}
                      data-testid="finding-classification-select"
                      onChange={(event) =>
                        setClassification(event.target.value as FindingClassification | '')
                      }
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      <option value="">Unclassified (blocks publish)</option>
                      {classificationOptions.map((opt) => (
                        <option key={opt.key} value={opt.key}>
                          {opt.label} ({opt.key})
                        </option>
                      ))}
                    </select>
                    <p
                      data-testid="finding-classification-help"
                      className={`mt-1.5 text-xs ${
                        classification === '' ? 'font-medium text-amber-950' : 'text-slate-700'
                      }`}
                    >
                      {classification === ''
                        ? 'Every reportable finding requires a conformity classification before publishing.'
                        : (classificationOptions.find((opt) => opt.key === classification)?.help ??
                          FINDING_CLASSIFICATION_META[classification].help)}
                    </p>
                  </div>
                ) : null}

                <div>
                  <label
                    htmlFor="finding-description-input"
                    className="block text-xs font-semibold text-slate-800"
                  >
                    Description *
                  </label>
                  <textarea
                    id="finding-description-input"
                    rows={3}
                    required
                    disabled={!canSaveInCurrentMode}
                    value={description}
                    data-testid="finding-description-input"
                    onChange={(event) => setDescription(event.target.value)}
                    placeholder="Describe the weakness, business impact, and affected components…"
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>

                <div className="grid gap-3 sm:grid-cols-2">
                  <div>
                    <label
                      htmlFor="finding-steps-input"
                      className="block text-xs font-semibold text-slate-800"
                    >
                      {requiresReproStepsForCurrentFinding
                        ? 'Steps to reproduce (required before publish for High and Critical findings)'
                        : 'Steps to reproduce (optional)'}
                    </label>
                    <textarea
                      id="finding-steps-input"
                      rows={3}
                      disabled={!canSaveInCurrentMode}
                      value={stepsToReproduce}
                      data-testid="finding-steps-input"
                      onChange={(event) => setStepsToReproduce(event.target.value)}
                      placeholder="1. Authenticate as standard user…&#10;2. Send POST /admin/roles…"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  <div>
                    <div className="flex items-center gap-2">
                      <label
                        htmlFor="finding-remediation-input"
                        className="block text-xs font-semibold text-slate-800"
                      >
                        Remediation recommendation (optional)
                      </label>
                      {editorMode === 'edit' &&
                      selectedFinding?.remediationIsAiDraft === true &&
                      remediation.trim() === (selectedFinding.remediation ?? '') ? (
                        <span
                          data-testid="finding-remediation-ai-draft"
                          className="rounded-full border border-slate-300 bg-slate-50 px-2 py-0.5 text-xs font-semibold text-slate-700"
                        >
                          AI draft
                        </span>
                      ) : null}
                    </div>
                    <textarea
                      id="finding-remediation-input"
                      rows={3}
                      disabled={!canSaveInCurrentMode}
                      value={remediation}
                      data-testid="finding-remediation-input"
                      onChange={(event) => setRemediation(event.target.value)}
                      placeholder="Concrete technical fix and defense-in-depth recommendations…"
                      className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>
                </div>

                <Cvss4CalculatorSection
                  resetKey={cvssCalculatorResetKey}
                  cvssVector={cvssVector}
                  onCvssVectorChange={setCvssVector}
                  onPartialSelectionCountChange={setPartialCvssCount}
                  liveRiskLevel={liveRiskLevel}
                  requiredForProfile={requiresCvssForCurrentFinding}
                  disabled={!canSaveInCurrentMode}
                />

                <FindingProofSection
                  cweId={cweId}
                  onCweIdChange={setCweId}
                  locations={locations}
                  onLocationsChange={setLocations}
                  proofRequest={proofRequest}
                  onProofRequestChange={setProofRequest}
                  proofResponse={proofResponse}
                  onProofResponseChange={setProofResponse}
                  disabled={!canSaveInCurrentMode}
                />

                <div>
                  <label
                    htmlFor="finding-references-input"
                    className="block text-xs font-semibold text-slate-800"
                  >
                    References (one per line, optional)
                  </label>
                  <textarea
                    id="finding-references-input"
                    rows={2}
                    disabled={!canSaveInCurrentMode}
                    value={referencesText}
                    data-testid="finding-references-input"
                    onChange={(event) => setReferencesText(event.target.value)}
                    placeholder="ASVS 5.0 V8&#10;WSTG-ATHZ-02"
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-600 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>

                {/* Linked checklist items picker */}
                <fieldset
                  data-testid="finding-linked-items-picker"
                  className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3"
                >
                  <legend className="px-1 text-xs font-semibold text-slate-800">
                    Linked checklist items ({linkedItemIds.length} selected)
                  </legend>

                  <div
                    role="region"
                    aria-label="Checklist items available to link"
                    tabIndex={0}
                    className="max-h-40 space-y-1.5 overflow-y-auto pr-1 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {items.map((item) => {
                      const checked = linkedItemIds.includes(item.id);
                      const checkboxId = `finding-link-item-cb-${item.id}`;
                      return (
                        <label
                          key={item.id}
                          htmlFor={checkboxId}
                          className={`flex cursor-pointer items-center gap-2 rounded border px-2.5 py-1.5 text-xs ${
                            checked
                              ? 'border-indigo-300 bg-indigo-50 text-indigo-950'
                              : 'border-slate-200 bg-white text-slate-800 hover:bg-slate-50'
                          }`}
                        >
                          <input
                            id={checkboxId}
                            type="checkbox"
                            checked={checked}
                            disabled={!canSaveInCurrentMode}
                            data-testid={`finding-link-item-${item.itemKey}`}
                            onChange={(event) =>
                              handleToggleLinkedItem(item.id, event.target.checked)
                            }
                          />
                          <code className="font-mono font-semibold text-slate-900">
                            {item.itemKey}
                          </code>
                          <span className="truncate">{item.title}</span>
                        </label>
                      );
                    })}
                  </div>
                </fieldset>

                <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-3">
                  <div className="space-y-1.5">
                    <label
                      htmlFor="finding-internal-only-checkbox"
                      className="flex cursor-pointer items-center gap-2.5 py-1 text-xs font-medium text-slate-800"
                    >
                      <input
                        id="finding-internal-only-checkbox"
                        type="checkbox"
                        checked={internalOnly}
                        disabled={!canSaveInCurrentMode}
                        data-testid="finding-internal-only-checkbox"
                        className="h-4 w-4"
                        onChange={(event) => {
                          const nextInternal = event.target.checked;
                          setInternalOnly(nextInternal);
                          if (nextInternal) {
                            setSharedWithAuditee(false);
                          }
                        }}
                      />
                      <span>Internal only (never visible to external viewers or responders)</span>
                    </label>

                    {supportsAuditeeSharing ? (
                      <label
                        htmlFor="finding-share-with-auditee-checkbox"
                        className={`flex items-center gap-2.5 py-1 text-xs font-medium ${
                          !canSaveInCurrentMode || !canShareFindingsWithAuditee || internalOnly
                            ? 'cursor-not-allowed text-slate-600'
                            : 'cursor-pointer text-slate-800'
                        }`}
                      >
                        <input
                          id="finding-share-with-auditee-checkbox"
                          type="checkbox"
                          checked={sharedWithAuditee && !internalOnly}
                          disabled={
                            !canSaveInCurrentMode || !canShareFindingsWithAuditee || internalOnly
                          }
                          data-testid="finding-share-with-auditee-checkbox"
                          className="h-4 w-4"
                          onChange={(event) => setSharedWithAuditee(event.target.checked)}
                        />
                        <span>
                          Share with auditee (visible to invited auditee responders
                          {!canShareFindingsWithAuditee ? ' — Lead Auditor / Owner only' : ''})
                        </span>
                      </label>
                    ) : null}
                  </div>

                  <div className="flex flex-wrap items-center gap-2">
                    {editorMode === 'edit' &&
                    selectedFinding &&
                    canDeleteFindings &&
                    isEditableAudit ? (
                      confirmingDelete ? (
                        <>
                          <button
                            type="button"
                            disabled={deletingFinding}
                            data-testid="confirm-delete-finding-btn"
                            onClick={() => void handleConfirmDeleteFinding()}
                            className="rounded-lg bg-rose-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-900 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            {deletingFinding
                              ? 'Deleting…'
                              : `Confirm delete ${selectedFinding.code}`}
                          </button>
                          <button
                            type="button"
                            disabled={deletingFinding}
                            onClick={() => setConfirmingDelete(false)}
                            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            Cancel
                          </button>
                        </>
                      ) : (
                        <button
                          type="button"
                          data-testid="delete-finding-btn"
                          onClick={() => setConfirmingDelete(true)}
                          className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-semibold text-rose-950 hover:bg-rose-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Delete finding
                        </button>
                      )
                    ) : null}

                    {canSaveInCurrentMode ? (
                      <button
                        type="submit"
                        disabled={savingFinding}
                        data-testid="save-finding-btn"
                        className="rounded-lg bg-brand px-4 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {savingFinding
                          ? 'Saving…'
                          : editorMode === 'create'
                            ? 'Create finding'
                            : 'Save finding'}
                      </button>
                    ) : null}
                  </div>
                </div>
              </form>

              {/* FINDING EVIDENCE PANEL (shown once finding is saved) */}
              {editorMode === 'edit' && selectedFinding ? (
                <div
                  data-testid="finding-evidence-panel"
                  className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-4 text-xs text-slate-800"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h4 className="font-semibold text-slate-900">
                      Evidence on {selectedFinding.code} ({selectedFindingEvidence.length})
                    </h4>
                    <span className="text-slate-700">
                      PNG, JPEG, WebP, PDF, TXT, JSON, HAR · max 25 MB
                    </span>
                  </div>

                  {evidenceError ? (
                    <p
                      role="alert"
                      data-testid="finding-evidence-error"
                      className="rounded border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-950"
                    >
                      {evidenceError}
                    </p>
                  ) : null}

                  {selectedFindingEvidence.length === 0 ? (
                    <p className="text-slate-700">
                      No evidence attached to {selectedFinding.code} yet.
                    </p>
                  ) : (
                    <ul data-testid="finding-evidence-list" className="space-y-2">
                      {selectedFindingEvidence.map((ev) => {
                        const isToggling = togglingEvidenceId === ev.id;
                        const isDownloading = downloadingEvidenceId === ev.id;
                        return (
                          <li
                            key={ev.id}
                            data-testid={`finding-evidence-row-${ev.id}`}
                            className="space-y-2 rounded-lg border border-slate-200 bg-white p-2.5"
                          >
                            <div className="flex flex-wrap items-start justify-between gap-2">
                              <div className="min-w-0 flex-1">
                                <p className="truncate font-semibold text-slate-900">
                                  {ev.fileName}
                                </p>
                                <p className="mt-0.5 text-slate-700">
                                  {formatEvidenceByteSize(ev.size)} · {ev.contentType} · by{' '}
                                  {ev.uploadedBy.name}
                                </p>
                              </div>
                              <span
                                className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${
                                  ev.internalOnly
                                    ? 'border-amber-300 bg-amber-50 text-amber-950'
                                    : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                                }`}
                              >
                                <span>{ev.internalOnly ? 'Internal only' : 'External-safe'}</span>
                              </span>
                            </div>

                            <div className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-100 pt-2">
                              {canManageEvidence ? (
                                <button
                                  type="button"
                                  disabled={isToggling}
                                  aria-pressed={ev.internalOnly}
                                  data-testid={`finding-evidence-toggle-internal-${ev.id}`}
                                  onClick={() => void handleToggleEvidenceInternalOnly(ev)}
                                  className="rounded-lg border border-slate-300 bg-slate-50 px-2.5 py-1 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  {isToggling
                                    ? 'Updating…'
                                    : ev.internalOnly
                                      ? 'Allow external view'
                                      : 'Mark internal only'}
                                </button>
                              ) : null}

                              <button
                                type="button"
                                disabled={isDownloading}
                                aria-label={`Download evidence ${ev.fileName}`}
                                data-testid={`finding-evidence-download-btn-${ev.id}`}
                                onClick={() => void handleDownloadEvidence(ev)}
                                className="rounded-lg bg-brand px-2.5 py-1 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                              >
                                {isDownloading ? 'Preparing…' : 'Download'}
                              </button>
                            </div>
                          </li>
                        );
                      })}
                    </ul>
                  )}

                  {canManageEvidence ? (
                    <div className="space-y-2 border-t border-slate-200 pt-2.5">
                      <label
                        htmlFor="finding-evidence-internal-checkbox"
                        className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800"
                      >
                        <input
                          id="finding-evidence-internal-checkbox"
                          type="checkbox"
                          checked={uploadInternalOnly}
                          disabled={uploadingEvidence}
                          data-testid="finding-evidence-internal-checkbox"
                          onChange={(event) => setUploadInternalOnly(event.target.checked)}
                        />
                        <span>Internal only (hide from external viewers &amp; responders)</span>
                      </label>

                      <div>
                        <label
                          htmlFor="finding-evidence-file-input"
                          className="block text-xs font-semibold text-slate-800"
                        >
                          {uploadingEvidence
                            ? 'Uploading & verifying magic bytes…'
                            : `Attach evidence file on ${selectedFinding.code}`}
                        </label>
                        <input
                          ref={evidenceInputRef}
                          id="finding-evidence-file-input"
                          type="file"
                          accept={EVIDENCE_FILE_INPUT_ACCEPT}
                          disabled={uploadingEvidence}
                          data-testid="finding-evidence-file-input"
                          onChange={(event) => void handleFindingEvidenceUpload(event)}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 file:mr-2.5 file:rounded-md file:border-0 file:bg-slate-900 file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-white hover:file:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                    </div>
                  ) : null}
                </div>
              ) : null}
            </>
          )}
        </div>
      </div>
    </section>
  );
}
