'use client';

import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditDetailEnvelopeResponse,
  type AuditDetailResponse,
  type AuditEvidenceResponse,
} from '@auditdeck/api-client';
import {
  changedEngagementTerms,
  evaluateScopeWindow,
  EVIDENCE_FILE_INPUT_ACCEPT,
  extractRulesOfEngagementFromDetails,
  formatEvidenceByteSize,
  isRulesOfEngagementSigned,
  MAX_EVIDENCE_SIZE_BYTES,
  type RulesOfEngagement,
  type ScanKind,
} from '@auditdeck/core';

import {
  appendSourceIpLine,
  areAutomatedScanningDraftsEqual,
  AutomatedScanningFields,
  EMPTY_AUTOMATED_SCANNING_DRAFT,
  toAutomatedScanningFormDraft,
  toPatchAutomatedScanningPayload,
  toProposedAutomatedScanningInput,
  validateAutomatedScanningDraft,
  type AutomatedScanningFormDraft,
} from '../AutomatedScanningFields';
import {
  openProposedRulesOfEngagementDocument,
  revokeProposedRoeBlobUrl,
} from './open-proposed-roe-document';
import { AUDIT_STATUS_META } from './workspace-labels';

export interface RulesOfEngagementWorkspacePanelProps {
  readonly audit: AuditDetailResponse;
  readonly evidenceList: readonly AuditEvidenceResponse[];
  readonly isEditableAudit: boolean;
  readonly canUpdateAudit: boolean;
  readonly canManageEvidence: boolean;
  readonly onAuditEnvelopeUpdated: (envelope: AuditDetailEnvelopeResponse) => void;
  readonly onEvidenceCreated: (evidence: AuditEvidenceResponse) => void;
  readonly onReturnToChecklist: () => void;
  readonly onEditScopeAndDates?: (() => void) | undefined;
  readonly now?: Date | undefined;
  readonly scanSourceIp?: string | null | undefined;
  readonly availableScanKinds?: readonly ScanKind[] | undefined;
}

async function computeBrowserSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

function splitNonEmptyLines(text: string): string[] {
  return text
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter((line) => line.length > 0);
}

function readPentestBucket(
  objectiveDetails: Readonly<Record<string, unknown>>,
): Readonly<Record<string, unknown>> {
  const raw = Object.hasOwn(objectiveDetails, 'PENETRATION_SOCIAL_ENGINEERING')
    ? objectiveDetails['PENETRATION_SOCIAL_ENGINEERING']
    : null;
  if (typeof raw === 'object' && raw !== null && !Array.isArray(raw)) {
    return raw as Readonly<Record<string, unknown>>;
  }
  return {};
}

function formatTestApproach(raw: unknown): string {
  if (typeof raw !== 'string' || raw.trim().length === 0) {
    return 'Not specified';
  }
  switch (raw.trim()) {
    case 'BLACK_BOX':
      return 'Black-box (unauthenticated / zero prior knowledge)';
    case 'GREY_BOX':
      return 'Grey-box (scoped credentials & partial architecture)';
    case 'WHITE_BOX':
      return 'White-box (full source, architecture & privileged access)';
    default:
      return raw.trim();
  }
}

export interface RoeTermFieldsSnapshot {
  readonly allowedTechniquesText: string;
  readonly forbiddenTechniquesText: string;
  readonly testingWindows: string;
  readonly sourceIpsText: string;
  readonly emergencyStopContact: string;
  readonly dataHandling: string;
  readonly thirdPartyPermission: string;
  readonly stopConditions: string;
  readonly automatedScanning: AutomatedScanningFormDraft;
}

export function toRoeTermFieldsSnapshot(roe: RulesOfEngagement | null): RoeTermFieldsSnapshot {
  return {
    allowedTechniquesText: roe ? roe.allowedTechniques.join('\n') : '',
    forbiddenTechniquesText: roe ? roe.forbiddenTechniques.join('\n') : '',
    testingWindows: roe?.testingWindows ?? '',
    sourceIpsText: roe ? roe.sourceIps.join('\n') : '',
    emergencyStopContact: roe?.emergencyStopContact ?? '',
    dataHandling: roe?.dataHandling ?? '',
    thirdPartyPermission: roe?.thirdPartyPermission ?? '',
    stopConditions: roe?.stopConditions ?? '',
    automatedScanning: toAutomatedScanningFormDraft(roe?.automatedScanning),
  };
}

export function mergeRoeTermFieldsAfterServerRefresh(options: {
  readonly currentDraft: RoeTermFieldsSnapshot;
  readonly previousServer: RoeTermFieldsSnapshot;
  readonly nextServer: RoeTermFieldsSnapshot;
}): RoeTermFieldsSnapshot {
  const { currentDraft, previousServer, nextServer } = options;
  return {
    allowedTechniquesText:
      currentDraft.allowedTechniquesText === previousServer.allowedTechniquesText
        ? nextServer.allowedTechniquesText
        : currentDraft.allowedTechniquesText,
    forbiddenTechniquesText:
      currentDraft.forbiddenTechniquesText === previousServer.forbiddenTechniquesText
        ? nextServer.forbiddenTechniquesText
        : currentDraft.forbiddenTechniquesText,
    testingWindows:
      currentDraft.testingWindows === previousServer.testingWindows
        ? nextServer.testingWindows
        : currentDraft.testingWindows,
    sourceIpsText:
      currentDraft.sourceIpsText === previousServer.sourceIpsText
        ? nextServer.sourceIpsText
        : currentDraft.sourceIpsText,
    emergencyStopContact:
      currentDraft.emergencyStopContact === previousServer.emergencyStopContact
        ? nextServer.emergencyStopContact
        : currentDraft.emergencyStopContact,
    dataHandling:
      currentDraft.dataHandling === previousServer.dataHandling
        ? nextServer.dataHandling
        : currentDraft.dataHandling,
    thirdPartyPermission:
      currentDraft.thirdPartyPermission === previousServer.thirdPartyPermission
        ? nextServer.thirdPartyPermission
        : currentDraft.thirdPartyPermission,
    stopConditions:
      currentDraft.stopConditions === previousServer.stopConditions
        ? nextServer.stopConditions
        : currentDraft.stopConditions,
    automatedScanning: areAutomatedScanningDraftsEqual(
      currentDraft.automatedScanning,
      previousServer.automatedScanning,
    )
      ? nextServer.automatedScanning
      : currentDraft.automatedScanning,
  };
}

export function buildRulesOfEngagementPatchPayload(options: {
  readonly currentRoe: RulesOfEngagement | null;
  readonly draft: Omit<RoeTermFieldsSnapshot, 'automatedScanning'> & {
    readonly automatedScanning?: AutomatedScanningFormDraft | undefined;
    readonly signedBy: string;
    readonly signedDate: string;
    readonly documentEvidenceId: string;
  };
}): Record<string, unknown> {
  const { currentRoe, draft } = options;
  const allowedTechniques = splitNonEmptyLines(draft.allowedTechniquesText);
  const forbiddenTechniques = splitNonEmptyLines(draft.forbiddenTechniquesText);
  const sourceIps = splitNonEmptyLines(draft.sourceIpsText);
  const cleanWindows = draft.testingWindows.trim();
  const cleanStopContact = draft.emergencyStopContact.trim();
  const cleanDataHandling = draft.dataHandling.trim();
  const cleanThirdPartyPermission = draft.thirdPartyPermission.trim();
  const cleanStopConditions = draft.stopConditions.trim();

  const cleanSignedBy = draft.signedBy.trim();
  const cleanSignedDate = draft.signedDate.trim();
  const cleanDocId = draft.documentEvidenceId.trim();

  const storedSignedBy = (currentRoe?.signedBy ?? '').trim();
  const storedSignedDate = currentRoe?.signedDate ? currentRoe.signedDate.slice(0, 10).trim() : '';
  const storedDocId = (currentRoe?.documentEvidenceId ?? '').trim();

  const signatureFieldsChanged =
    cleanSignedBy !== storedSignedBy ||
    cleanSignedDate !== storedSignedDate ||
    cleanDocId !== storedDocId;

  const automatedScanningPatch = toPatchAutomatedScanningPayload(
    draft.automatedScanning ?? EMPTY_AUTOMATED_SCANNING_DRAFT,
    currentRoe?.automatedScanning,
  );

  return {
    allowedTechniques,
    forbiddenTechniques,
    ...(cleanWindows.length > 0
      ? { testingWindows: cleanWindows }
      : currentRoe?.testingWindows !== undefined
        ? { testingWindows: null }
        : {}),
    sourceIps,
    emergencyStopContact: cleanStopContact,
    dataHandling: cleanDataHandling,
    ...(cleanThirdPartyPermission.length > 0
      ? { thirdPartyPermission: cleanThirdPartyPermission }
      : currentRoe?.thirdPartyPermission !== undefined
        ? { thirdPartyPermission: null }
        : {}),
    ...(cleanStopConditions.length > 0
      ? { stopConditions: cleanStopConditions }
      : currentRoe?.stopConditions !== undefined
        ? { stopConditions: null }
        : {}),
    ...(automatedScanningPatch !== undefined ? { automatedScanning: automatedScanningPatch } : {}),
    ...(signatureFieldsChanged
      ? {
          signedBy: cleanSignedBy.length > 0 ? cleanSignedBy : null,
          signedDate: cleanSignedDate.length > 0 ? cleanSignedDate : null,
          documentEvidenceId: cleanDocId.length > 0 ? cleanDocId : null,
        }
      : {}),
  };
}

export function RulesOfEngagementWorkspacePanel({
  audit,
  evidenceList,
  isEditableAudit,
  canUpdateAudit,
  canManageEvidence,
  onAuditEnvelopeUpdated,
  onEvidenceCreated,
  onReturnToChecklist,
  onEditScopeAndDates,
  now,
  scanSourceIp,
  availableScanKinds,
}: RulesOfEngagementWorkspacePanelProps) {
  const pentestBucket = useMemo(
    () => readPentestBucket(audit.objectiveDetails),
    [audit.objectiveDetails],
  );
  const currentRoe = useMemo(
    () => extractRulesOfEngagementFromDetails(audit.objectiveDetails),
    [audit.objectiveDetails],
  );
  const roeSigned = useMemo(
    () => isRulesOfEngagementSigned(audit.objectiveDetails),
    [audit.objectiveDetails],
  );

  const [allowedTechniquesText, setAllowedTechniquesText] = useState(() =>
    currentRoe ? currentRoe.allowedTechniques.join('\n') : '',
  );
  const [forbiddenTechniquesText, setForbiddenTechniquesText] = useState(() =>
    currentRoe ? currentRoe.forbiddenTechniques.join('\n') : '',
  );
  const [testingWindows, setTestingWindows] = useState(() => currentRoe?.testingWindows ?? '');
  const [sourceIpsText, setSourceIpsText] = useState(() =>
    currentRoe ? currentRoe.sourceIps.join('\n') : '',
  );
  const [emergencyStopContact, setEmergencyStopContact] = useState(
    () => currentRoe?.emergencyStopContact ?? '',
  );
  const [dataHandling, setDataHandling] = useState(() => currentRoe?.dataHandling ?? '');
  const [thirdPartyPermission, setThirdPartyPermission] = useState(
    () => currentRoe?.thirdPartyPermission ?? '',
  );
  const [stopConditions, setStopConditions] = useState(() => currentRoe?.stopConditions ?? '');
  const [automatedScanningDraft, setAutomatedScanningDraft] = useState<AutomatedScanningFormDraft>(
    () => toAutomatedScanningFormDraft(currentRoe?.automatedScanning),
  );
  const [signedBy, setSignedBy] = useState(() => currentRoe?.signedBy ?? '');
  const [signedDate, setSignedDate] = useState(() =>
    currentRoe?.signedDate ? currentRoe.signedDate.slice(0, 10) : '',
  );
  const [documentEvidenceId, setDocumentEvidenceId] = useState(
    () => currentRoe?.documentEvidenceId ?? '',
  );

  const [clientNow, setClientNow] = useState<Date | null>(() => now ?? null);
  const [uploadingDoc, setUploadingDoc] = useState(false);
  const [downloadingDoc, setDownloadingDoc] = useState(false);
  const [printingChangedTerms, setPrintingChangedTerms] = useState(false);
  const [blockedPrint, setBlockedPrint] = useState<{
    readonly blobUrl: string;
    readonly termsKey: string;
  } | null>(null);
  const [savingRoe, setSavingRoe] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [noticeMessage, setNoticeMessage] = useState<string | null>(null);
  const fileInputRef = useRef<HTMLInputElement | null>(null);
  const blockedPrintUrlRef = useRef<string | null>(null);
  const prevRoeSignedRef = useRef(roeSigned);
  const lastAuditIdRef = useRef(audit.id);
  const lastServerTermsRef = useRef<RoeTermFieldsSnapshot>(toRoeTermFieldsSnapshot(currentRoe));

  useEffect(() => {
    setClientNow(now ?? new Date());
  }, [now]);

  useEffect(() => {
    const nextServer = toRoeTermFieldsSnapshot(currentRoe);
    if (lastAuditIdRef.current !== audit.id) {
      lastAuditIdRef.current = audit.id;
      lastServerTermsRef.current = nextServer;
      setAllowedTechniquesText(nextServer.allowedTechniquesText);
      setForbiddenTechniquesText(nextServer.forbiddenTechniquesText);
      setTestingWindows(nextServer.testingWindows);
      setSourceIpsText(nextServer.sourceIpsText);
      setEmergencyStopContact(nextServer.emergencyStopContact);
      setDataHandling(nextServer.dataHandling);
      setThirdPartyPermission(nextServer.thirdPartyPermission);
      setStopConditions(nextServer.stopConditions);
      setAutomatedScanningDraft(nextServer.automatedScanning);
    } else {
      const prevServer = lastServerTermsRef.current;
      lastServerTermsRef.current = nextServer;
      setAllowedTechniquesText((curr) =>
        curr === prevServer.allowedTechniquesText ? nextServer.allowedTechniquesText : curr,
      );
      setForbiddenTechniquesText((curr) =>
        curr === prevServer.forbiddenTechniquesText ? nextServer.forbiddenTechniquesText : curr,
      );
      setTestingWindows((curr) =>
        curr === prevServer.testingWindows ? nextServer.testingWindows : curr,
      );
      setSourceIpsText((curr) =>
        curr === prevServer.sourceIpsText ? nextServer.sourceIpsText : curr,
      );
      setEmergencyStopContact((curr) =>
        curr === prevServer.emergencyStopContact ? nextServer.emergencyStopContact : curr,
      );
      setDataHandling((curr) =>
        curr === prevServer.dataHandling ? nextServer.dataHandling : curr,
      );
      setThirdPartyPermission((curr) =>
        curr === prevServer.thirdPartyPermission ? nextServer.thirdPartyPermission : curr,
      );
      setStopConditions((curr) =>
        curr === prevServer.stopConditions ? nextServer.stopConditions : curr,
      );
      setAutomatedScanningDraft((curr) =>
        areAutomatedScanningDraftsEqual(curr, prevServer.automatedScanning)
          ? nextServer.automatedScanning
          : curr,
      );
    }

    // Signature fields always follow the server so cleared or replaced signatures reflect at once
    setSignedBy(currentRoe?.signedBy ?? '');
    setSignedDate(currentRoe?.signedDate ? currentRoe.signedDate.slice(0, 10) : '');
    setDocumentEvidenceId(currentRoe?.documentEvidenceId ?? '');

    if (prevRoeSignedRef.current && !roeSigned) {
      setNoticeMessage(null);
    }
    prevRoeSignedRef.current = roeSigned;
  }, [audit.id, currentRoe, roeSigned]);

  const canEditRoe = canUpdateAudit && isEditableAudit;
  const canUploadDoc = canManageEvidence && isEditableAudit;

  const selectedEvidence = useMemo(
    () =>
      documentEvidenceId.trim().length > 0
        ? (evidenceList.find((ev) => ev.id === documentEvidenceId.trim()) ?? null)
        : null,
    [documentEvidenceId, evidenceList],
  );

  const hasTestingDates = Boolean(
    audit.scope.windowStart &&
    audit.scope.windowStart.trim().length > 0 &&
    audit.scope.windowEnd &&
    audit.scope.windowEnd.trim().length > 0,
  );

  const effectiveNow = now ?? clientNow;
  const scopeWindowVerdict = useMemo(() => {
    if (!effectiveNow) {
      return { open: true } as const;
    }
    return evaluateScopeWindow(audit.scope, effectiveNow);
  }, [audit.scope, effectiveNow]);

  const unsavedMaterialTerms = useMemo(() => {
    if (!canEditRoe || !currentRoe) {
      return [];
    }
    const draftAutomatedScanning = automatedScanningDraft.enabled
      ? (toProposedAutomatedScanningInput(automatedScanningDraft) ?? {
          kinds: [...automatedScanningDraft.kinds],
          maxRequestsPerSecond: Number(automatedScanningDraft.maxRequestsPerSecond.trim()) || 10,
          ...(automatedScanningDraft.hoursEnabled
            ? {
                hours: {
                  timeZone: automatedScanningDraft.timeZone,
                  days: [...automatedScanningDraft.days],
                  from: automatedScanningDraft.from,
                  to: automatedScanningDraft.to,
                },
              }
            : {}),
        })
      : undefined;
    return changedEngagementTerms(
      {
        scope: audit.scope,
        objectiveDetails: audit.objectiveDetails,
      },
      {
        scope: audit.scope,
        testApproach:
          typeof pentestBucket['testApproach'] === 'string'
            ? pentestBucket['testApproach']
            : undefined,
        rulesOfEngagement: {
          allowedTechniques: splitNonEmptyLines(allowedTechniquesText),
          forbiddenTechniques: splitNonEmptyLines(forbiddenTechniquesText),
          testingWindows,
          sourceIps: splitNonEmptyLines(sourceIpsText),
          emergencyStopContact,
          dataHandling,
          thirdPartyPermission,
          stopConditions,
          ...(draftAutomatedScanning ? { automatedScanning: draftAutomatedScanning } : {}),
        },
      },
    );
  }, [
    canEditRoe,
    currentRoe,
    audit.scope,
    audit.objectiveDetails,
    pentestBucket,
    allowedTechniquesText,
    forbiddenTechniquesText,
    testingWindows,
    sourceIpsText,
    emergencyStopContact,
    dataHandling,
    thirdPartyPermission,
    stopConditions,
    automatedScanningDraft,
  ]);

  const hasUnsavedTermChangesForDocument = useMemo(() => {
    if (!canEditRoe || !currentRoe) {
      return false;
    }
    if (unsavedMaterialTerms.length > 0) {
      return true;
    }
    return emergencyStopContact.trim() !== currentRoe.emergencyStopContact.trim();
  }, [canEditRoe, currentRoe, unsavedMaterialTerms, emergencyStopContact]);

  const pendingChangedTerms = roeSigned ? unsavedMaterialTerms : [];

  const currentProposedTermsKey = useMemo(
    () =>
      JSON.stringify({
        scope: audit.scope,
        testApproach:
          typeof pentestBucket['testApproach'] === 'string' ? pentestBucket['testApproach'] : null,
        allowedTechniquesText,
        forbiddenTechniquesText,
        testingWindows,
        sourceIpsText,
        emergencyStopContact,
        dataHandling,
        thirdPartyPermission,
        stopConditions,
        automatedScanningDraft,
      }),
    [
      audit.scope,
      pentestBucket,
      allowedTechniquesText,
      forbiddenTechniquesText,
      testingWindows,
      sourceIpsText,
      emergencyStopContact,
      dataHandling,
      thirdPartyPermission,
      stopConditions,
      automatedScanningDraft,
    ],
  );

  const clearBlockedPrint = useCallback(() => {
    setBlockedPrint((prev) => {
      if (prev) {
        revokeProposedRoeBlobUrl(prev.blobUrl);
      }
      return null;
    });
  }, []);

  useEffect(() => {
    blockedPrintUrlRef.current = blockedPrint?.blobUrl ?? null;
  }, [blockedPrint]);

  useEffect(() => {
    return () => {
      revokeProposedRoeBlobUrl(blockedPrintUrlRef.current);
    };
  }, []);

  useEffect(() => {
    if (!blockedPrint) {
      return;
    }
    if (pendingChangedTerms.length === 0 || blockedPrint.termsKey !== currentProposedTermsKey) {
      revokeProposedRoeBlobUrl(blockedPrint.blobUrl);
      setBlockedPrint(null);
    }
  }, [blockedPrint, currentProposedTermsKey, pendingChangedTerms.length]);

  const activeBlockedPrintBlobUrl =
    blockedPrint &&
    pendingChangedTerms.length > 0 &&
    blockedPrint.termsKey === currentProposedTermsKey
      ? blockedPrint.blobUrl
      : null;

  const hasNewSignedDocumentSelected = useMemo(() => {
    const cleanDocId = documentEvidenceId.trim();
    const prevDocId = currentRoe?.documentEvidenceId ?? '';
    return (
      cleanDocId.length > 0 &&
      cleanDocId !== prevDocId &&
      signedBy.trim().length > 0 &&
      signedDate.trim().length > 0
    );
  }, [documentEvidenceId, currentRoe?.documentEvidenceId, signedBy, signedDate]);

  async function handleUploadSignedDocument(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUploadDoc) {
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);

    if (file.size === 0) {
      setErrorMessage('Signed rules of engagement document must not be empty.');
      event.target.value = '';
      return;
    }
    if (file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setErrorMessage(
        `Signed rules of engagement document exceeds maximum size of ${formatEvidenceByteSize(MAX_EVIDENCE_SIZE_BYTES)}.`,
      );
      event.target.value = '';
      return;
    }

    setUploadingDoc(true);
    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(buffer);

      const presigned = await apiClient.evidence.presign({
        auditId: audit.id,
        fileName: file.name,
        ...(file.type.trim().length > 0 ? { contentType: file.type.trim() } : {}),
        size: file.size,
        sha256,
        internalOnly: false,
      });

      const putResponse = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: buffer,
      });
      if (!putResponse.ok) {
        throw new Error(`Storage upload failed (status ${putResponse.status}).`);
      }

      const confirmed = await apiClient.evidence.confirm({
        uploadToken: presigned.uploadToken,
        internalOnly: false,
      });

      onEvidenceCreated(confirmed.evidence);
      const previousDocId = documentEvidenceId.trim();
      setDocumentEvidenceId(confirmed.evidence.id);
      if (confirmed.evidence.id !== previousDocId) {
        setSignedDate('');
      }
      setNoticeMessage(
        `Uploaded signed document "${confirmed.evidence.fileName}". Complete signer fields and signed date, then save to activate.`,
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload signed rules of engagement document right now.',
      );
    } finally {
      setUploadingDoc(false);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
    }
  }

  async function handleDownloadSignedDocument() {
    if (!selectedEvidence || downloadingDoc) {
      return;
    }
    setDownloadingDoc(true);
    setErrorMessage(null);
    try {
      const download = await apiClient.evidence.getDownloadUrl(selectedEvidence.id);
      window.open(download.downloadUrl, '_blank', 'noopener,noreferrer');
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to download signed rules of engagement document.',
      );
    } finally {
      setDownloadingDoc(false);
    }
  }

  async function handlePrintChangedTerms() {
    if (!canEditRoe || printingChangedTerms) {
      return;
    }

    const allowedTechniques = splitNonEmptyLines(allowedTechniquesText);
    const forbiddenTechniques = splitNonEmptyLines(forbiddenTechniquesText);
    const sourceIps = splitNonEmptyLines(sourceIpsText);
    const cleanWindows = testingWindows.trim();
    const cleanStopContact = emergencyStopContact.trim();
    const cleanDataHandling = dataHandling.trim();
    const cleanThirdPartyPermission = thirdPartyPermission.trim();
    const cleanStopConditions = stopConditions.trim();

    if (allowedTechniques.length === 0) {
      setErrorMessage('Enter at least one allowed technique before printing.');
      return;
    }
    if (cleanStopContact.length === 0) {
      setErrorMessage('Emergency stop contact is required before printing.');
      return;
    }
    if (cleanDataHandling.length === 0) {
      setErrorMessage('Data-handling rules are required before printing.');
      return;
    }
    if (audit.scope.inScope.length === 0) {
      setErrorMessage('Record at least one in-scope item before printing.');
      return;
    }
    const automatedScanningError = validateAutomatedScanningDraft(automatedScanningDraft);
    if (automatedScanningError) {
      setErrorMessage(automatedScanningError);
      return;
    }
    const proposedAutomatedScanning = toProposedAutomatedScanningInput(automatedScanningDraft);

    const printedTermsKey = currentProposedTermsKey;
    setErrorMessage(null);
    clearBlockedPrint();
    setPrintingChangedTerms(true);
    try {
      const result = await openProposedRulesOfEngagementDocument({
        auditId: audit.id,
        input: {
          scope: {
            inScope: [...audit.scope.inScope],
            outOfScope: [...audit.scope.outOfScope],
            ...(audit.scope.windowStart ? { windowStart: audit.scope.windowStart } : {}),
            ...(audit.scope.windowEnd ? { windowEnd: audit.scope.windowEnd } : {}),
          },
          rulesOfEngagement: {
            allowedTechniques,
            forbiddenTechniques,
            ...(cleanWindows.length > 0 ? { testingWindows: cleanWindows } : {}),
            sourceIps,
            emergencyStopContact: cleanStopContact,
            dataHandling: cleanDataHandling,
            ...(cleanThirdPartyPermission.length > 0
              ? { thirdPartyPermission: cleanThirdPartyPermission }
              : {}),
            ...(cleanStopConditions.length > 0 ? { stopConditions: cleanStopConditions } : {}),
            ...(proposedAutomatedScanning ? { automatedScanning: proposedAutomatedScanning } : {}),
          },
        },
        fallbackErrorMessage: 'Unable to open changed rules of engagement for signature right now.',
      });
      if (result.kind === 'error') {
        setErrorMessage(result.message);
      } else if (result.kind === 'popup_blocked') {
        setBlockedPrint({ blobUrl: result.blobUrl, termsKey: printedTermsKey });
      }
    } finally {
      setPrintingChangedTerms(false);
    }
  }

  async function handleSaveRulesOfEngagement(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditRoe) {
      return;
    }

    const allowedTechniques = splitNonEmptyLines(allowedTechniquesText);
    const cleanStopContact = emergencyStopContact.trim();
    const cleanDataHandling = dataHandling.trim();
    const cleanSignedBy = signedBy.trim();
    const cleanSignedDate = signedDate.trim();
    const cleanDocId = documentEvidenceId.trim();

    if (allowedTechniques.length === 0) {
      setErrorMessage('Enter at least one allowed technique.');
      return;
    }
    if (cleanStopContact.length === 0) {
      setErrorMessage('Emergency stop contact is required.');
      return;
    }
    if (cleanDataHandling.length === 0) {
      setErrorMessage('Data-handling rules are required.');
      return;
    }
    const automatedScanningError = validateAutomatedScanningDraft(automatedScanningDraft);
    if (automatedScanningError) {
      setErrorMessage(automatedScanningError);
      return;
    }
    if ((cleanSignedDate.length > 0 || cleanDocId.length > 0) && cleanSignedBy.length === 0) {
      setErrorMessage('Signer name and title are required when attaching a signed document.');
      return;
    }
    if (cleanDocId.length > 0 && cleanSignedDate.length === 0) {
      setErrorMessage('Signed date is required when attaching a signed document.');
      return;
    }

    setErrorMessage(null);
    setNoticeMessage(null);
    clearBlockedPrint();
    setSavingRoe(true);
    try {
      const nextRoe = buildRulesOfEngagementPatchPayload({
        currentRoe,
        draft: {
          allowedTechniquesText,
          forbiddenTechniquesText,
          testingWindows,
          sourceIpsText,
          emergencyStopContact,
          dataHandling,
          thirdPartyPermission,
          stopConditions,
          automatedScanning: automatedScanningDraft,
          signedBy,
          signedDate,
          documentEvidenceId,
        },
      });

      const updatedEnvelope = await apiClient.audits.update(audit.id, {
        objectiveDetails: {
          PENETRATION_SOCIAL_ENGINEERING: {
            rulesOfEngagement: nextRoe,
          },
        },
      });
      const savedRoe = extractRulesOfEngagementFromDetails(updatedEnvelope.audit.objectiveDetails);
      const savedTerms = toRoeTermFieldsSnapshot(savedRoe);
      lastServerTermsRef.current = savedTerms;
      setAllowedTechniquesText(savedTerms.allowedTechniquesText);
      setForbiddenTechniquesText(savedTerms.forbiddenTechniquesText);
      setTestingWindows(savedTerms.testingWindows);
      setSourceIpsText(savedTerms.sourceIpsText);
      setEmergencyStopContact(savedTerms.emergencyStopContact);
      setDataHandling(savedTerms.dataHandling);
      setThirdPartyPermission(savedTerms.thirdPartyPermission);
      setStopConditions(savedTerms.stopConditions);
      setAutomatedScanningDraft(savedTerms.automatedScanning);
      setSignedBy(savedRoe?.signedBy ?? '');
      setSignedDate(savedRoe?.signedDate ? savedRoe.signedDate.slice(0, 10) : '');
      setDocumentEvidenceId(savedRoe?.documentEvidenceId ?? '');
      prevRoeSignedRef.current = isRulesOfEngagementSigned(updatedEnvelope.audit.objectiveDetails);
      onAuditEnvelopeUpdated(updatedEnvelope);
      setNoticeMessage(
        isRulesOfEngagementSigned(updatedEnvelope.audit.objectiveDetails)
          ? 'Saved and signed rules of engagement.'
          : 'Saved draft rules of engagement. Upload the signed document and record signer details before starting the audit.',
      );
    } catch (err) {
      setErrorMessage(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to save rules of engagement right now.',
      );
    } finally {
      setSavingRoe(false);
    }
  }

  const documentUrl = `/api/v1/audits/${encodeURIComponent(audit.id)}/rules-of-engagement/html`;
  const statusLabelLower = AUDIT_STATUS_META[audit.status].label.toLowerCase();

  return (
    <section
      aria-label="Rules of engagement"
      data-testid="workspace-rules-of-engagement-panel"
      className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
    >
      <div className="flex flex-wrap items-start justify-between gap-3 border-b border-slate-200 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2.5">
            <h2 className="text-lg font-semibold text-slate-900">Rules of engagement</h2>
            <span
              data-testid="roe-status-badge"
              className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${
                roeSigned
                  ? 'border-emerald-300 bg-emerald-50 text-emerald-950'
                  : 'border-amber-300 bg-amber-50 text-amber-950'
              }`}
            >
              <span>{roeSigned ? 'Signed & verified' : 'Unsigned — blocks start'}</span>
            </span>
          </div>
          <p className="text-xs text-slate-700">
            Authorized testing techniques, emergency stop contact, data-handling rules, and signed
            authorization document required before starting the audit.
          </p>
        </div>

        <div className="flex flex-wrap items-center justify-end gap-2">
          {hasUnsavedTermChangesForDocument ? (
            <p
              role="status"
              data-testid="roe-unsaved-document-warning"
              className="rounded-lg border border-amber-300 bg-amber-50 px-2.5 py-1.5 text-xs font-medium text-amber-950"
            >
              This document shows the saved terms. Your unsaved changes are not included.
            </p>
          ) : null}
          {currentRoe ? (
            <a
              href={documentUrl}
              target="_blank"
              rel="noopener noreferrer"
              data-testid="roe-open-document-btn"
              className="inline-flex min-h-8 items-center rounded-lg border border-slate-300 bg-white px-3.5 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Open document for signature
            </a>
          ) : (
            <button
              type="button"
              disabled
              data-testid="roe-open-document-btn"
              title="Save the rules of engagement first"
              className="min-h-8 rounded-lg border border-slate-200 bg-slate-100 px-3.5 py-1.5 text-xs font-semibold text-slate-500"
            >
              Open document for signature
            </button>
          )}
          <button
            type="button"
            onClick={onReturnToChecklist}
            className="min-h-8 rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Back to checklist
          </button>
        </div>
      </div>

      {!scopeWindowVerdict.open ? (
        <div
          role="status"
          data-testid="roe-scope-window-warning"
          className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs font-medium text-amber-950"
        >
          {scopeWindowVerdict.reason === 'not_started'
            ? `Today is before the testing start date (${audit.scope.windowStart ?? ''}). Confirm authorization with the client before running any tests.`
            : `The testing end date (${audit.scope.windowEnd ?? ''}) has passed. Confirm a written extension before continuing any testing.`}
        </div>
      ) : null}

      <div className="grid gap-3 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs sm:grid-cols-3">
        <div>
          <p className="font-semibold text-slate-700">Test approach</p>
          <p data-testid="roe-test-approach" className="mt-0.5 font-medium text-slate-900">
            {formatTestApproach(pentestBucket['testApproach'])}
          </p>
        </div>
        <div>
          <p className="font-semibold text-slate-700">Start gate</p>
          <p className="mt-0.5 font-medium text-slate-900">
            {roeSigned
              ? hasTestingDates
                ? `Satisfied — signed by ${currentRoe?.signedBy ?? ''}`
                : `Signed by ${currentRoe?.signedBy ?? ''} — set testing dates to start`
              : 'Blocked until a signed document is attached'}
          </p>
        </div>
        <div>
          <p className="font-semibold text-slate-700">Signed document</p>
          <p className="mt-0.5 font-medium text-slate-900">
            {selectedEvidence ? selectedEvidence.fileName : 'No evidence document attached'}
          </p>
        </div>
      </div>

      <div
        data-testid="roe-scope-summary"
        className="space-y-3 rounded-xl border border-slate-200 bg-slate-50 p-4 text-xs"
      >
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-xs font-semibold text-slate-900">Scope and testing dates</h3>
            <p className="text-xs text-slate-600">
              Scope and testing dates are part of the signed engagement terms.
            </p>
          </div>
          {canEditRoe ? (
            <a
              href="#audit-scope-editor"
              data-testid="roe-edit-scope-link"
              onClick={(event) => {
                if (onEditScopeAndDates) {
                  event.preventDefault();
                  onEditScopeAndDates();
                }
              }}
              className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Edit scope and dates
            </a>
          ) : null}
        </div>

        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-4">
          <div>
            <p className="font-semibold text-slate-700">Testing start date</p>
            <p data-testid="roe-window-start" className="mt-0.5 font-medium text-slate-900">
              {audit.scope.windowStart ?? 'Not set'}
            </p>
          </div>
          <div>
            <p className="font-semibold text-slate-700">Testing end date</p>
            <p data-testid="roe-window-end" className="mt-0.5 font-medium text-slate-900">
              {audit.scope.windowEnd ?? 'Not set'}
            </p>
          </div>
          <div>
            <p className="font-semibold text-slate-700">In scope</p>
            {audit.scope.inScope.length > 0 ? (
              <ul
                data-testid="roe-in-scope-list"
                className="mt-0.5 list-disc space-y-0.5 pl-4 font-mono text-slate-900"
              >
                {audit.scope.inScope.map((entry, idx) => (
                  <li key={`${entry}-${idx}`} className="break-all">
                    {entry}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-0.5 text-slate-600">None recorded</p>
            )}
          </div>
          <div>
            <p className="font-semibold text-slate-700">Out of scope</p>
            {audit.scope.outOfScope.length > 0 ? (
              <ul
                data-testid="roe-out-of-scope-list"
                className="mt-0.5 list-disc space-y-0.5 pl-4 font-mono text-slate-900"
              >
                {audit.scope.outOfScope.map((entry, idx) => (
                  <li key={`${entry}-${idx}`} className="break-all">
                    {entry}
                  </li>
                ))}
              </ul>
            ) : (
              <p className="mt-0.5 text-slate-600">No explicit exclusions</p>
            )}
          </div>
        </div>
      </div>

      {errorMessage ? (
        <div
          role="alert"
          data-testid="roe-error-banner"
          className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2.5 text-xs font-medium text-rose-950"
        >
          {errorMessage}
        </div>
      ) : null}

      {noticeMessage ? (
        <div
          role="status"
          data-testid="roe-notice-banner"
          className="rounded-lg border border-emerald-300 bg-emerald-50 px-3.5 py-2.5 text-xs font-medium text-emerald-950"
        >
          {noticeMessage}
        </div>
      ) : null}

      <form
        data-testid="roe-form"
        onSubmit={(event) => void handleSaveRulesOfEngagement(event)}
        className="space-y-5"
      >
        <div className="grid gap-4 sm:grid-cols-2">
          <div>
            <label
              htmlFor="roe-allowed-techniques"
              className="block text-xs font-semibold text-slate-800"
            >
              Allowed techniques (one per line) <span className="text-rose-700">*</span>
            </label>
            <textarea
              id="roe-allowed-techniques"
              data-testid="roe-allowed-techniques-input"
              rows={3}
              disabled={!canEditRoe}
              value={allowedTechniquesText}
              onChange={(event) => setAllowedTechniquesText(event.target.value)}
              placeholder="e.g. Authenticated OWASP Top 10 web & API testing"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-forbidden-techniques"
              className="block text-xs font-semibold text-slate-800"
            >
              Forbidden techniques (one per line, optional)
            </label>
            <textarea
              id="roe-forbidden-techniques"
              data-testid="roe-forbidden-techniques-input"
              rows={3}
              disabled={!canEditRoe}
              value={forbiddenTechniquesText}
              onChange={(event) => setForbiddenTechniquesText(event.target.value)}
              placeholder="e.g. Volumetric denial of service (DoS/DDoS)"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-emergency-stop"
              className="block text-xs font-semibold text-slate-800"
            >
              Emergency stop contact <span className="text-rose-700">*</span>
            </label>
            <input
              id="roe-emergency-stop"
              data-testid="roe-emergency-stop-input"
              type="text"
              disabled={!canEditRoe}
              value={emergencyStopContact}
              onChange={(event) => setEmergencyStopContact(event.target.value)}
              placeholder="e.g. SOC Duty Lead (+1-555-0199 / soc@example.com)"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-testing-windows"
              className="block text-xs font-semibold text-slate-800"
            >
              Testing windows (optional)
            </label>
            <input
              id="roe-testing-windows"
              data-testid="roe-testing-windows-input"
              type="text"
              disabled={!canEditRoe}
              value={testingWindows}
              onChange={(event) => setTestingWindows(event.target.value)}
              placeholder="e.g. Mon–Fri 08:00–18:00 UTC"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label htmlFor="roe-source-ips" className="block text-xs font-semibold text-slate-800">
              Source IP addresses / CIDR ranges (one per line, optional)
            </label>
            <textarea
              id="roe-source-ips"
              data-testid="roe-source-ips-input"
              rows={2}
              disabled={!canEditRoe}
              value={sourceIpsText}
              onChange={(event) => setSourceIpsText(event.target.value)}
              placeholder="e.g. 198.51.100.24/32"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-data-handling"
              className="block text-xs font-semibold text-slate-800"
            >
              Data-handling &amp; destruction rules <span className="text-rose-700">*</span>
            </label>
            <textarea
              id="roe-data-handling"
              data-testid="roe-data-handling-input"
              rows={2}
              disabled={!canEditRoe}
              value={dataHandling}
              onChange={(event) => setDataHandling(event.target.value)}
              placeholder="e.g. Redact PII in screenshots and purge exploit artifacts within 7 days"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-third-party-permission"
              className="block text-xs font-semibold text-slate-800"
            >
              Third-party permission (optional)
            </label>
            <textarea
              id="roe-third-party-permission"
              data-testid="roe-third-party-permission-input"
              rows={2}
              disabled={!canEditRoe}
              value={thirdPartyPermission}
              onChange={(event) => setThirdPartyPermission(event.target.value)}
              placeholder="e.g. Hosting or cloud provider penetration testing authorization reference"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div>
            <label
              htmlFor="roe-stop-conditions"
              className="block text-xs font-semibold text-slate-800"
            >
              Stop conditions (optional)
            </label>
            <textarea
              id="roe-stop-conditions"
              data-testid="roe-stop-conditions-input"
              rows={2}
              disabled={!canEditRoe}
              value={stopConditions}
              onChange={(event) => setStopConditions(event.target.value)}
              placeholder="e.g. Stop immediately upon service degradation, unexpected data exposure, or emergency contact request"
              className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>
        </div>

        <AutomatedScanningFields
          idPrefix="roe"
          draft={automatedScanningDraft}
          onChange={setAutomatedScanningDraft}
          sourceIpsText={sourceIpsText}
          onAddSourceIp={(ip) => setSourceIpsText((curr) => appendSourceIpLine(curr, ip))}
          scanSourceIp={scanSourceIp}
          availableScanKinds={availableScanKinds}
          disabled={!canEditRoe}
        />

        <fieldset className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4">
          <legend className="px-1 text-xs font-semibold text-slate-900">
            Signed rules of engagement document &amp; authorization sign-off
          </legend>

          <div className="grid gap-4 sm:grid-cols-2">
            <div>
              <div className="flex flex-wrap items-center justify-between gap-2">
                <label
                  htmlFor="roe-document-upload"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Upload signed document (evidence)
                </label>
                {pendingChangedTerms.length > 0 && canEditRoe ? (
                  <button
                    type="button"
                    data-testid="roe-print-changed-terms-btn"
                    disabled={printingChangedTerms}
                    onClick={() => void handlePrintChangedTerms()}
                    className="min-h-7 rounded-lg border border-amber-400 bg-amber-50 px-2.5 py-1 text-xs font-semibold text-amber-950 hover:bg-amber-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {printingChangedTerms ? 'Opening…' : 'Print changed terms for signature'}
                  </button>
                ) : null}
              </div>
              <input
                ref={fileInputRef}
                id="roe-document-upload"
                data-testid="roe-document-upload-input"
                type="file"
                accept={EVIDENCE_FILE_INPUT_ACCEPT}
                disabled={!canUploadDoc || uploadingDoc}
                onChange={(event) => void handleUploadSignedDocument(event)}
                className="mt-1 block w-full text-xs text-slate-700 file:mr-3 file:min-h-7 file:rounded-lg file:border file:border-slate-300 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-slate-800 hover:file:bg-slate-100 disabled:opacity-50"
              />
              {uploadingDoc ? (
                <p className="mt-1 text-xs font-medium text-slate-700">
                  Uploading signed document…
                </p>
              ) : null}
              {activeBlockedPrintBlobUrl ? (
                <p
                  role="status"
                  data-testid="roe-print-popup-blocked"
                  className="mt-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs font-medium text-amber-950"
                >
                  Your browser blocked opening the document automatically.{' '}
                  <a
                    href={activeBlockedPrintBlobUrl}
                    target="_blank"
                    data-testid="roe-print-fallback-link"
                    className="font-semibold text-amber-950 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    Open changed terms document
                  </a>
                </p>
              ) : null}
            </div>

            <div>
              <label
                htmlFor="roe-document-evidence-select"
                className="block text-xs font-semibold text-slate-800"
              >
                Signed evidence document
              </label>
              <div className="mt-1 flex items-center gap-2">
                <select
                  id="roe-document-evidence-select"
                  data-testid="roe-document-evidence-select"
                  disabled={!canEditRoe}
                  value={documentEvidenceId}
                  onChange={(event) => {
                    const nextDocId = event.target.value;
                    if (nextDocId.trim() !== documentEvidenceId.trim()) {
                      setSignedDate('');
                    }
                    setDocumentEvidenceId(nextDocId);
                  }}
                  className="block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <option value="">Select uploaded signed evidence…</option>
                  {evidenceList.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.fileName} ({formatEvidenceByteSize(ev.size)})
                    </option>
                  ))}
                </select>
                {selectedEvidence ? (
                  <button
                    type="button"
                    data-testid="roe-document-download-btn"
                    disabled={downloadingDoc}
                    onClick={() => void handleDownloadSignedDocument()}
                    className="min-h-8 shrink-0 rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {downloadingDoc ? 'Opening…' : 'Download'}
                  </button>
                ) : null}
              </div>
            </div>

            <div>
              <label htmlFor="roe-signed-by" className="block text-xs font-semibold text-slate-800">
                Signed by (name &amp; title)
              </label>
              <input
                id="roe-signed-by"
                data-testid="roe-signed-by-input"
                type="text"
                disabled={!canEditRoe}
                value={signedBy}
                onChange={(event) => setSignedBy(event.target.value)}
                placeholder="e.g. Dana Director, VP Security"
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="roe-signed-date"
                className="block text-xs font-semibold text-slate-800"
              >
                Signed date
              </label>
              <input
                id="roe-signed-date"
                data-testid="roe-signed-date-input"
                type="date"
                disabled={!canEditRoe}
                value={signedDate}
                onChange={(event) => setSignedDate(event.target.value)}
                className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>
        </fieldset>

        {pendingChangedTerms.length > 0 ? (
          <div
            role="status"
            data-testid="roe-material-change-warning"
            className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs font-medium text-amber-950"
          >
            {audit.status === 'DRAFT'
              ? hasNewSignedDocumentSelected
                ? 'Signed terms have changed. Saving will record the newly uploaded signed document for these updated terms.'
                : 'Signed terms have changed. Saving in draft will remove the current signature until a newly signed document is uploaded.'
              : hasNewSignedDocumentSelected
                ? 'Signed terms have changed. Saving will replace the signature with the newly uploaded signed document.'
                : 'Signed terms have changed. A newly signed document is required to save this change once the audit is in progress.'}
          </div>
        ) : null}

        {canEditRoe ? (
          <div className="flex items-center justify-end gap-3 border-t border-slate-200 pt-4">
            <button
              type="submit"
              data-testid="roe-save-btn"
              disabled={savingRoe || uploadingDoc}
              className="min-h-9 rounded-lg bg-brand px-4 py-2 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {savingRoe ? 'Saving…' : 'Save rules of engagement'}
            </button>
          </div>
        ) : (
          <p className="text-xs text-slate-600">
            {isEditableAudit
              ? 'Only an Owner or Lead Auditor can modify or sign the rules of engagement.'
              : `Rules of engagement are read-only while the audit is ${statusLabelLower}.`}
          </p>
        )}
      </form>
    </section>
  );
}
