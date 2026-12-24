'use client';

import Link from 'next/link';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type ActionOwnerMemberResponse,
  type AssetResponse,
  type AssignableMemberResponse,
  type AttackStepResponse,
  type AuditActionResponse,
  type AuditActivityEntryResponse,
  type AuditCommentResponse,
  type AuditControlsEnvelopeResponse,
  type AuditDetailEnvelopeResponse,
  type AuditDetailResponse,
  type AuditEvidenceResponse,
  type AuditFindingResponse,
  type AuditFrameworkControlsResponse,
  type AuditGateSnapshotResponse,
  type AuditItemResponse,
  type AuditResponderInvitationResponse,
  type AuditResponderResponse,
  type CorrectiveActionPlanResponse,
  type EvidenceRequestResponse,
  type OverrideAuditControlResponse,
  type PublishAuditReportResponse,
  type RetestItemResponse,
  type RiskEntryResponse,
  type ScheduledAuditResponse,
  type SeCampaignResponse,
  type TimelineEntryResponse,
} from '@auditdeck/api-client';
import {
  buildChecklistSections,
  buildDraftFindingFromItem,
  can,
  changedEngagementTerms,
  computeAuditComplianceControls,
  countWorkspaceFilterMatches,
  coverage,
  describeAuditActivityEntry,
  doesProfileIncludeAssetRegister,
  doesProfileIncludeAttackNarrative,
  doesProfileIncludeAuditeeResponses,
  doesProfileIncludeEvidenceRequests,
  doesProfileIncludeOpinion,
  doesProfileIncludeRiskRegister,
  doesProfileIncludeRulesOfEngagement,
  doesProfileIncludeSeCampaigns,
  doesProfileIncludeTimeline,
  doesProfileIncludeTriggerEvent,
  doesProfileRequireIndependenceDeclaration,
  doesProfileRequireSignedRulesOfEngagement,
  doesProfileSupportAuditResponders,
  enqueueItemPatch,
  evaluatePublishGate,
  EVIDENCE_FILE_INPUT_ACCEPT,
  extractAuditRiskAppetite,
  extractProfileDeadlineInfo,
  extractRulesOfEngagementFromDetails,
  filterWorkspaceItems,
  formatEvidenceByteSize,
  getPermittedNextAuditStatuses,
  isAuditChecklistEditable,
  isRulesOfEngagementSigned,
  MAX_EVIDENCE_SIZE_BYTES,
  progress,
  removeDeliveredItemPatch,
  resolveWorkspaceKeyAction,
  RiskLevelValues,
  selectAdjacentItemId,
  type AuditStatus,
  type ComplianceControlOverrideSource,
  type ComplianceFrameworkSource,
  type ComputedAuditControlMappedItem,
  type DraftFindingPrefill,
  type GateRiskEntryInput,
  type ItemPatchQueueEntry,
  type ItemResult,
  type ModuleKey,
  type QueuedItemPatch,
  type ResolvedProfile,
  type RiskLevel,
  type RiskMatrixCellSelection,
  type Role,
  type ScannerName,
  type SlaDays,
  type WorkspaceItemFilter,
} from '@auditdeck/core';

import { TARGET_TYPE_LABELS } from '../../targets/TargetFormFields';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  SEVERITY_BADGE_META,
} from '../../templates/template-labels';
import { ActionsWorkspacePanel } from './ActionsWorkspacePanel';
import { AssetsWorkspacePanel } from './AssetsWorkspacePanel';
import { AttackNarrativeWorkspacePanel } from './AttackNarrativeWorkspacePanel';
import { AuditRespondersManagerPanel } from './AuditRespondersManagerPanel';
import { ControlsWorkspacePanel } from './ControlsWorkspacePanel';
import { CorrectiveActionPlansWorkspacePanel } from './CorrectiveActionPlansWorkspacePanel';
import { EventTriggerWorkspacePanel } from './EventTriggerWorkspacePanel';
import { EvidenceRequestsWorkspacePanel } from './EvidenceRequestsWorkspacePanel';
import { ExternalAuditOpinionWorkspacePanel } from './ExternalAuditOpinionWorkspacePanel';
import { FindingsWorkspacePanel } from './FindingsWorkspacePanel';
import {
  openProposedRulesOfEngagementDocument,
  revokeProposedRoeBlobUrl,
} from './open-proposed-roe-document';
import { ReportWorkspacePanel } from './ReportWorkspacePanel';
import {
  isRetestItemDraftDirty,
  RetestWorkspacePanel,
  toSavedRetestItemDraft,
  type RetestItemDraft,
  type RetestItemDraftChange,
} from './RetestWorkspacePanel';
import { RiskMatrixWorkspacePanel } from './RiskMatrixWorkspacePanel';
import { RiskRegisterWorkspacePanel } from './RiskRegisterWorkspacePanel';
import { RulesOfEngagementWorkspacePanel } from './RulesOfEngagementWorkspacePanel';
import { SeCampaignsWorkspacePanel } from './SeCampaignsWorkspacePanel';
import { TimelineWorkspacePanel } from './TimelineWorkspacePanel';
import {
  AUDIT_STATUS_META,
  DEADLINE_STATUS_META,
  getAuditTransitionButtonLabel,
  ITEM_RESULT_META,
  MODULE_KEY_DESCRIPTORS,
  PRIMARY_RESULT_SHORTCUT_BUTTONS,
  WORKSPACE_FILTER_OPTIONS,
} from './workspace-labels';

export interface AuditWorkspaceClientProps {
  readonly audit: AuditDetailResponse;
  readonly profile: ResolvedProfile;
  readonly initialGateSnapshot: AuditGateSnapshotResponse;
  /** The part of the workspace that the link to this page asked for. */
  readonly linkedView?: 'findings' | 'rules' | 'scope' | undefined;
  readonly linkedScanner?: ScannerName | null | undefined;
  readonly initialItems: readonly AuditItemResponse[];
  readonly initialFindings: readonly AuditFindingResponse[];
  readonly initialActions: readonly AuditActionResponse[];
  readonly initialFollowUps?: readonly ScheduledAuditResponse[] | undefined;
  readonly initialComments: readonly AuditCommentResponse[];
  readonly initialEvidence: readonly AuditEvidenceResponse[];
  readonly initialActivity: readonly AuditActivityEntryResponse[];
  readonly initialControlsEnvelope?: AuditControlsEnvelopeResponse | null | undefined;
  readonly initialEvidenceRequests?: readonly EvidenceRequestResponse[] | undefined;
  readonly initialCorrectiveActionPlans?: readonly CorrectiveActionPlanResponse[] | undefined;
  readonly initialAttackSteps?: readonly AttackStepResponse[] | undefined;
  readonly initialSeCampaigns?: readonly SeCampaignResponse[] | undefined;
  readonly initialRetestItems?: readonly RetestItemResponse[] | undefined;
  readonly initialAssets?: readonly AssetResponse[] | undefined;
  readonly initialRisks?: readonly RiskEntryResponse[] | undefined;
  readonly initialTimeline?: readonly TimelineEntryResponse[] | undefined;
  readonly initialResponders?: readonly AuditResponderResponse[] | undefined;
  readonly initialPendingResponderInvitations?:
    readonly AuditResponderInvitationResponse[] | undefined;
  readonly assignableMembers: readonly AssignableMemberResponse[];
  readonly actionOwnerMembers: readonly ActionOwnerMemberResponse[];
  readonly slaDays: SlaDays;
  readonly reauditMonths?: number | undefined;
  readonly currentUser: {
    readonly id: string;
    readonly name: string;
  };
  readonly actorRole: Role;
  readonly isAssignedToAudit: boolean;
  readonly canUpdateItems: boolean;
  readonly canCreateCustomItems: boolean;
  readonly canCreateComments: boolean;
  readonly canUploadEvidence: boolean;
  readonly canCreateFindings: boolean;
  readonly canUpdateFindings: boolean;
  readonly canDeleteFindings: boolean;
  readonly canVerifyFindings: boolean;
  readonly canManageActions: boolean;
  readonly canUpdateActionStatus: boolean;
  readonly canManageFollowUps?: boolean | undefined;
  readonly canCreateAudit?: boolean | undefined;
  readonly canAssignAuditors: boolean;
  readonly canUpdateAudit: boolean;
  readonly canRecordOpinion?: boolean | undefined;
  readonly canOverrideControls?: boolean | undefined;
  readonly canManageEvidenceRequests?: boolean | undefined;
  readonly canShareFindingsWithAuditee?: boolean | undefined;
  readonly canDecideCaps?: boolean | undefined;
  readonly canManageAttackSteps?: boolean | undefined;
  readonly canManageSeCampaigns?: boolean | undefined;
  readonly canManageAssets?: boolean | undefined;
  readonly canManageRisks?: boolean | undefined;
  readonly canAcceptRisks?: boolean | undefined;
  readonly canManageTimeline?: boolean | undefined;
  readonly canManageRetest?: boolean | undefined;
  readonly canTransitionAudit: boolean;
  readonly scanSourceIp?: string | null | undefined;
}

type WorkspaceTopView =
  | 'retest'
  | 'checklist'
  | 'findings'
  | 'risk-matrix'
  | 'next-steps'
  | 'opinion'
  | 'report'
  | 'activity';
type MobilePaneKey = 'areas' | 'detail';

const RESULT_TEXT_CLASS: Readonly<Record<ItemResult, string>> = {
  PASS: 'text-emerald-800',
  FAIL: 'text-rose-800',
  PARTIAL: 'text-amber-900',
  NA: 'text-slate-600',
  NEEDS_REVIEW: 'text-brand',
  NOT_STARTED: 'text-slate-600',
};

const NOTES_AUTOSAVE_DEBOUNCE_MS = 500;
const OFFLINE_AUTO_RETRY_MS = 2_500;

async function computeBrowserSha256Hex(buffer: ArrayBuffer): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', buffer);
  const bytes = new Uint8Array(digest);
  let hex = '';
  for (const byte of bytes) {
    hex += byte.toString(16).padStart(2, '0');
  }
  return hex;
}

function formatTestedTimestamp(isoTimestamp: string | null): string | null {
  if (!isoTimestamp) {
    return null;
  }
  const parsed = new Date(isoTimestamp);
  if (Number.isNaN(parsed.getTime())) {
    return null;
  }
  return parsed.toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}

function extractComplianceSourcesFromFrameworks(
  frameworks: readonly AuditFrameworkControlsResponse[],
): {
  readonly frameworkSources: readonly ComplianceFrameworkSource[];
  readonly overrides: readonly ComplianceControlOverrideSource[];
} {
  const frameworkSources: ComplianceFrameworkSource[] = frameworks.map((fw) => ({
    id: fw.id,
    key: fw.key,
    name: fw.name,
    kind: fw.kind,
    version: fw.version,
    controls: fw.controls.map((c) => ({
      id: c.frameworkControlId,
      controlId: c.controlId,
      title: c.title,
    })),
  }));

  const overrides: ComplianceControlOverrideSource[] = frameworks.flatMap((fw) =>
    fw.controls.map((c) => ({
      id: c.controlStatusId,
      frameworkControlId: c.frameworkControlId,
      overrideStatus: c.overrideStatus,
      overrideJustification: c.overrideJustification,
      overriddenBy: c.overriddenBy,
    })),
  );

  return {
    frameworkSources,
    overrides,
  };
}

function compositeAreaId(templateKey: string, areaKey: string): string {
  return `${templateKey}::${areaKey}`;
}

export function AuditWorkspaceClient({
  audit,
  profile,
  initialGateSnapshot,
  linkedView,
  linkedScanner = null,
  initialItems,
  initialFindings,
  initialActions,
  initialFollowUps = [],
  initialComments,
  initialEvidence,
  initialActivity,
  initialControlsEnvelope = null,
  initialEvidenceRequests = [],
  initialCorrectiveActionPlans = [],
  initialAttackSteps = [],
  initialSeCampaigns = [],
  initialRetestItems = [],
  initialAssets = [],
  initialRisks = [],
  initialTimeline = [],
  initialResponders = [],
  initialPendingResponderInvitations = [],
  assignableMembers,
  actionOwnerMembers,
  slaDays,
  reauditMonths,
  currentUser,
  actorRole,
  isAssignedToAudit,
  canUpdateItems,
  canCreateCustomItems,
  canCreateComments,
  canUploadEvidence,
  canCreateFindings,
  canUpdateFindings,
  canDeleteFindings,
  canVerifyFindings,
  canManageActions,
  canUpdateActionStatus,
  canManageFollowUps = false,
  canCreateAudit = false,
  canAssignAuditors,
  canUpdateAudit,
  canRecordOpinion,
  canOverrideControls,
  canManageEvidenceRequests,
  canShareFindingsWithAuditee,
  canDecideCaps,
  canManageAttackSteps,
  canManageSeCampaigns,
  canManageAssets,
  canManageRisks,
  canAcceptRisks,
  canManageTimeline,
  canManageRetest,
  canTransitionAudit,
  scanSourceIp,
}: AuditWorkspaceClientProps) {
  const [currentAudit, setCurrentAudit] = useState<AuditDetailResponse>(audit);
  const [gateSnapshot, setGateSnapshot] = useState<AuditGateSnapshotResponse>(initialGateSnapshot);
  const [items, setItems] = useState<readonly AuditItemResponse[]>(initialItems);
  const [findings, setFindings] = useState<readonly AuditFindingResponse[]>(initialFindings);
  const [actions, setActions] = useState<readonly AuditActionResponse[]>(initialActions);
  const [followUps, setFollowUps] = useState<readonly ScheduledAuditResponse[]>(initialFollowUps);
  const [comments, setComments] = useState<readonly AuditCommentResponse[]>(initialComments);
  const [evidenceList, setEvidenceList] =
    useState<readonly AuditEvidenceResponse[]>(initialEvidence);
  const [activityEntries, setActivityEntries] =
    useState<readonly AuditActivityEntryResponse[]>(initialActivity);
  const [refreshingActivity, setRefreshingActivity] = useState(false);

  const initialComplianceState = useMemo(
    () =>
      initialControlsEnvelope
        ? extractComplianceSourcesFromFrameworks(initialControlsEnvelope.frameworks)
        : null,
    [initialControlsEnvelope],
  );
  const [complianceFrameworkSources, setComplianceFrameworkSources] = useState<
    readonly ComplianceFrameworkSource[]
  >(() => initialComplianceState?.frameworkSources ?? []);
  const [controlOverrides, setControlOverrides] = useState<
    readonly ComplianceControlOverrideSource[]
  >(() => initialComplianceState?.overrides ?? []);
  const [hasLoadedControlsOnce, setHasLoadedControlsOnce] = useState<boolean>(
    () => initialControlsEnvelope !== null,
  );
  const [loadingControls, setLoadingControls] = useState(false);
  const [controlsLoadError, setControlsLoadError] = useState<string | null>(null);

  const [evidenceRequests, setEvidenceRequests] =
    useState<readonly EvidenceRequestResponse[]>(initialEvidenceRequests);
  const [correctiveActionPlans, setCorrectiveActionPlans] = useState<
    readonly CorrectiveActionPlanResponse[]
  >(initialCorrectiveActionPlans);
  const [attackSteps, setAttackSteps] = useState<readonly AttackStepResponse[]>(initialAttackSteps);
  const [seCampaigns, setSeCampaigns] = useState<readonly SeCampaignResponse[]>(initialSeCampaigns);
  const [retestItems, setRetestItems] = useState<readonly RetestItemResponse[]>(initialRetestItems);
  const retestItemsRef = useRef<readonly RetestItemResponse[]>(retestItems);
  retestItemsRef.current = retestItems;
  const [retestDraftsById, setRetestDraftsById] = useState<
    Readonly<Record<string, RetestItemDraft>>
  >({});
  const [retestUploadingById, setRetestUploadingById] = useState<Readonly<Record<string, boolean>>>(
    {},
  );
  const [executiveSummaryDraft, setExecutiveSummaryDraft] = useState<string | null>(null);
  const [savedExecutiveSummaryOverview, setSavedExecutiveSummaryOverview] = useState<
    string | null | undefined
  >(undefined);
  const [assets, setAssets] = useState<readonly AssetResponse[]>(initialAssets);
  const [risks, setRisks] = useState<readonly RiskEntryResponse[]>(initialRisks);
  const [timelineEntries, setTimelineEntries] =
    useState<readonly TimelineEntryResponse[]>(initialTimeline);
  const [auditResponders, setAuditResponders] =
    useState<readonly AuditResponderResponse[]>(initialResponders);
  const [pendingResponderInvitations, setPendingResponderInvitations] = useState<
    readonly AuditResponderInvitationResponse[]
  >(initialPendingResponderInvitations);
  const [respondersPanelOpen, setRespondersPanelOpen] = useState(false);

  const [activeTopView, setActiveTopView] = useState<WorkspaceTopView>(() =>
    linkedView === 'findings' ? 'findings' : initialRetestItems.length > 0 ? 'retest' : 'checklist',
  );
  const [activeModuleKey, setActiveModuleKey] = useState<ModuleKey | null>(() =>
    linkedView === 'rules' && profile.modules.includes('rules_of_engagement')
      ? 'rules_of_engagement'
      : null,
  );
  const [scannerFilter, setScannerFilter] = useState<ScannerName | null>(linkedScanner);
  const [activeFilter, setActiveFilter] = useState<WorkspaceItemFilter>('ALL');
  const [mobilePane, setMobilePane] = useState<MobilePaneKey>('areas');
  const [findingPromptDismissedForItem, setFindingPromptDismissedForItem] = useState<string | null>(
    null,
  );
  const [pendingFindingDraft, setPendingFindingDraft] = useState<{
    readonly prefill: DraftFindingPrefill;
    readonly sourceItemKey: string;
  } | null>(null);
  const [focusedFindingId, setFocusedFindingId] = useState<string | null>(null);
  const [matrixCellFilter, setMatrixCellFilter] = useState<RiskMatrixCellSelection | null>(null);

  // Assignees inline management state (FR-31 / PLAN 4.5)
  const [assigneesPanelOpen, setAssigneesPanelOpen] = useState(false);
  const [selectedAssigneeIds, setSelectedAssigneeIds] = useState<readonly string[]>(() =>
    audit.assignees.map((u) => u.id),
  );
  const [savingAssignees, setSavingAssignees] = useState(false);
  const [assigneesError, setAssigneesError] = useState<string | null>(null);

  // Deferred engagement authorization inline form state (FR-11 / PLAN 4.5)
  const [authFormOpen, setAuthFormOpen] = useState(false);
  const [authName, setAuthName] = useState('');
  const [authRole, setAuthRole] = useState('');
  const [authDate, setAuthDate] = useState(() => new Date().toISOString().slice(0, 10));
  const [authDocumentEvidenceId, setAuthDocumentEvidenceId] = useState('');
  const [savingAuthorization, setSavingAuthorization] = useState(false);
  const [authorizationError, setAuthorizationError] = useState<string | null>(null);

  // Engagement scope & testing dates inline editor state (FR-111 / PENTEST-SPEC 10.2)
  const [scopePanelOpen, setScopePanelOpen] = useState(linkedView === 'scope');
  const [scopeInScopeText, setScopeInScopeText] = useState(() => audit.scope.inScope.join('\n'));
  const [scopeOutOfScopeText, setScopeOutOfScopeText] = useState(() =>
    audit.scope.outOfScope.join('\n'),
  );
  const [scopeWindowStart, setScopeWindowStart] = useState(() =>
    audit.scope.windowStart ? audit.scope.windowStart.slice(0, 10) : '',
  );
  const [scopeWindowEnd, setScopeWindowEnd] = useState(() =>
    audit.scope.windowEnd ? audit.scope.windowEnd.slice(0, 10) : '',
  );
  const [scopeWindowStartTouched, setScopeWindowStartTouched] = useState(false);
  const [scopeWindowEndTouched, setScopeWindowEndTouched] = useState(false);
  const [scopeReplacementDocId, setScopeReplacementDocId] = useState('');
  const [scopeReplacementSignedBy, setScopeReplacementSignedBy] = useState('');
  const [scopeReplacementSignedDate, setScopeReplacementSignedDate] = useState('');
  const [uploadingScopeReplacementDoc, setUploadingScopeReplacementDoc] = useState(false);
  const [printingChangedScopeTerms, setPrintingChangedScopeTerms] = useState(false);
  const [scopeBlockedPrint, setScopeBlockedPrint] = useState<{
    readonly blobUrl: string;
    readonly termsKey: string;
  } | null>(null);
  const [savingScope, setSavingScope] = useState(false);
  const [scopeError, setScopeError] = useState<string | null>(null);
  const scopeFormRef = useRef<HTMLFormElement | null>(null);
  const scopeInScopeInputRef = useRef<HTMLTextAreaElement | null>(null);
  const scopeReplacementFileInputRef = useRef<HTMLInputElement | null>(null);
  const scopeBlockedPrintUrlRef = useRef<string | null>(null);

  const currentScopeProposedTermsKey = useMemo(
    () =>
      JSON.stringify({
        scopeInScopeText,
        scopeOutOfScopeText,
        scopeWindowStart,
        scopeWindowEnd,
        scopeWindowStartTouched,
        scopeWindowEndTouched,
        savedScope: currentAudit.scope,
        objectiveDetails: currentAudit.objectiveDetails,
      }),
    [
      scopeInScopeText,
      scopeOutOfScopeText,
      scopeWindowStart,
      scopeWindowEnd,
      scopeWindowStartTouched,
      scopeWindowEndTouched,
      currentAudit.scope,
      currentAudit.objectiveDetails,
    ],
  );

  const clearScopeBlockedPrint = useCallback(() => {
    setScopeBlockedPrint((prev) => {
      if (prev) {
        revokeProposedRoeBlobUrl(prev.blobUrl);
      }
      return null;
    });
  }, []);

  // Status transition state (FR-31 / PLAN 4.5)
  const [transitioningToStatus, setTransitioningToStatus] = useState<AuditStatus | null>(null);
  const [transitionError, setTransitionError] = useState<string | null>(null);

  // Custom item inline form state (FR-35)
  const [customItemFormOpen, setCustomItemFormOpen] = useState(false);
  const [customTitle, setCustomTitle] = useState('');
  const [customSeverity, setCustomSeverity] = useState<RiskLevel>('MEDIUM');
  const [customWhy, setCustomWhy] = useState('');
  const [customHowToTest, setCustomHowToTest] = useState('');
  const [customPassCriteria, setCustomPassCriteria] = useState('');
  const [creatingCustomItem, setCreatingCustomItem] = useState(false);
  const [customItemError, setCustomItemError] = useState<string | null>(null);

  // Item comment form state (FR-36)
  const [commentDraft, setCommentDraft] = useState('');
  const [postingComment, setPostingComment] = useState(false);
  const [commentError, setCommentError] = useState<string | null>(null);

  // Item evidence upload, visibility toggle & download state (FR-33 / PLAN 4.4)
  const [uploadInternalOnly, setUploadInternalOnly] = useState(false);
  const [uploadingEvidence, setUploadingEvidence] = useState(false);
  const [evidenceError, setEvidenceError] = useState<string | null>(null);
  const [togglingEvidenceId, setTogglingEvidenceId] = useState<string | null>(null);
  const [downloadingEvidenceId, setDownloadingEvidenceId] = useState<string | null>(null);
  const evidenceFileInputRef = useRef<HTMLInputElement | null>(null);

  const canEditChecklist = canUpdateItems && isAuditChecklistEditable(currentAudit.status);
  const canAddCustomItems = canCreateCustomItems && isAuditChecklistEditable(currentAudit.status);
  const canPostComments = canCreateComments && currentAudit.status !== 'ARCHIVED';
  const canManageEvidence = canUploadEvidence && isAuditChecklistEditable(currentAudit.status);
  const canEditAssignees =
    canAssignAuditors && currentAudit.status !== 'CLOSED' && currentAudit.status !== 'ARCHIVED';
  const canRecordAuthorization =
    canUpdateAudit && !currentAudit.authorization && isAuditChecklistEditable(currentAudit.status);
  const hasUnsavedExecutiveSummary =
    can(actorRole, 'audit.publish') &&
    isAuditChecklistEditable(currentAudit.status) &&
    executiveSummaryDraft !== null &&
    executiveSummaryDraft !== (savedExecutiveSummaryOverview ?? '');

  const sections = useMemo(
    () =>
      buildChecklistSections(
        currentAudit.templates.map((tpl) => tpl.content),
        items,
      ),
    [currentAudit.templates, items],
  );

  const checklistProgress = useMemo(() => progress(items), [items]);

  const effectiveIsAssigned = useMemo(
    () =>
      isAssignedToAudit ||
      currentAudit.lead.id === currentUser.id ||
      currentAudit.assignees.some((u) => u.id === currentUser.id),
    [isAssignedToAudit, currentAudit.lead.id, currentAudit.assignees, currentUser.id],
  );

  const filterCtx = useMemo(
    () => ({
      currentUserId: currentUser.id,
      isAssignedToAudit: effectiveIsAssigned,
    }),
    [currentUser.id, effectiveIsAssigned],
  );

  const filterCounts = useMemo(
    () => countWorkspaceFilterMatches(items, filterCtx),
    [items, filterCtx],
  );

  const allAreasFlat = useMemo(
    () =>
      sections.templates.flatMap((tpl) =>
        tpl.areas.map((area) => ({
          compositeId: compositeAreaId(tpl.templateKey, area.areaKey),
          templateKey: tpl.templateKey,
          templateName: tpl.templateName,
          version: tpl.version,
          area,
        })),
      ),
    [sections.templates],
  );

  const initialAreaCompositeId = useMemo(() => {
    const firstApplicable = allAreasFlat.find((entry) => entry.area.hasApplicableItems);
    return firstApplicable?.compositeId ?? allAreasFlat[0]?.compositeId ?? '';
  }, [allAreasFlat]);

  const [selectedAreaCompositeId, setSelectedAreaCompositeId] =
    useState<string>(initialAreaCompositeId);

  const selectedAreaEntry = useMemo(
    () =>
      allAreasFlat.find((entry) => entry.compositeId === selectedAreaCompositeId) ??
      allAreasFlat[0] ??
      null,
    [allAreasFlat, selectedAreaCompositeId],
  );

  const visibleAreaItems = useMemo(() => {
    if (!selectedAreaEntry) {
      return [];
    }
    return filterWorkspaceItems(selectedAreaEntry.area.items, activeFilter, filterCtx);
  }, [selectedAreaEntry, activeFilter, filterCtx]);

  const [explicitSelectedItemId, setExplicitSelectedItemId] = useState<string | null>(
    () => initialItems[0]?.id ?? null,
  );

  const selectedItemId = useMemo(() => {
    if (visibleAreaItems.length === 0) {
      return null;
    }
    if (
      explicitSelectedItemId !== null &&
      visibleAreaItems.some((item) => item.id === explicitSelectedItemId)
    ) {
      return explicitSelectedItemId;
    }
    return visibleAreaItems[0]!.id;
  }, [visibleAreaItems, explicitSelectedItemId]);

  const selectedItem = useMemo(
    () => (selectedItemId ? (items.find((item) => item.id === selectedItemId) ?? null) : null),
    [items, selectedItemId],
  );

  // ---- Autosave, Optimistic UI & Offline Retry Queue (FR-37 & PLAN 4.2) ----
  const [patchQueue, setPatchQueue] = useState<readonly ItemPatchQueueEntry[]>([]);
  const [pendingNotesItemIds, setPendingNotesItemIds] = useState<readonly string[]>([]);
  const [isFlushing, setIsFlushing] = useState(false);
  const [browserOffline, setBrowserOffline] = useState<boolean>(() =>
    typeof navigator !== 'undefined' ? !navigator.onLine : false,
  );
  const [syncFailedOffline, setSyncFailedOffline] = useState(false);
  const [saveError, setSaveError] = useState<string | null>(null);

  const queueRef = useRef<readonly ItemPatchQueueEntry[]>([]);
  const flushingRef = useRef(false);
  const notesTimersRef = useRef<Map<string, ReturnType<typeof setTimeout>>>(new Map());
  const pendingNotesDraftsRef = useRef<Map<string, string>>(new Map());
  const retryTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const refreshActivityFeed = useCallback(async () => {
    setRefreshingActivity(true);
    try {
      const { entries } = await apiClient.audits.listActivity(currentAudit.id, { limit: 100 });
      setActivityEntries(entries);
    } catch {
      // Non-fatal: keep last known activity list on transient offline fetch
    } finally {
      setRefreshingActivity(false);
    }
  }, [currentAudit.id]);

  const flushPatchQueue = useCallback(async () => {
    if (flushingRef.current) {
      return;
    }
    if (queueRef.current.length === 0) {
      return;
    }
    if (typeof navigator !== 'undefined' && navigator.onLine === false) {
      setBrowserOffline(true);
      return;
    }

    flushingRef.current = true;
    setIsFlushing(true);

    try {
      while (queueRef.current.length > 0) {
        if (typeof navigator !== 'undefined' && navigator.onLine === false) {
          setBrowserOffline(true);
          break;
        }

        const head = queueRef.current[0]!;
        const sentPatch: QueuedItemPatch = { ...head.patch };

        try {
          const { item: savedItem } = await apiClient.audits.updateItem(
            currentAudit.id,
            head.itemId,
            sentPatch,
          );

          setSyncFailedOffline(false);
          setBrowserOffline(false);
          setSaveError(null);

          const nextQueue = removeDeliveredItemPatch(queueRef.current, head.itemId, sentPatch);
          queueRef.current = nextQueue;
          setPatchQueue(nextQueue);

          const stillQueued = nextQueue.find((entry) => entry.itemId === savedItem.id);
          const pendingTimerDraft = pendingNotesDraftsRef.current.get(savedItem.id);

          setItems((prev) =>
            prev.map((existing) => {
              if (existing.id !== savedItem.id) {
                return existing;
              }
              return {
                ...savedItem,
                ...(stillQueued?.patch.result !== undefined
                  ? { result: stillQueued.patch.result }
                  : {}),
                ...(pendingTimerDraft !== undefined
                  ? { notes: pendingTimerDraft }
                  : stillQueued?.patch.notes !== undefined
                    ? { notes: stillQueued.patch.notes }
                    : {}),
              };
            }),
          );

          if (nextQueue.length === 0) {
            void refreshActivityFeed();
          }
        } catch (err) {
          const isPermanentClientError =
            err instanceof ApiClientError &&
            err.status >= 400 &&
            err.status < 500 &&
            err.status !== 429;

          if (isPermanentClientError) {
            const droppedQueue = queueRef.current.filter((entry) => entry.itemId !== head.itemId);
            queueRef.current = droppedQueue;
            setPatchQueue(droppedQueue);
            setSaveError(err.message);
          } else {
            // Network error or transient server error: keep patch queued and mark Offline
            setSyncFailedOffline(true);
            if (retryTimerRef.current === null) {
              retryTimerRef.current = setTimeout(() => {
                retryTimerRef.current = null;
                void flushPatchQueue();
              }, OFFLINE_AUTO_RETRY_MS);
            }
            break;
          }
        }
      }
    } finally {
      flushingRef.current = false;
      setIsFlushing(false);
    }
  }, [currentAudit.id, refreshActivityFeed]);

  const queuePatchAndSync = useCallback(
    (itemId: string, patch: QueuedItemPatch) => {
      const nextQueue = enqueueItemPatch(queueRef.current, itemId, patch);
      queueRef.current = nextQueue;
      setPatchQueue(nextQueue);
      void flushPatchQueue();
    },
    [flushPatchQueue],
  );

  const flushDebouncedNotesForItem = useCallback(
    (itemId: string) => {
      const activeTimer = notesTimersRef.current.get(itemId);
      if (activeTimer !== undefined) {
        clearTimeout(activeTimer);
        notesTimersRef.current.delete(itemId);
      }
      const draft = pendingNotesDraftsRef.current.get(itemId);
      if (draft !== undefined) {
        pendingNotesDraftsRef.current.delete(itemId);
        setPendingNotesItemIds(Array.from(pendingNotesDraftsRef.current.keys()));
        queuePatchAndSync(itemId, { notes: draft.length > 0 ? draft : null });
      }
    },
    [queuePatchAndSync],
  );

  // Listen for browser online/offline transitions to update indicator & auto-flush retry queue
  useEffect(() => {
    function handleOnline() {
      setBrowserOffline(false);
      setSyncFailedOffline(false);
      void flushPatchQueue();
    }
    function handleOffline() {
      setBrowserOffline(true);
    }

    window.addEventListener('online', handleOnline);
    window.addEventListener('offline', handleOffline);
    return () => {
      window.removeEventListener('online', handleOnline);
      window.removeEventListener('offline', handleOffline);
    };
  }, [flushPatchQueue]);

  // Cleanup timers on unmount
  useEffect(() => {
    const timersMap = notesTimersRef.current;
    return () => {
      for (const timer of timersMap.values()) {
        clearTimeout(timer);
      }
      if (retryTimerRef.current !== null) {
        clearTimeout(retryTimerRef.current);
      }
    };
  }, []);

  const handleSetItemResult = useCallback(
    (itemId: string, nextResult: ItemResult) => {
      if (!canEditChecklist) {
        return;
      }
      setSaveError(null);
      setFindingPromptDismissedForItem(null);

      const nowIso = new Date().toISOString();
      setItems((prev) =>
        prev.map((item) => {
          if (item.id !== itemId) {
            return item;
          }
          return {
            ...item,
            result: nextResult,
            testedBy:
              nextResult === 'NOT_STARTED' ? null : { id: currentUser.id, name: currentUser.name },
            testedAt: nextResult === 'NOT_STARTED' ? null : nowIso,
          };
        }),
      );

      queuePatchAndSync(itemId, { result: nextResult });
    },
    [canEditChecklist, currentUser.id, currentUser.name, queuePatchAndSync],
  );

  const handleNotesChange = useCallback(
    (itemId: string, nextNotesText: string) => {
      if (!canEditChecklist) {
        return;
      }
      setSaveError(null);

      setItems((prev) =>
        prev.map((item) =>
          item.id === itemId
            ? {
                ...item,
                notes: nextNotesText,
              }
            : item,
        ),
      );

      const existingTimer = notesTimersRef.current.get(itemId);
      if (existingTimer !== undefined) {
        clearTimeout(existingTimer);
      }

      pendingNotesDraftsRef.current.set(itemId, nextNotesText);
      setPendingNotesItemIds(Array.from(pendingNotesDraftsRef.current.keys()));

      const timer = setTimeout(() => {
        notesTimersRef.current.delete(itemId);
        const latestDraft = pendingNotesDraftsRef.current.get(itemId);
        pendingNotesDraftsRef.current.delete(itemId);
        setPendingNotesItemIds(Array.from(pendingNotesDraftsRef.current.keys()));

        if (latestDraft !== undefined) {
          queuePatchAndSync(itemId, { notes: latestDraft.length > 0 ? latestDraft : null });
        }
      }, NOTES_AUTOSAVE_DEBOUNCE_MS);

      notesTimersRef.current.set(itemId, timer);
    },
    [canEditChecklist, queuePatchAndSync],
  );

  const handleSelectArea = useCallback(
    (compositeId: string) => {
      if (selectedItemId !== null) {
        flushDebouncedNotesForItem(selectedItemId);
      }
      setActiveTopView('checklist');
      setActiveModuleKey(null);
      setSelectedAreaCompositeId(compositeId);
      setMobilePane('areas');
    },
    [flushDebouncedNotesForItem, selectedItemId],
  );

  const handleSelectItem = useCallback(
    (itemId: string) => {
      if (selectedItemId !== null && selectedItemId !== itemId) {
        flushDebouncedNotesForItem(selectedItemId);
      }
      setCommentError(null);
      setEvidenceError(null);
      setExplicitSelectedItemId(itemId);
      setMobilePane('detail');
    },
    [flushDebouncedNotesForItem, selectedItemId],
  );

  async function handleCreateCustomItem(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canAddCustomItems || !selectedAreaEntry) {
      return;
    }
    const cleanTitle = customTitle.trim();
    if (cleanTitle.length === 0) {
      setCustomItemError('Custom check title is required.');
      return;
    }

    setCustomItemError(null);
    setCreatingCustomItem(true);
    try {
      const steps = customHowToTest
        .split(/\r?\n/)
        .map((line) => line.trim())
        .filter((line) => line.length > 0);

      const { item: createdItem } = await apiClient.audits.createCustomItem(currentAudit.id, {
        templateKey: selectedAreaEntry.templateKey,
        areaKey: selectedAreaEntry.area.areaKey,
        title: cleanTitle,
        defaultSeverity: customSeverity,
        ...(customWhy.trim().length > 0 ? { why: customWhy.trim() } : {}),
        ...(steps.length > 0 ? { howToTest: steps } : {}),
        ...(customPassCriteria.trim().length > 0
          ? { passCriteria: customPassCriteria.trim() }
          : {}),
      });

      setItems((prev) => [...prev, createdItem]);
      setExplicitSelectedItemId(createdItem.id);
      setCustomTitle('');
      setCustomSeverity('MEDIUM');
      setCustomWhy('');
      setCustomHowToTest('');
      setCustomPassCriteria('');
      setCustomItemFormOpen(false);
      void refreshActivityFeed();
    } catch (err) {
      setCustomItemError(
        err instanceof ApiClientError ? err.message : 'Unable to add custom item right now.',
      );
    } finally {
      setCreatingCustomItem(false);
    }
  }

  async function handlePostItemComment(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canPostComments || !selectedItem) {
      return;
    }
    const cleanBody = commentDraft.trim();
    if (cleanBody.length === 0) {
      setCommentError('Comment cannot be empty.');
      return;
    }

    setCommentError(null);
    setPostingComment(true);
    try {
      const { comment: createdComment } = await apiClient.audits.createComment(currentAudit.id, {
        auditItemId: selectedItem.id,
        body: cleanBody,
      });

      setComments((prev) => [...prev, createdComment]);
      setItems((prev) =>
        prev.map((item) =>
          item.id === selectedItem.id ? { ...item, commentCount: item.commentCount + 1 } : item,
        ),
      );
      setCommentDraft('');
      void refreshActivityFeed();
    } catch (err) {
      setCommentError(
        err instanceof ApiClientError ? err.message : 'Unable to post comment right now.',
      );
    } finally {
      setPostingComment(false);
    }
  }

  const selectedItemComments = useMemo(
    () =>
      selectedItem ? comments.filter((comment) => comment.auditItemId === selectedItem.id) : [],
    [comments, selectedItem],
  );

  const selectedItemEvidence = useMemo(
    () =>
      selectedItem ? evidenceList.filter((entry) => entry.auditItemId === selectedItem.id) : [],
    [evidenceList, selectedItem],
  );

  const selectedItemFindings = useMemo(
    () =>
      selectedItem ? findings.filter((entry) => entry.linkedItemIds.includes(selectedItem.id)) : [],
    [findings, selectedItem],
  );

  function handleStartCreateFindingFromItem(item: AuditItemResponse) {
    flushDebouncedNotesForItem(item.id);
    const prefill = buildDraftFindingFromItem({
      id: item.id,
      itemKey: item.itemKey,
      areaKey: item.areaKey,
      title: item.title,
      notes: item.notes,
      guidance: item.guidance,
    });
    setPendingFindingDraft({
      prefill,
      sourceItemKey: item.itemKey,
    });
    setFocusedFindingId(null);
    setMatrixCellFilter(null);
    setActiveModuleKey(null);
    setActiveTopView('findings');
  }

  function handleOpenFindingDetail(findingId: string) {
    setScannerFilter(null);
    setPendingFindingDraft(null);
    setFocusedFindingId(findingId);
    setMatrixCellFilter(null);
    setActiveModuleKey(null);
    setActiveTopView('findings');
  }

  function handleSelectRiskMatrixCell(cell: RiskMatrixCellSelection) {
    setPendingFindingDraft(null);
    setFocusedFindingId(null);
    setMatrixCellFilter(cell);
    setActiveModuleKey(null);
    setActiveTopView('findings');
  }

  const handleConsumePendingDraft = useCallback(() => {
    setPendingFindingDraft(null);
  }, []);

  const handleConsumeFocusedFinding = useCallback(() => {
    setFocusedFindingId(null);
  }, []);

  function handleFindingCreated(created: AuditFindingResponse) {
    setFindings((prev) => [...prev, created]);
    setCurrentAudit((prev) => ({
      ...prev,
      findingCount: prev.findingCount + 1,
    }));
    if (created.linkedItemIds.length > 0) {
      const linkedSet = new Set(created.linkedItemIds);
      setItems((prev) =>
        prev.map((item) =>
          linkedSet.has(item.id) ? { ...item, findingCount: item.findingCount + 1 } : item,
        ),
      );
    }
    void refreshActivityFeed();
  }

  function handleFindingUpdated(
    updated: AuditFindingResponse,
    previousLinkedItemIds: readonly string[],
  ) {
    setFindings((prev) =>
      prev.map((existing) => (existing.id === updated.id ? updated : existing)),
    );
    const prevSet = new Set(previousLinkedItemIds);
    const nextSet = new Set(updated.linkedItemIds);
    setItems((prev) =>
      prev.map((item) => {
        const wasLinked = prevSet.has(item.id);
        const isLinked = nextSet.has(item.id);
        if (wasLinked === isLinked) {
          return item;
        }
        return {
          ...item,
          findingCount: Math.max(0, item.findingCount + (isLinked ? 1 : -1)),
        };
      }),
    );
    void refreshActivityFeed();
  }

  function handleFindingDeleted(deletedId: string, previousLinkedItemIds: readonly string[]) {
    setFindings((prev) => prev.filter((existing) => existing.id !== deletedId));
    setCurrentAudit((prev) => ({
      ...prev,
      findingCount: Math.max(0, prev.findingCount - 1),
    }));
    if (previousLinkedItemIds.length > 0) {
      const prevSet = new Set(previousLinkedItemIds);
      setItems((prev) =>
        prev.map((item) =>
          prevSet.has(item.id)
            ? { ...item, findingCount: Math.max(0, item.findingCount - 1) }
            : item,
        ),
      );
    }
    setEvidenceList((prev) =>
      prev.map((ev) =>
        ev.findingId === deletedId ? { ...ev, findingId: null, finding: null } : ev,
      ),
    );
    setActions((prev) =>
      prev.map((act) => {
        if (!(act.linkedFindingIds ?? []).includes(deletedId)) {
          return act;
        }
        const remainingFindings = act.linkedFindings.filter((f) => f.id !== deletedId);
        return {
          ...act,
          linkedFindingIds: remainingFindings.map((f) => f.id),
          linkedFindingCodes: remainingFindings.map((f) => f.code),
          linkedFindings: remainingFindings,
        };
      }),
    );
    void refreshActivityFeed();
  }

  function sortActionsByDueDate(
    list: readonly AuditActionResponse[],
  ): readonly AuditActionResponse[] {
    return [...list].sort((a, b) => {
      const dueDiff = Date.parse(a.dueDate) - Date.parse(b.dueDate);
      if (dueDiff !== 0) {
        return dueDiff;
      }
      return Date.parse(a.createdAt) - Date.parse(b.createdAt);
    });
  }

  function handleActionsReplaced(nextActions: readonly AuditActionResponse[]) {
    setActions(nextActions);
    setCurrentAudit((prev) => ({
      ...prev,
      actionCount: nextActions.length,
    }));
    void refreshActivityFeed();
  }

  function handleActionCreated(created: AuditActionResponse) {
    setActions((prev) => {
      const next = sortActionsByDueDate([...prev, created]);
      setCurrentAudit((auditPrev) => ({
        ...auditPrev,
        actionCount: next.length,
      }));
      return next;
    });
    void refreshActivityFeed();
  }

  function handleActionUpdated(updated: AuditActionResponse) {
    setActions((prev) =>
      sortActionsByDueDate(prev.map((act) => (act.id === updated.id ? updated : act))),
    );
    void refreshActivityFeed();
  }

  function handleActionDeleted(deletedActionId: string) {
    setActions((prev) => {
      const next = prev.filter((act) => act.id !== deletedActionId);
      setCurrentAudit((auditPrev) => ({
        ...auditPrev,
        actionCount: next.length,
      }));
      return next;
    });
    void refreshActivityFeed();
  }

  function handleFindingEvidenceCreated(confirmed: AuditEvidenceResponse) {
    setEvidenceList((prev) => [...prev, confirmed]);
    if (confirmed.findingId !== null) {
      setFindings((prev) =>
        prev.map((f) =>
          f.id === confirmed.findingId ? { ...f, evidenceCount: f.evidenceCount + 1 } : f,
        ),
      );
    }
    void refreshActivityFeed();
  }

  function handleFindingEvidenceUpdated(updated: AuditEvidenceResponse) {
    setEvidenceList((prev) => prev.map((ev) => (ev.id === updated.id ? updated : ev)));
    void refreshActivityFeed();
  }

  function handleFindingVerified(
    verifiedFinding: AuditFindingResponse,
    createdComment: AuditCommentResponse | null,
  ) {
    setFindings((prev) =>
      prev.map((existing) => (existing.id === verifiedFinding.id ? verifiedFinding : existing)),
    );
    if (createdComment !== null) {
      setComments((prev) => [...prev, createdComment]);
    }
    void refreshActivityFeed();
  }

  async function handleEvidenceFileChange(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canManageEvidence || !selectedItem) {
      return;
    }

    const targetItemId = selectedItem.id;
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
        auditId: currentAudit.id,
        auditItemId: targetItemId,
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

      setEvidenceList((prev) => [...prev, confirmed]);
      setItems((prev) =>
        prev.map((item) =>
          item.id === targetItemId ? { ...item, evidenceCount: item.evidenceCount + 1 } : item,
        ),
      );
      void refreshActivityFeed();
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
      if (evidenceFileInputRef.current) {
        evidenceFileInputRef.current.value = '';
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
      setEvidenceList((prev) => prev.map((ev) => (ev.id === updated.id ? updated : ev)));
      void refreshActivityFeed();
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
      void refreshActivityFeed();
    } catch (err) {
      setEvidenceError(
        err instanceof ApiClientError ? err.message : 'Unable to download evidence right now.',
      );
    } finally {
      setDownloadingEvidenceId(null);
    }
  }

  // Keyboard shortcuts: P pass, F fail, R partial, N n/a, J/K next/prev item (PLAN 4.2)
  useEffect(() => {
    if (activeTopView !== 'checklist' || activeModuleKey !== null) {
      return;
    }

    function onKeyDown(event: KeyboardEvent) {
      const target = event.target as HTMLElement | null;
      const tag = target?.tagName;
      const isEditableTarget =
        tag === 'INPUT' ||
        tag === 'TEXTAREA' ||
        tag === 'SELECT' ||
        target?.isContentEditable === true;

      const action = resolveWorkspaceKeyAction({
        key: event.key,
        isEditableTarget,
        metaKey: event.metaKey,
        ctrlKey: event.ctrlKey,
        altKey: event.altKey,
      });

      if (!action) {
        return;
      }

      if (action.kind === 'navigate') {
        const visibleIds = visibleAreaItems.map((item) => item.id);
        const nextId = selectAdjacentItemId(visibleIds, selectedItemId, action.direction);
        if (nextId !== null) {
          event.preventDefault();
          handleSelectItem(nextId);
        }
        return;
      }

      if (action.kind === 'set_result' && canEditChecklist && selectedItemId !== null) {
        event.preventDefault();
        handleSetItemResult(selectedItemId, action.result);
      }
    }

    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [
    activeTopView,
    activeModuleKey,
    visibleAreaItems,
    selectedItemId,
    canEditChecklist,
    handleSelectItem,
    handleSetItemResult,
  ]);

  function handleToggleAssigneesPanel() {
    if (!assigneesPanelOpen) {
      setSelectedAssigneeIds(currentAudit.assignees.map((u) => u.id));
      setAssigneesError(null);
    }
    setAssigneesPanelOpen((prev) => !prev);
  }

  function handleToggleAssigneeSelection(userId: string, checked: boolean) {
    setSelectedAssigneeIds((prev) => {
      if (checked) {
        return prev.includes(userId) ? prev : [...prev, userId];
      }
      return prev.filter((id) => id !== userId);
    });
  }

  async function handleSaveAssignees(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditAssignees) {
      return;
    }
    setAssigneesError(null);
    setSavingAssignees(true);
    try {
      const updatedEnvelope = await apiClient.audits.setAssignees(currentAudit.id, {
        assigneeIds: [...selectedAssigneeIds],
      });
      setCurrentAudit(updatedEnvelope.audit);
      setGateSnapshot(updatedEnvelope.gateSnapshot);
      setSelectedAssigneeIds(updatedEnvelope.audit.assignees.map((u) => u.id));
      setAssigneesPanelOpen(false);
      void refreshActivityFeed();
    } catch (err) {
      setAssigneesError(
        err instanceof ApiClientError ? err.message : 'Unable to update audit assignees right now.',
      );
    } finally {
      setSavingAssignees(false);
    }
  }

  async function handleRecordAuthorization(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canRecordAuthorization) {
      return;
    }
    const cleanName = authName.trim();
    const cleanRole = authRole.trim();
    const cleanDate = authDate.trim();
    const cleanDocId = authDocumentEvidenceId.trim();

    if (cleanName.length === 0 || cleanRole.length === 0 || cleanDate.length === 0) {
      setAuthorizationError('Authorizer name, role, and authorization date are required.');
      return;
    }

    setAuthorizationError(null);
    setSavingAuthorization(true);
    try {
      const updatedEnvelope = await apiClient.audits.update(currentAudit.id, {
        authorization: {
          name: cleanName,
          role: cleanRole,
          date: cleanDate,
          ...(cleanDocId.length > 0 ? { documentEvidenceId: cleanDocId } : {}),
        },
      });
      setCurrentAudit(updatedEnvelope.audit);
      setGateSnapshot(updatedEnvelope.gateSnapshot);
      setAuthFormOpen(false);
      setTransitionError(null);
      void refreshActivityFeed();
    } catch (err) {
      setAuthorizationError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to record engagement authorization right now.',
      );
    } finally {
      setSavingAuthorization(false);
    }
  }

  const canEditScope = canUpdateAudit && isAuditChecklistEditable(currentAudit.status);

  function syncScopeDraftFromCurrentAudit() {
    const existingRoe = extractRulesOfEngagementFromDetails(currentAudit.objectiveDetails);
    setScopeInScopeText(currentAudit.scope.inScope.join('\n'));
    setScopeOutOfScopeText(currentAudit.scope.outOfScope.join('\n'));
    setScopeWindowStart(
      currentAudit.scope.windowStart ? currentAudit.scope.windowStart.slice(0, 10) : '',
    );
    setScopeWindowEnd(
      currentAudit.scope.windowEnd ? currentAudit.scope.windowEnd.slice(0, 10) : '',
    );
    setScopeWindowStartTouched(false);
    setScopeWindowEndTouched(false);
    setScopeReplacementDocId('');
    setScopeReplacementSignedBy(existingRoe?.signedBy ?? '');
    setScopeReplacementSignedDate('');
    clearScopeBlockedPrint();
    setScopeError(null);
  }

  function handleToggleScopePanel() {
    if (!scopePanelOpen) {
      syncScopeDraftFromCurrentAudit();
    } else {
      clearScopeBlockedPrint();
    }
    setScopePanelOpen((prev) => !prev);
  }

  function handleOpenScopeEditor() {
    if (!canEditScope) {
      return;
    }
    syncScopeDraftFromCurrentAudit();
    setScopePanelOpen(true);
    setTimeout(() => {
      if (typeof scopeFormRef.current?.scrollIntoView === 'function') {
        scopeFormRef.current.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
      scopeInScopeInputRef.current?.focus();
    }, 0);
  }

  const handleRetestDraftChange = useCallback((itemId: string, change: RetestItemDraftChange) => {
    setRetestDraftsById((prev) => {
      if (change === null) {
        if (!Object.hasOwn(prev, itemId)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[itemId];
        return copy;
      }
      const savedItem = retestItemsRef.current.find((entry) => entry.id === itemId);
      const baseDraft: RetestItemDraft =
        prev[itemId] ??
        (savedItem
          ? toSavedRetestItemDraft(savedItem)
          : { outcome: 'PENDING', notes: '', evidenceIds: [] });
      const nextDraft = change(baseDraft);
      if (savedItem && !isRetestItemDraftDirty(savedItem, nextDraft)) {
        if (!Object.hasOwn(prev, itemId)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[itemId];
        return copy;
      }
      return {
        ...prev,
        [itemId]: nextDraft,
      };
    });
  }, []);

  const handleRetestUploadingChange = useCallback((itemId: string, uploading: boolean) => {
    setRetestUploadingById((prev) => {
      if (!uploading) {
        if (!Object.hasOwn(prev, itemId)) {
          return prev;
        }
        const copy = { ...prev };
        delete copy[itemId];
        return copy;
      }
      return {
        ...prev,
        [itemId]: true,
      };
    });
  }, []);

  async function handleUploadScopeReplacementDocument(event: React.ChangeEvent<HTMLInputElement>) {
    const file = event.target.files?.[0];
    if (!file || !canUploadEvidence) {
      return;
    }

    setScopeError(null);
    if (file.size === 0) {
      setScopeError('Signed rules of engagement document must not be empty.');
      event.target.value = '';
      return;
    }
    if (file.size > MAX_EVIDENCE_SIZE_BYTES) {
      setScopeError(
        `Signed rules of engagement document exceeds maximum size of ${formatEvidenceByteSize(MAX_EVIDENCE_SIZE_BYTES)}.`,
      );
      event.target.value = '';
      return;
    }

    setUploadingScopeReplacementDoc(true);
    try {
      const buffer = await file.arrayBuffer();
      const sha256 = await computeBrowserSha256Hex(buffer);

      const presigned = await apiClient.evidence.presign({
        auditId: currentAudit.id,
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

      handleFindingEvidenceCreated(confirmed.evidence);
      setScopeReplacementDocId(confirmed.evidence.id);
      setScopeReplacementSignedDate('');
    } catch (err) {
      setScopeError(
        err instanceof ApiClientError
          ? err.message
          : err instanceof Error
            ? err.message
            : 'Unable to upload signed rules of engagement document right now.',
      );
    } finally {
      setUploadingScopeReplacementDoc(false);
      if (scopeReplacementFileInputRef.current) {
        scopeReplacementFileInputRef.current.value = '';
      }
    }
  }

  async function handlePrintChangedScopeTerms() {
    if (!canEditScope || printingChangedScopeTerms) {
      return;
    }

    const inScope = scopeInScopeText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const outOfScope = scopeOutOfScopeText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const effectiveStart = scopeWindowStartTouched
      ? scopeWindowStart.trim().length > 0
        ? scopeWindowStart.trim()
        : undefined
      : currentAudit.scope.windowStart;
    const effectiveEnd = scopeWindowEndTouched
      ? scopeWindowEnd.trim().length > 0
        ? scopeWindowEnd.trim()
        : undefined
      : currentAudit.scope.windowEnd;

    if (inScope.length === 0) {
      setScopeError('Enter at least one in-scope item before printing.');
      return;
    }
    if (
      effectiveStart !== undefined &&
      effectiveEnd !== undefined &&
      Date.parse(effectiveEnd) < Date.parse(effectiveStart)
    ) {
      setScopeError('Testing end date must not be earlier than testing start date.');
      return;
    }

    const existingRoe = extractRulesOfEngagementFromDetails(currentAudit.objectiveDetails);
    if (!existingRoe) {
      setScopeError('Save the rules of engagement before printing changed terms.');
      return;
    }

    const {
      signedBy: _sb,
      signedDate: _sd,
      documentEvidenceId: _docId,
      ...unsignedRoe
    } = existingRoe;

    const printedTermsKey = currentScopeProposedTermsKey;
    setScopeError(null);
    clearScopeBlockedPrint();
    setPrintingChangedScopeTerms(true);
    try {
      const result = await openProposedRulesOfEngagementDocument({
        auditId: currentAudit.id,
        input: {
          scope: {
            inScope,
            outOfScope,
            ...(effectiveStart ? { windowStart: effectiveStart } : {}),
            ...(effectiveEnd ? { windowEnd: effectiveEnd } : {}),
          },
          rulesOfEngagement: unsignedRoe,
        },
        fallbackErrorMessage: 'Unable to open changed engagement terms for signature right now.',
      });
      if (result.kind === 'error') {
        setScopeError(result.message);
      } else if (result.kind === 'popup_blocked') {
        setScopeBlockedPrint({ blobUrl: result.blobUrl, termsKey: printedTermsKey });
      }
    } finally {
      setPrintingChangedScopeTerms(false);
    }
  }

  async function handleSaveScope(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!canEditScope) {
      return;
    }

    const inScope = scopeInScopeText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const outOfScope = scopeOutOfScopeText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const effectiveStart = scopeWindowStartTouched
      ? scopeWindowStart.trim().length > 0
        ? scopeWindowStart.trim()
        : undefined
      : currentAudit.scope.windowStart;
    const effectiveEnd = scopeWindowEndTouched
      ? scopeWindowEnd.trim().length > 0
        ? scopeWindowEnd.trim()
        : undefined
      : currentAudit.scope.windowEnd;

    if (inScope.length === 0) {
      setScopeError('Enter at least one in-scope item.');
      return;
    }
    if (
      effectiveStart !== undefined &&
      effectiveEnd !== undefined &&
      Date.parse(effectiveEnd) < Date.parse(effectiveStart)
    ) {
      setScopeError('Testing end date must not be earlier than testing start date.');
      return;
    }

    const nextScopePayload = {
      inScope,
      outOfScope,
      ...(effectiveStart !== undefined ? { windowStart: effectiveStart } : {}),
      ...(effectiveEnd !== undefined ? { windowEnd: effectiveEnd } : {}),
    };

    const existingRoe = extractRulesOfEngagementFromDetails(currentAudit.objectiveDetails);
    const changedScopeTerms =
      doesProfileRequireSignedRulesOfEngagement(profile) && hasSignedRulesOfEngagement
        ? changedEngagementTerms(
            {
              scope: currentAudit.scope,
              objectiveDetails: currentAudit.objectiveDetails,
            },
            {
              scope: nextScopePayload,
              objectiveDetails: currentAudit.objectiveDetails,
            },
          )
        : [];

    const cleanReplacementDocId = scopeReplacementDocId.trim();
    const cleanReplacementSignedBy = scopeReplacementSignedBy.trim();
    const cleanReplacementSignedDate = scopeReplacementSignedDate.trim();
    const hasDraftReplacementDoc =
      currentAudit.status === 'DRAFT' &&
      changedScopeTerms.length > 0 &&
      cleanReplacementDocId.length > 0 &&
      cleanReplacementDocId !== (existingRoe?.documentEvidenceId ?? '');
    const needsReplacementSignature =
      (currentAudit.status !== 'DRAFT' && changedScopeTerms.length > 0) || hasDraftReplacementDoc;

    if (needsReplacementSignature) {
      if (
        cleanReplacementDocId.length === 0 ||
        cleanReplacementDocId === (existingRoe?.documentEvidenceId ?? '')
      ) {
        setScopeError('Select a newly uploaded signed document before saving this change.');
        return;
      }
      if (cleanReplacementSignedBy.length === 0) {
        setScopeError('Signer name and title are required for the newly signed document.');
        return;
      }
      if (cleanReplacementSignedDate.length === 0) {
        setScopeError('Signed date is required for the newly signed document.');
        return;
      }
    }

    setScopeError(null);
    clearScopeBlockedPrint();
    setSavingScope(true);
    try {
      const updatedEnvelope = await apiClient.audits.update(currentAudit.id, {
        scope: nextScopePayload,
        ...(needsReplacementSignature
          ? {
              objectiveDetails: {
                PENETRATION_SOCIAL_ENGINEERING: {
                  rulesOfEngagement: {
                    documentEvidenceId: cleanReplacementDocId,
                    signedBy: cleanReplacementSignedBy,
                    signedDate: cleanReplacementSignedDate,
                  },
                },
              },
            }
          : {}),
      });
      setCurrentAudit(updatedEnvelope.audit);
      setGateSnapshot(updatedEnvelope.gateSnapshot);
      setScopePanelOpen(false);
      setScopeReplacementDocId('');
      setScopeReplacementSignedDate('');
      setTransitionError(null);
      void refreshActivityFeed();
    } catch (err) {
      setScopeError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to update engagement scope and dates right now.',
      );
    } finally {
      setSavingScope(false);
    }
  }

  async function handleTransitionStatus(nextStatus: AuditStatus) {
    if (!canTransitionAudit || transitioningToStatus !== null) {
      return;
    }
    if (nextStatus === 'PUBLISHED' && hasUnsavedExecutiveSummary) {
      setTransitionError('Save or discard your executive summary changes before publishing');
      return;
    }
    if (selectedItemId !== null) {
      flushDebouncedNotesForItem(selectedItemId);
    }

    setTransitionError(null);
    setTransitioningToStatus(nextStatus);
    try {
      const transitioned = await apiClient.audits.transition(currentAudit.id, {
        status: nextStatus,
      });
      setCurrentAudit(transitioned.audit);
      setGateSnapshot(transitioned.gateSnapshot);
      if (!isAuditChecklistEditable(transitioned.audit.status)) {
        setCustomItemFormOpen(false);
        setAuthFormOpen(false);
        setScopePanelOpen(false);
        setExecutiveSummaryDraft(null);
      }
      if (transitioned.audit.status === 'PUBLISHED') {
        void apiClient.followUps
          .listByAudit(currentAudit.id)
          .then((res) => setFollowUps(res.followUps))
          .catch(() => {});
      }
      if (transitioned.audit.status === 'CLOSED' || transitioned.audit.status === 'ARCHIVED') {
        setAssigneesPanelOpen(false);
      }
      void refreshActivityFeed();
    } catch (err) {
      setTransitionError(
        err instanceof ApiClientError
          ? err.message
          : 'Unable to transition audit status right now.',
      );
    } finally {
      setTransitioningToStatus(null);
    }
  }

  const deadlineInfo = useMemo(
    () =>
      extractProfileDeadlineInfo(profile, currentAudit.partyDetails, currentAudit.objectiveDetails),
    [profile, currentAudit.partyDetails, currentAudit.objectiveDetails],
  );

  const showControlsWorkspaceModule = useMemo(
    () => profile.modules.includes('control_mapping'),
    [profile.modules],
  );
  const showEvidenceRequestsWorkspaceModule = useMemo(
    () => doesProfileIncludeEvidenceRequests(profile),
    [profile],
  );
  const showAuditeeResponsesWorkspaceModule = useMemo(
    () => doesProfileIncludeAuditeeResponses(profile),
    [profile],
  );
  const showRulesOfEngagementWorkspaceModule = useMemo(
    () => doesProfileIncludeRulesOfEngagement(profile),
    [profile],
  );
  const showAttackNarrativeWorkspaceModule = useMemo(
    () => doesProfileIncludeAttackNarrative(profile),
    [profile],
  );
  const showSeCampaignsWorkspaceModule = useMemo(
    () => doesProfileIncludeSeCampaigns(profile),
    [profile],
  );
  const showAssetRegisterWorkspaceModule = useMemo(
    () => doesProfileIncludeAssetRegister(profile),
    [profile],
  );
  const showRiskRegisterWorkspaceModule = useMemo(
    () => doesProfileIncludeRiskRegister(profile),
    [profile],
  );
  const riskAppetite = useMemo(
    () => extractAuditRiskAppetite(currentAudit.objectiveDetails),
    [currentAudit.objectiveDetails],
  );
  const showTriggerEventWorkspaceModule = useMemo(
    () => doesProfileIncludeTriggerEvent(profile),
    [profile],
  );
  const showTimelineWorkspaceModule = useMemo(() => doesProfileIncludeTimeline(profile), [profile]);
  const showAuditRespondersSupport = useMemo(
    () => doesProfileSupportAuditResponders(profile),
    [profile],
  );
  const effectiveCanOverrideControls =
    canOverrideControls ?? can(actorRole, 'control.override', { isAssignedToAudit });
  const effectiveCanManageEvidenceRequests =
    canManageEvidenceRequests ?? can(actorRole, 'evidenceRequest.manage', { isAssignedToAudit });
  const effectiveCanShareFindingsWithAuditee =
    canShareFindingsWithAuditee ?? can(actorRole, 'finding.shareWithAuditee');
  const effectiveCanDecideCaps = canDecideCaps ?? can(actorRole, 'cap.decide');
  const effectiveCanManageAttackSteps =
    canManageAttackSteps ?? can(actorRole, 'attackStep.manage', { isAssignedToAudit });
  const hasSignedRulesOfEngagement = useMemo(
    () => isRulesOfEngagementSigned(currentAudit.objectiveDetails),
    [currentAudit.objectiveDetails],
  );
  const scopePendingChangedTerms = useMemo(() => {
    if (
      !scopePanelOpen ||
      !doesProfileRequireSignedRulesOfEngagement(profile) ||
      !hasSignedRulesOfEngagement
    ) {
      return [];
    }
    const nextInScope = scopeInScopeText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const nextOutOfScope = scopeOutOfScopeText
      .split(/\r?\n/)
      .map((line) => line.trim())
      .filter((line) => line.length > 0);
    const effectiveStart = scopeWindowStartTouched
      ? scopeWindowStart.trim().length > 0
        ? scopeWindowStart.trim()
        : undefined
      : currentAudit.scope.windowStart;
    const effectiveEnd = scopeWindowEndTouched
      ? scopeWindowEnd.trim().length > 0
        ? scopeWindowEnd.trim()
        : undefined
      : currentAudit.scope.windowEnd;
    return changedEngagementTerms(
      {
        scope: currentAudit.scope,
        objectiveDetails: currentAudit.objectiveDetails,
      },
      {
        scope: {
          inScope: nextInScope,
          outOfScope: nextOutOfScope,
          ...(effectiveStart !== undefined ? { windowStart: effectiveStart } : {}),
          ...(effectiveEnd !== undefined ? { windowEnd: effectiveEnd } : {}),
        },
        objectiveDetails: currentAudit.objectiveDetails,
      },
    );
  }, [
    scopePanelOpen,
    profile,
    hasSignedRulesOfEngagement,
    scopeInScopeText,
    scopeOutOfScopeText,
    scopeWindowStart,
    scopeWindowEnd,
    scopeWindowStartTouched,
    scopeWindowEndTouched,
    currentAudit.scope,
    currentAudit.objectiveDetails,
  ]);

  useEffect(() => {
    scopeBlockedPrintUrlRef.current = scopeBlockedPrint?.blobUrl ?? null;
  }, [scopeBlockedPrint]);

  useEffect(() => {
    return () => {
      revokeProposedRoeBlobUrl(scopeBlockedPrintUrlRef.current);
    };
  }, []);

  useEffect(() => {
    if (!scopeBlockedPrint) {
      return;
    }
    if (
      scopePendingChangedTerms.length === 0 ||
      scopeBlockedPrint.termsKey !== currentScopeProposedTermsKey
    ) {
      revokeProposedRoeBlobUrl(scopeBlockedPrint.blobUrl);
      setScopeBlockedPrint(null);
    }
  }, [currentScopeProposedTermsKey, scopeBlockedPrint, scopePendingChangedTerms.length]);

  const activeScopeBlockedPrintBlobUrl =
    scopeBlockedPrint &&
    scopePendingChangedTerms.length > 0 &&
    scopeBlockedPrint.termsKey === currentScopeProposedTermsKey
      ? scopeBlockedPrint.blobUrl
      : null;
  const effectiveCanManageSeCampaigns =
    canManageSeCampaigns ?? can(actorRole, 'seCampaign.manage', { isAssignedToAudit });
  const effectiveCanManageAssets =
    canManageAssets ?? can(actorRole, 'asset.manage', { isAssignedToAudit });
  const effectiveCanManageRisks =
    canManageRisks ?? can(actorRole, 'risk.manage', { isAssignedToAudit });
  const effectiveCanAcceptRisks = canAcceptRisks ?? can(actorRole, 'risk.accept');
  const effectiveCanManageTimeline =
    canManageTimeline ?? can(actorRole, 'timeline.manage', { isAssignedToAudit });
  const availableControlRefsForRequests = useMemo(() => {
    const refs = new Set<string>();
    for (const fw of complianceFrameworkSources) {
      for (const ctrl of fw.controls) {
        refs.add(`${fw.key}/${ctrl.controlId}`);
      }
    }
    for (const item of items) {
      for (const ctrlRef of item.guidance.controls ?? []) {
        refs.add(ctrlRef);
      }
    }
    return [...refs].sort((a, b) => a.localeCompare(b));
  }, [complianceFrameworkSources, items]);

  const liveComplianceControls = useMemo(() => {
    if (complianceFrameworkSources.length === 0) {
      return null;
    }
    return computeAuditComplianceControls(
      complianceFrameworkSources,
      items.map((item) => ({
        id: item.id,
        itemKey: item.itemKey,
        areaKey: item.areaKey,
        templateKey: item.templateKey,
        title: item.title,
        result: item.result,
        controls: item.guidance.controls ?? [],
      })),
      controlOverrides,
    );
  }, [complianceFrameworkSources, items, controlOverrides]);

  useEffect(() => {
    if (
      activeModuleKey !== 'control_mapping' ||
      hasLoadedControlsOnce ||
      loadingControls ||
      !showControlsWorkspaceModule
    ) {
      return;
    }
    let cancelled = false;
    setLoadingControls(true);
    setControlsLoadError(null);
    void apiClient.audits
      .listControls(currentAudit.id)
      .then((res) => {
        if (cancelled) {
          return;
        }
        const extracted = extractComplianceSourcesFromFrameworks(res.frameworks);
        setComplianceFrameworkSources(extracted.frameworkSources);
        setControlOverrides(extracted.overrides);
        setGateSnapshot(res.gateSnapshot);
        setHasLoadedControlsOnce(true);
      })
      .catch((err: unknown) => {
        if (cancelled) {
          return;
        }
        setControlsLoadError(
          err instanceof ApiClientError
            ? err.message
            : 'Unable to load compliance controls right now.',
        );
      })
      .finally(() => {
        if (!cancelled) {
          setLoadingControls(false);
        }
      });
    return () => {
      cancelled = true;
    };
  }, [
    activeModuleKey,
    currentAudit.id,
    hasLoadedControlsOnce,
    loadingControls,
    showControlsWorkspaceModule,
  ]);

  const publishReadiness = useMemo(
    () =>
      evaluatePublishGate(
        {
          status: currentAudit.status,
          partyDetails: currentAudit.partyDetails,
          objectiveDetails: currentAudit.objectiveDetails,
          opinion: currentAudit.opinion,
          authorization: currentAudit.authorization,
          scope: currentAudit.scope,
        },
        profile,
        {
          items: items.map((item) => ({ itemKey: item.itemKey, result: item.result })),
          findings:
            actorRole === 'AUDITEE_RESPONDER'
              ? gateSnapshot.findings
              : findings.map((f) => ({
                  id: f.id,
                  code: f.code,
                  title: f.title,
                  likelihood: f.likelihood,
                  impact: f.impact,
                  riskLevel: f.riskLevel,
                  status: f.status,
                  manuallyVerified: f.manuallyVerified,
                  cvssVector: f.cvssVector,
                  classification: f.classification,
                  remediation: f.remediation,
                  remediationIsAiDraft: f.remediationIsAiDraft === true,
                  hasReproSteps:
                    typeof f.stepsToReproduce === 'string' && f.stepsToReproduce.trim().length > 0,
                  hasProof:
                    (typeof f.proofRequest === 'string' && f.proofRequest.trim().length > 0) ||
                    (typeof f.proofResponse === 'string' && f.proofResponse.trim().length > 0) ||
                    f.evidenceCount > 0 ||
                    evidenceList.some((ev) => ev.findingId === f.id),
                })),
          controlStatuses: liveComplianceControls
            ? liveComplianceControls.gateControlStatuses
            : gateSnapshot.controlStatuses,
          riskEntries: gateSnapshot.riskEntries,
          seCampaigns: gateSnapshot.seCampaigns,
          summaryOverviewIsAiDraft: gateSnapshot.summaryOverviewIsAiDraft === true,
          hasReviewedSummaryOverview: gateSnapshot.hasReviewedSummaryOverview === true,
          retestItems:
            retestItems.length > 0
              ? retestItems.map((item) => ({
                  id: item.id,
                  code: item.sourceSnapshot.code,
                  outcome: item.outcome,
                }))
              : (gateSnapshot.retestItems ?? []),
        },
      ),
    [
      currentAudit,
      profile,
      items,
      actorRole,
      findings,
      evidenceList,
      gateSnapshot,
      liveComplianceControls,
      retestItems,
    ],
  );
  const currentPublishBlockers = publishReadiness.blockers;
  const currentPublishWarnings = publishReadiness.warnings;

  const permittedNextStatuses = useMemo(
    () => (canTransitionAudit ? getPermittedNextAuditStatuses(currentAudit.status, actorRole) : []),
    [canTransitionAudit, currentAudit.status, actorRole],
  );

  const enabledModuleTabs = useMemo(
    () => profile.modules.map((modKey) => MODULE_KEY_DESCRIPTORS[modKey]),
    [profile.modules],
  );
  const showOpinionWorkspaceModule = useMemo(
    () => doesProfileIncludeOpinion(profile) || doesProfileRequireIndependenceDeclaration(profile),
    [profile],
  );
  const effectiveCanRecordOpinion = canRecordOpinion ?? can(actorRole, 'audit.opinion');
  const hasIndependenceDeclaration = useMemo(() => {
    const raw = currentAudit.partyDetails['independenceDeclaration'];
    return typeof raw === 'string' && raw.trim().length > 0;
  }, [currentAudit.partyDetails]);

  function handleAuditEnvelopeUpdated(envelope: AuditDetailEnvelopeResponse) {
    setCurrentAudit(envelope.audit);
    setGateSnapshot(envelope.gateSnapshot);
    setTransitionError(null);
    void refreshActivityFeed();
  }

  function handleControlOverrideSaved(response: OverrideAuditControlResponse) {
    const extracted = extractComplianceSourcesFromFrameworks(response.frameworks);
    setComplianceFrameworkSources(extracted.frameworkSources);
    setControlOverrides(extracted.overrides);
    setGateSnapshot(response.gateSnapshot);
    setTransitionError(null);
    void refreshActivityFeed();
  }

  function handleJumpToChecklistItemFromControls(mappedItem: ComputedAuditControlMappedItem) {
    const matchingArea =
      allAreasFlat.find(
        (entry) =>
          entry.area.areaKey === mappedItem.areaKey &&
          (mappedItem.templateKey === null || entry.templateKey === mappedItem.templateKey),
      ) ?? allAreasFlat.find((entry) => entry.area.areaKey === mappedItem.areaKey);
    setActiveFilter('ALL');
    if (matchingArea) {
      setSelectedAreaCompositeId(matchingArea.compositeId);
    }
    setExplicitSelectedItemId(mappedItem.id);
    setActiveModuleKey(null);
    setActiveTopView('checklist');
    setMobilePane('detail');
  }

  function handleJumpToChecklistItemById(itemId: string) {
    const targetItem = items.find((entry) => entry.id === itemId);
    if (!targetItem) {
      return;
    }
    const matchingArea =
      allAreasFlat.find(
        (entry) =>
          entry.area.areaKey === targetItem.areaKey &&
          (targetItem.templateKey === null || entry.templateKey === targetItem.templateKey),
      ) ?? allAreasFlat.find((entry) => entry.area.areaKey === targetItem.areaKey);
    setActiveFilter('ALL');
    if (matchingArea) {
      setSelectedAreaCompositeId(matchingArea.compositeId);
    }
    setExplicitSelectedItemId(targetItem.id);
    setActiveModuleKey(null);
    setActiveTopView('checklist');
    setMobilePane('detail');
  }

  function handleRespondersStateChange(next: {
    readonly responders: readonly AuditResponderResponse[];
    readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
  }) {
    setAuditResponders(next.responders);
    setPendingResponderInvitations(next.pendingInvitations);
    void refreshActivityFeed();
  }

  const isOfflineState = browserOffline || syncFailedOffline;
  const isSavingState =
    !isOfflineState && (isFlushing || pendingNotesItemIds.length > 0 || patchQueue.length > 0);

  const statusMeta = AUDIT_STATUS_META[currentAudit.status];

  const FOCUS_RING =
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900';
  const FOCUS_RING_ON_DARK =
    'focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-white';

  const resultTally = items.reduce(
    (acc, item) => {
      acc[item.result] += 1;
      return acc;
    },
    { PASS: 0, FAIL: 0, PARTIAL: 0, NA: 0, NEEDS_REVIEW: 0, NOT_STARTED: 0 } as Record<
      ItemResult,
      number
    >,
  );
  const openFindingsCount = findings.filter(
    (finding) => finding.status === 'OPEN' || finding.status === 'IN_REMEDIATION',
  ).length;
  const resultSegments = (
    [
      { key: 'PASS', className: 'bg-emerald-400' },
      { key: 'FAIL', className: 'bg-rose-400' },
      { key: 'PARTIAL', className: 'bg-amber-300' },
      { key: 'NEEDS_REVIEW', className: 'bg-brand-sky' },
      { key: 'NA', className: 'bg-slate-400' },
    ] as const
  ).map((segment) => ({
    ...segment,
    percent: items.length === 0 ? 0 : (resultTally[segment.key] / items.length) * 100,
  }));

  const showPublishBlockersPanel =
    isAuditChecklistEditable(currentAudit.status) && currentPublishBlockers.length > 0;

  const visibleItemIds = visibleAreaItems.map((item) => item.id);
  const selectedItemIndex = selectedItemId ? visibleItemIds.indexOf(selectedItemId) : -1;
  const previousItem = selectedItemIndex > 0 ? visibleAreaItems[selectedItemIndex - 1] : undefined;
  const nextItem =
    selectedItemIndex >= 0 && selectedItemIndex < visibleAreaItems.length - 1
      ? visibleAreaItems[selectedItemIndex + 1]
      : undefined;

  const primaryObjectiveLabels = currentAudit.objectives.map((obj) => AUDIT_OBJECTIVE_LABELS[obj]);

  const effectiveCanManageRetest =
    canManageRetest ?? can(actorRole, 'retest.manage', { isAssignedToAudit });
  const retestedCompletedCount = useMemo(
    () => retestItems.filter((item) => item.outcome !== 'PENDING').length,
    [retestItems],
  );

  const workspaceTabs: ReadonlyArray<{
    readonly testId: string;
    readonly label: string;
    readonly count?: string | number | undefined;
    readonly isActive: boolean;
    readonly onSelect: () => void;
  }> = [
    ...(retestItems.length > 0
      ? [
          {
            testId: 'workspace-tab-retest',
            label: 'Re-test',
            count: `${retestedCompletedCount}/${retestItems.length}`,
            isActive: activeTopView === 'retest' && activeModuleKey === null,
            onSelect: () => {
              setActiveTopView('retest');
              setActiveModuleKey(null);
            },
          },
        ]
      : []),
    {
      testId: 'workspace-tab-checklist',
      label: 'Checklist',
      isActive: activeTopView === 'checklist' && activeModuleKey === null,
      onSelect: () => {
        setActiveTopView('checklist');
        setActiveModuleKey(null);
      },
    },
    {
      testId: 'workspace-tab-findings',
      label: 'Findings',
      count: findings.length,
      isActive: activeTopView === 'findings' && activeModuleKey === null,
      onSelect: () => {
        setActiveTopView('findings');
        setActiveModuleKey(null);
        setMatrixCellFilter(null);
      },
    },
    {
      testId: 'workspace-tab-risk-matrix',
      label: 'Risk matrix',
      isActive: activeTopView === 'risk-matrix' && activeModuleKey === null,
      onSelect: () => {
        setActiveTopView('risk-matrix');
        setActiveModuleKey(null);
      },
    },
    {
      testId: 'workspace-tab-next-steps',
      label: 'Next steps',
      count: actions.length,
      isActive: activeTopView === 'next-steps' && activeModuleKey === null,
      onSelect: () => {
        setActiveTopView('next-steps');
        setActiveModuleKey(null);
      },
    },
    ...(showOpinionWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-opinion',
            label: currentAudit.opinion ? 'Opinion (recorded)' : 'Opinion',
            isActive: activeTopView === 'opinion' && activeModuleKey === null,
            onSelect: () => {
              setActiveTopView('opinion');
              setActiveModuleKey(null);
            },
          },
        ]
      : []),
    {
      testId: 'workspace-tab-report',
      label: 'Report',
      isActive: activeTopView === 'report' && activeModuleKey === null,
      onSelect: () => {
        setActiveTopView('report');
        setActiveModuleKey(null);
      },
    },
    {
      testId: 'workspace-tab-activity',
      label: 'Activity',
      count: activityEntries.length,
      isActive: activeTopView === 'activity' && activeModuleKey === null,
      onSelect: () => {
        setActiveTopView('activity');
        setActiveModuleKey(null);
        void refreshActivityFeed();
      },
    },
    ...(showControlsWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-controls',
            label: 'Controls',
            count: liveComplianceControls
              ? `${liveComplianceControls.overallCoverage.percent}%`
              : undefined,
            isActive: activeModuleKey === 'control_mapping',
            onSelect: () => setActiveModuleKey('control_mapping'),
          },
        ]
      : []),
    ...(showEvidenceRequestsWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-evidence-requests',
            label: 'Evidence requests',
            count: evidenceRequests.length,
            isActive: activeModuleKey === 'evidence_requests',
            onSelect: () => setActiveModuleKey('evidence_requests'),
          },
        ]
      : []),
    ...(showAuditeeResponsesWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-auditee-responses',
            label: 'Corrective action plans',
            count: correctiveActionPlans.length,
            isActive: activeModuleKey === 'auditee_responses',
            onSelect: () => setActiveModuleKey('auditee_responses'),
          },
        ]
      : []),
    ...(showRulesOfEngagementWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-rules-of-engagement',
            label: hasSignedRulesOfEngagement
              ? 'Rules of engagement (signed)'
              : 'Rules of engagement',
            isActive: activeModuleKey === 'rules_of_engagement',
            onSelect: () => setActiveModuleKey('rules_of_engagement'),
          },
        ]
      : []),
    ...(showAttackNarrativeWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-attack-narrative',
            label: 'Attack narrative',
            count: attackSteps.length,
            isActive: activeModuleKey === 'attack_narrative',
            onSelect: () => setActiveModuleKey('attack_narrative'),
          },
        ]
      : []),
    ...(showSeCampaignsWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-se-campaigns',
            label: 'SE campaigns',
            count: seCampaigns.length,
            isActive: activeModuleKey === 'social_engineering_campaigns',
            onSelect: () => setActiveModuleKey('social_engineering_campaigns'),
          },
        ]
      : []),
    ...(showAssetRegisterWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-assets',
            label: 'Assets',
            count: assets.length,
            isActive: activeModuleKey === 'asset_register',
            onSelect: () => setActiveModuleKey('asset_register'),
          },
        ]
      : []),
    ...(showRiskRegisterWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-risk-register',
            label: 'Risk register',
            count: risks.length,
            isActive: activeModuleKey === 'risk_register',
            onSelect: () => setActiveModuleKey('risk_register'),
          },
        ]
      : []),
    ...(showTriggerEventWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-trigger-event',
            label: 'Trigger and root cause',
            isActive: activeModuleKey === 'trigger_event',
            onSelect: () => setActiveModuleKey('trigger_event'),
          },
        ]
      : []),
    ...(showTimelineWorkspaceModule
      ? [
          {
            testId: 'workspace-tab-timeline',
            label: 'Timeline',
            count: timelineEntries.length,
            isActive: activeModuleKey === 'timeline',
            onSelect: () => setActiveModuleKey('timeline'),
          },
        ]
      : []),
  ];

  return (
    <div className="pb-12">
      {/* AUDIT HEADER BAND (SPEC §9.5) */}
      <section
        aria-label="Audit overview"
        data-testid="audit-detail-header"
        className="border-t border-ink-line bg-ink text-white"
      >
        <div className="mx-auto max-w-7xl px-4 sm:px-6 lg:px-8">
          <nav aria-label="Breadcrumb" className="pt-6 text-sm text-slate-300">
            <Link
              href="/"
              className={`font-medium text-slate-200 underline-offset-4 hover:text-white hover:underline ${FOCUS_RING_ON_DARK}`}
            >
              Audits
            </Link>
            <span aria-hidden="true" className="px-2 text-slate-400">
              /
            </span>
            <span>{currentAudit.auditee.name}</span>
          </nav>

          <div className="flex flex-col gap-6 pb-6 pt-3 lg:flex-row lg:items-end lg:justify-between">
            <div className="min-w-0 flex-1 space-y-3">
              <div className="flex flex-wrap items-center gap-3">
                <h1 className="text-2xl font-bold leading-tight tracking-tight text-white sm:text-[1.9rem]">
                  {currentAudit.title}
                </h1>
                <span
                  className={`inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-semibold ${statusMeta.className}`}
                >
                  <span data-testid="audit-status-badge">{statusMeta.label}</span>
                </span>
                {deadlineInfo ? (
                  <span
                    data-testid="workspace-deadline-badge"
                    className={`inline-flex items-center rounded-full border px-3 py-0.5 text-xs font-semibold ${DEADLINE_STATUS_META[deadlineInfo.status].className}`}
                  >
                    Deadline {deadlineInfo.deadline} ·{' '}
                    {DEADLINE_STATUS_META[deadlineInfo.status].label}
                  </span>
                ) : null}
              </div>

              <p className="text-[0.95rem] leading-relaxed text-slate-300">
                Auditee{' '}
                <strong className="font-semibold text-white">{currentAudit.auditee.name}</strong>
                <span aria-hidden="true" className="px-1.5 text-slate-400">
                  ·
                </span>
                Lead <strong className="font-semibold text-white">{currentAudit.lead.name}</strong>
                <span aria-hidden="true" className="px-1.5 text-slate-400">
                  ·
                </span>
                {AUDIT_PARTY_LABELS[currentAudit.party]}
                {primaryObjectiveLabels.length > 0 ? (
                  <>
                    <span aria-hidden="true" className="px-1.5 text-slate-400">
                      ·
                    </span>
                    {primaryObjectiveLabels.join(', ')}
                  </>
                ) : null}
                <span aria-hidden="true" className="px-1.5 text-slate-400">
                  ·
                </span>
                <span data-testid="audit-item-count">{items.length} checklist items</span>
              </p>

              {currentAudit.targets.length > 0 || currentAudit.frameworks.length > 0 ? (
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm text-slate-300">
                  {currentAudit.targets.map((target) => (
                    <span key={target.id}>
                      <span className="font-semibold text-white">{target.name}</span>,{' '}
                      {TARGET_TYPE_LABELS[target.type].toLowerCase()}, {target.environment}
                    </span>
                  ))}
                  {currentAudit.frameworks.map((fw) => (
                    <code
                      key={fw.id}
                      className="rounded border border-ink-line bg-ink-deep px-2 py-0.5 font-mono text-xs text-slate-100"
                    >
                      {fw.key}
                    </code>
                  ))}
                </div>
              ) : null}

              <div className="flex flex-wrap items-center gap-x-6 gap-y-1.5 text-sm text-slate-300">
                <div
                  data-testid="audit-assignees-summary"
                  className="flex flex-wrap items-center gap-x-2 gap-y-1"
                >
                  <span>Auditors</span>
                  <span className="font-semibold text-white">
                    {currentAudit.assignees.length === 0
                      ? 'None assigned'
                      : currentAudit.assignees.map((assignee) => (
                          <span
                            key={assignee.id}
                            data-testid={`audit-assignee-chip-${assignee.id}`}
                            className="after:font-normal after:text-slate-300 after:content-[',_'] last:after:content-['']"
                          >
                            {assignee.name}
                          </span>
                        ))}
                  </span>
                  {canEditAssignees ? (
                    <button
                      type="button"
                      data-testid="toggle-assignees-panel-btn"
                      aria-expanded={assigneesPanelOpen}
                      onClick={handleToggleAssigneesPanel}
                      className={`rounded font-semibold text-brand-sky underline-offset-4 hover:text-white hover:underline ${FOCUS_RING_ON_DARK}`}
                    >
                      {assigneesPanelOpen ? 'Close' : 'Manage assignees'}
                    </button>
                  ) : null}
                </div>

                {showAuditRespondersSupport ? (
                  <div
                    data-testid="audit-responders-summary"
                    className="flex flex-wrap items-center gap-x-2 gap-y-1"
                  >
                    <span>Auditee responders</span>
                    <span className="font-semibold text-white">
                      {auditResponders.length === 0 && pendingResponderInvitations.length === 0
                        ? 'None invited'
                        : auditResponders.map((responder) => (
                            <span
                              key={responder.userId}
                              data-testid={`audit-responder-chip-${responder.userId}`}
                              className="after:font-normal after:text-slate-300 after:content-[',_'] last:after:content-['']"
                            >
                              {responder.name}
                            </span>
                          ))}
                    </span>
                    {pendingResponderInvitations.length > 0 ? (
                      <span className="text-amber-200">
                        {pendingResponderInvitations.length} pending invite
                        {pendingResponderInvitations.length === 1 ? '' : 's'}
                      </span>
                    ) : null}
                    {canAssignAuditors ? (
                      <button
                        type="button"
                        data-testid="toggle-responders-panel-btn"
                        aria-expanded={respondersPanelOpen}
                        onClick={() => setRespondersPanelOpen((prev) => !prev)}
                        className={`rounded font-semibold text-brand-sky underline-offset-4 hover:text-white hover:underline ${FOCUS_RING_ON_DARK}`}
                      >
                        {respondersPanelOpen ? 'Close' : 'Manage responders'}
                      </button>
                    ) : null}
                  </div>
                ) : null}

                {canEditScope ? (
                  <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                    <button
                      type="button"
                      data-testid="toggle-scope-panel-btn"
                      aria-expanded={scopePanelOpen}
                      onClick={handleToggleScopePanel}
                      className={`rounded font-semibold text-brand-sky underline-offset-4 hover:text-white hover:underline ${FOCUS_RING_ON_DARK}`}
                    >
                      {scopePanelOpen ? 'Close' : 'Edit scope and dates'}
                    </button>
                  </div>
                ) : null}
              </div>
            </div>

            <div className="flex w-full shrink-0 flex-col gap-4 lg:w-[23rem]">
              <dl className="grid grid-cols-3 gap-4">
                <div>
                  <dt className="text-xs text-slate-300">Checked</dt>
                  <dd
                    data-testid="workspace-overall-progress"
                    className="mt-0.5 text-2xl font-bold tabular-nums text-white"
                  >
                    {checklistProgress.overall.completed}/{checklistProgress.overall.total}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-300">Failed</dt>
                  <dd className="mt-0.5 text-2xl font-bold tabular-nums text-white">
                    {resultTally.FAIL}
                  </dd>
                </div>
                <div>
                  <dt className="text-xs text-slate-300">Open findings</dt>
                  <dd className="mt-0.5 text-2xl font-bold tabular-nums text-white">
                    {openFindingsCount}
                  </dd>
                </div>
              </dl>
              <div
                role="progressbar"
                aria-label="Overall checklist completion"
                aria-valuenow={checklistProgress.overall.percent}
                aria-valuemin={0}
                aria-valuemax={100}
                className="flex h-1.5 w-full overflow-hidden rounded-full bg-ink-line"
              >
                {resultSegments.map((segment) =>
                  segment.percent > 0 ? (
                    <div
                      key={segment.key}
                      className={`h-full ${segment.className}`}
                      style={{ width: `${segment.percent}%` }}
                    />
                  ) : null,
                )}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <div
                  role="status"
                  aria-live="polite"
                  data-testid="workspace-save-indicator"
                  className={`mr-auto text-xs font-medium ${
                    isOfflineState ? 'text-amber-200' : 'text-slate-300'
                  }`}
                >
                  {isOfflineState
                    ? patchQueue.length > 0
                      ? `Offline (${patchQueue.length} queued)`
                      : 'Offline'
                    : isSavingState
                      ? 'Saving…'
                      : 'Saved'}
                </div>
                {isOfflineState && patchQueue.length > 0 ? (
                  <button
                    type="button"
                    onClick={() => void flushPatchQueue()}
                    className={`rounded-lg border border-amber-200 px-2.5 py-1 text-xs font-semibold text-amber-100 hover:bg-white/10 ${FOCUS_RING_ON_DARK}`}
                  >
                    Retry sync
                  </button>
                ) : null}
                {permittedNextStatuses.length > 0 ? (
                  <div
                    data-testid="audit-status-actions"
                    className="flex flex-wrap items-center gap-2"
                  >
                    {permittedNextStatuses.map((nextStatus) => {
                      const isPrimary =
                        nextStatus === 'PUBLISHED' ||
                        (currentAudit.status === 'DRAFT' && nextStatus === 'IN_PROGRESS') ||
                        (currentAudit.status === 'IN_PROGRESS' && nextStatus === 'IN_REVIEW') ||
                        nextStatus === 'CLOSED';
                      const isBusy = transitioningToStatus === nextStatus;
                      return (
                        <button
                          key={nextStatus}
                          type="button"
                          disabled={
                            transitioningToStatus !== null ||
                            (nextStatus === 'PUBLISHED' && hasUnsavedExecutiveSummary)
                          }
                          data-testid={`audit-transition-btn-${nextStatus}`}
                          onClick={() => void handleTransitionStatus(nextStatus)}
                          className={`rounded-lg px-3.5 py-2 text-sm font-semibold disabled:opacity-60 ${FOCUS_RING_ON_DARK} ${
                            isPrimary
                              ? 'bg-brand text-white hover:bg-brand-hover'
                              : 'border border-slate-500 text-white hover:bg-white/10'
                          }`}
                        >
                          {isBusy
                            ? 'Updating…'
                            : getAuditTransitionButtonLabel(currentAudit.status, nextStatus)}
                        </button>
                      );
                    })}
                  </div>
                ) : null}
              </div>
            </div>
          </div>

          <div className="flex flex-col gap-2 lg:flex-row lg:items-end lg:justify-between">
            <nav
              aria-label="Audit workspace views"
              className="-mb-px flex flex-wrap gap-x-6 gap-y-1"
            >
              {workspaceTabs.map((tab) => (
                <button
                  key={tab.testId}
                  type="button"
                  data-testid={tab.testId}
                  aria-current={tab.isActive ? 'true' : undefined}
                  onClick={tab.onSelect}
                  className={`border-b-[3px] py-3 text-sm ${FOCUS_RING_ON_DARK} ${
                    tab.isActive
                      ? 'border-highlight font-semibold text-white'
                      : 'border-transparent font-medium text-slate-300 hover:border-slate-500 hover:text-white'
                  }`}
                >
                  {tab.label}
                  {tab.count !== undefined ? (
                    <>
                      {' '}
                      <span className={tab.isActive ? 'text-slate-200' : 'text-slate-400'}>
                        {tab.count}
                      </span>
                    </>
                  ) : null}
                </button>
              ))}
              <Link
                href={`/audits/${encodeURIComponent(currentAudit.id)}/automation`}
                data-testid="audit-automation-link"
                className={`border-b-[3px] border-transparent py-3 text-sm font-medium text-slate-300 hover:border-slate-500 hover:text-white ${FOCUS_RING_ON_DARK}`}
              >
                Automation
              </Link>
            </nav>
            <p
              data-testid="workspace-publish-blockers-summary"
              className={`shrink-0 pb-3 text-xs font-semibold ${
                currentPublishBlockers.length > 0 ? 'text-amber-200' : 'text-emerald-200'
              }`}
            >
              {currentPublishBlockers.length > 0
                ? `${currentPublishBlockers.length} ${currentPublishBlockers.length === 1 ? 'publish blocker' : 'publish blockers'}`
                : 'No publish blockers'}
            </p>
          </div>
        </div>
      </section>

      <div className="mx-auto max-w-7xl space-y-4 px-4 pt-6 sm:px-6 lg:px-8">
        {/* NOTICES: authorization, independence, follow-up origin, publish gate */}
        {!currentAudit.authorization || showPublishBlockersPanel ? (
          <div className="flex flex-col gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950 sm:flex-row sm:items-center">
            <div className="min-w-0 flex-1">
              {showPublishBlockersPanel ? (
                <div data-testid="workspace-publish-blockers-panel">
                  <p className="font-semibold">
                    {currentPublishBlockers.length === 1
                      ? 'One thing blocks publishing'
                      : `${currentPublishBlockers.length} things block publishing`}
                  </p>
                  <ul
                    data-testid="workspace-publish-blockers-list"
                    className="mt-1 list-disc space-y-0.5 pl-5"
                  >
                    {currentPublishBlockers.map((blocker, idx) => (
                      <li
                        key={`${blocker.code}-${idx}`}
                        data-testid={`publish-blocker-${blocker.code}`}
                      >
                        {blocker.message}
                      </li>
                    ))}
                  </ul>
                </div>
              ) : (
                <p>
                  <strong className="font-semibold">Authorization not recorded.</strong> Record who
                  approved the engagement before starting or publishing the audit.
                </p>
              )}
            </div>
            {!currentAudit.authorization ? (
              <div data-testid="missing-authorization-banner" className="shrink-0">
                {canRecordAuthorization ? (
                  <button
                    type="button"
                    data-testid="toggle-record-authorization-btn"
                    aria-expanded={authFormOpen}
                    onClick={() => {
                      setAuthorizationError(null);
                      setAuthFormOpen((prev) => !prev);
                    }}
                    className={`rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-sm font-semibold text-amber-950 hover:bg-amber-100 ${FOCUS_RING}`}
                  >
                    {authFormOpen ? 'Cancel' : 'Record authorization'}
                  </button>
                ) : (
                  <span className="text-sm font-semibold">Authorization pending</span>
                )}
              </div>
            ) : null}
          </div>
        ) : null}

        {doesProfileRequireIndependenceDeclaration(profile) && !hasIndependenceDeclaration ? (
          <div
            data-testid="missing-independence-declaration-banner"
            className="flex flex-wrap items-center gap-3 rounded-xl border border-amber-200 bg-amber-50 px-4 py-3 text-sm text-amber-950"
          >
            <p className="min-w-0 flex-1">
              <strong className="font-semibold">Independence declaration pending.</strong> It is
              required before the audit can start.
            </p>
            <button
              type="button"
              data-testid="open-independence-declaration-btn"
              onClick={() => {
                setActiveModuleKey(null);
                setActiveTopView('opinion');
              }}
              className={`rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-sm font-semibold text-amber-950 hover:bg-amber-100 ${FOCUS_RING}`}
            >
              {canUpdateAudit && isAuditChecklistEditable(currentAudit.status)
                ? 'Record independence declaration'
                : 'View attestation'}
            </button>
          </div>
        ) : null}

        {currentAudit.followUpOrigin ? (
          <div
            data-testid="workspace-followup-origin-banner"
            className="rounded-xl border border-brand-soft bg-mist px-4 py-3 text-sm text-slate-900"
          >
            <p className="font-semibold">
              {currentAudit.followUpOrigin.kind === 'RETEST'
                ? 'Re-test follow-up audit'
                : 'Periodic follow-up audit'}
              {currentAudit.followUpOrigin.sourceAuditTitle
                ? ` from "${currentAudit.followUpOrigin.sourceAuditTitle}"`
                : ''}
            </p>
            {currentAudit.followUpOrigin.priorFailedItemKeys.length > 0 ? (
              <p className="mt-0.5 text-slate-700">
                Checks that failed last time (
                {currentAudit.followUpOrigin.priorFailedItemKeys.length}):{' '}
                <code className="font-mono font-semibold text-slate-900">
                  {currentAudit.followUpOrigin.priorFailedItemKeys.join(', ')}
                </code>
              </p>
            ) : null}
          </div>
        ) : null}

        {currentAudit.status === 'IN_REVIEW' &&
        hasUnsavedExecutiveSummary &&
        activeTopView !== 'report' ? (
          <div
            role="status"
            data-testid="workspace-unsaved-summary-banner"
            className="flex flex-wrap items-center justify-between gap-2 rounded-xl border border-amber-300 bg-amber-50 px-4 py-3 text-sm font-semibold text-amber-950"
          >
            <span>Save or discard your executive summary changes before publishing</span>
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                data-testid="workspace-open-report-summary-btn"
                onClick={() => {
                  setActiveModuleKey(null);
                  setActiveTopView('report');
                }}
                className={`rounded-lg border border-amber-400 bg-white px-3 py-1 text-xs font-semibold text-slate-900 hover:bg-amber-100 ${FOCUS_RING}`}
              >
                Open report
              </button>
              <button
                type="button"
                data-testid="workspace-discard-summary-btn"
                onClick={() => setExecutiveSummaryDraft(null)}
                className={`rounded-lg border border-amber-400 bg-white px-3 py-1 text-xs font-semibold text-slate-900 hover:bg-amber-100 ${FOCUS_RING}`}
              >
                Discard changes
              </button>
            </div>
          </div>
        ) : null}

        {currentAudit.status === 'IN_REVIEW' && currentPublishWarnings.length > 0 ? (
          <div
            data-testid="workspace-publish-warnings-panel"
            className="rounded-xl border border-slate-200 bg-white px-4 py-3 text-sm text-slate-800"
          >
            <p className="font-semibold text-slate-900">
              Warnings that do not block publishing ({currentPublishWarnings.length})
            </p>
            <ul
              data-testid="workspace-publish-warnings-list"
              className="mt-1 list-disc space-y-0.5 pl-5"
            >
              {currentPublishWarnings.map((warning) => (
                <li key={warning.code}>{warning.message}</li>
              ))}
            </ul>
          </div>
        ) : null}

        {/* Inline Manage Assignees form (FR-31 / PLAN 4.5) */}
        {assigneesPanelOpen && canEditAssignees ? (
          <form
            data-testid="audit-assignees-panel"
            onSubmit={(event) => void handleSaveAssignees(event)}
            className="space-y-3 rounded-xl border border-slate-300 bg-slate-50 p-4"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Assign auditors</h2>
                <p className="text-xs text-slate-700">
                  Select internal audit-team members (Owner, Lead Auditor, or Auditor) authorized to
                  execute this audit.
                </p>
              </div>
            </div>

            {assigneesError ? (
              <p
                role="alert"
                data-testid="audit-assignees-error"
                className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
              >
                {assigneesError}
              </p>
            ) : null}

            {assignableMembers.length === 0 ? (
              <p className="text-xs text-slate-700">
                No assignable audit-team members found in this organization.
              </p>
            ) : (
              <div className="grid gap-2 sm:grid-cols-2 lg:grid-cols-3">
                {assignableMembers.map((member) => {
                  const checked = selectedAssigneeIds.includes(member.userId);
                  return (
                    <label
                      key={member.userId}
                      htmlFor={`assignee-checkbox-${member.userId}`}
                      className="flex cursor-pointer items-start gap-2.5 rounded-lg border border-slate-300 bg-white p-2.5 text-xs text-slate-900 hover:bg-slate-50"
                    >
                      <input
                        id={`assignee-checkbox-${member.userId}`}
                        type="checkbox"
                        checked={checked}
                        disabled={savingAssignees}
                        data-testid={`assignee-checkbox-${member.userId}`}
                        onChange={(event) =>
                          handleToggleAssigneeSelection(member.userId, event.target.checked)
                        }
                        className="mt-0.5"
                      />
                      <span className="min-w-0 flex-1">
                        <span className="block truncate font-semibold text-slate-900">
                          {member.name}
                        </span>
                        <span className="block truncate text-slate-700">
                          {member.email} · {member.role}
                        </span>
                      </span>
                    </label>
                  );
                })}
              </div>
            )}

            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setAssigneesPanelOpen(false)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingAssignees}
                data-testid="save-assignees-btn"
                className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {savingAssignees ? 'Saving…' : 'Save assignees'}
              </button>
            </div>
          </form>
        ) : null}

        {respondersPanelOpen && showAuditRespondersSupport ? (
          <AuditRespondersManagerPanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            responders={auditResponders}
            pendingInvitations={pendingResponderInvitations}
            canManageResponders={canAssignAuditors}
            idPrefix="header-audit-responders"
            onRespondersChange={handleRespondersStateChange}
          />
        ) : null}

        {scopePanelOpen && canEditScope ? (
          <form
            ref={scopeFormRef}
            id="audit-scope-editor"
            data-testid="audit-scope-panel"
            onSubmit={(event) => void handleSaveScope(event)}
            className="space-y-3 rounded-xl border border-slate-300 bg-slate-50 p-4"
          >
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Edit engagement scope and testing dates
              </h2>
              <p className="text-xs text-slate-700">
                Update the in-scope targets, exclusions, and authorized testing start and end dates.
              </p>
            </div>

            {scopeError ? (
              <p
                role="alert"
                data-testid="audit-scope-error"
                className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
              >
                {scopeError}
              </p>
            ) : null}

            <div className="grid gap-3 sm:grid-cols-2">
              <div>
                <label
                  htmlFor="audit-scope-in-scope"
                  className="block text-xs font-semibold text-slate-800"
                >
                  In-scope items (one per line) *
                </label>
                <textarea
                  ref={scopeInScopeInputRef}
                  id="audit-scope-in-scope"
                  data-testid="audit-scope-in-scope-input"
                  rows={3}
                  disabled={savingScope}
                  value={scopeInScopeText}
                  onChange={(event) => setScopeInScopeText(event.target.value)}
                  placeholder="e.g. https://portal.example.com"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="audit-scope-out-of-scope"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Out-of-scope exclusions (one per line, optional)
                </label>
                <textarea
                  id="audit-scope-out-of-scope"
                  data-testid="audit-scope-out-of-scope-input"
                  rows={3}
                  disabled={savingScope}
                  value={scopeOutOfScopeText}
                  onChange={(event) => setScopeOutOfScopeText(event.target.value)}
                  placeholder="e.g. https://status.example.com"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 font-mono text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="audit-scope-window-start"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Testing start date
                </label>
                <input
                  id="audit-scope-window-start"
                  data-testid="audit-scope-window-start-input"
                  type="date"
                  disabled={savingScope}
                  value={scopeWindowStart}
                  onChange={(event) => {
                    setScopeWindowStart(event.target.value);
                    setScopeWindowStartTouched(true);
                  }}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="audit-scope-window-end"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Testing end date
                </label>
                <input
                  id="audit-scope-window-end"
                  data-testid="audit-scope-window-end-input"
                  type="date"
                  disabled={savingScope}
                  value={scopeWindowEnd}
                  onChange={(event) => {
                    setScopeWindowEnd(event.target.value);
                    setScopeWindowEndTouched(true);
                  }}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            </div>

            {scopePendingChangedTerms.length > 0 ? (
              <div
                role="status"
                data-testid="audit-scope-signed-warning"
                className="space-y-3 rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs font-medium text-amber-950"
              >
                <p>
                  {currentAudit.status === 'DRAFT'
                    ? 'Signed terms have changed. Saving in draft will remove the current rules of engagement signature unless you attach a newly signed document.'
                    : 'Signed terms have changed. Print the changed terms for signature, upload or select the newly signed document, and record its signer and date below before saving while the audit is in progress.'}
                </p>

                <div className="flex flex-wrap items-end justify-between gap-3">
                  {canUploadEvidence ? (
                    <div className="min-w-0 flex-1">
                      <label
                        htmlFor="audit-scope-replacement-upload"
                        className="block text-xs font-semibold text-amber-950"
                      >
                        Upload newly signed document (evidence)
                      </label>
                      <input
                        ref={scopeReplacementFileInputRef}
                        id="audit-scope-replacement-upload"
                        data-testid="audit-scope-replacement-upload-input"
                        type="file"
                        accept={EVIDENCE_FILE_INPUT_ACCEPT}
                        disabled={savingScope || uploadingScopeReplacementDoc}
                        onChange={(event) => void handleUploadScopeReplacementDocument(event)}
                        className="mt-1 block w-full text-xs text-amber-950 file:mr-3 file:min-h-7 file:rounded-lg file:border file:border-amber-400 file:bg-white file:px-3 file:py-1.5 file:text-xs file:font-semibold file:text-amber-950 hover:file:bg-amber-100 disabled:opacity-50"
                      />
                    </div>
                  ) : null}

                  <button
                    type="button"
                    data-testid="scope-print-changed-terms-btn"
                    disabled={printingChangedScopeTerms || savingScope}
                    onClick={() => void handlePrintChangedScopeTerms()}
                    className="min-h-8 shrink-0 rounded-lg border border-amber-400 bg-white px-3 py-1.5 text-xs font-semibold text-amber-950 hover:bg-amber-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {printingChangedScopeTerms ? 'Opening…' : 'Print changed terms for signature'}
                  </button>
                </div>

                {activeScopeBlockedPrintBlobUrl ? (
                  <p
                    role="status"
                    data-testid="scope-print-popup-blocked"
                    className="rounded-lg border border-amber-300 bg-white px-3 py-2 text-xs font-medium text-amber-950"
                  >
                    Your browser blocked opening the document automatically.{' '}
                    <a
                      href={activeScopeBlockedPrintBlobUrl}
                      target="_blank"
                      data-testid="scope-print-fallback-link"
                      className="font-semibold text-amber-950 underline underline-offset-2 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    >
                      Open changed terms document
                    </a>
                  </p>
                ) : null}

                {currentAudit.status !== 'DRAFT' || scopeReplacementDocId.trim().length > 0 ? (
                  <div className="grid gap-3 sm:grid-cols-3">
                    <div>
                      <label
                        htmlFor="audit-scope-replacement-doc"
                        className="block text-xs font-semibold text-amber-950"
                      >
                        Newly signed evidence document *
                      </label>
                      <select
                        id="audit-scope-replacement-doc"
                        data-testid="audit-scope-replacement-doc-select"
                        disabled={savingScope}
                        value={scopeReplacementDocId}
                        onChange={(event) => {
                          const nextId = event.target.value;
                          if (nextId.trim() !== scopeReplacementDocId.trim()) {
                            setScopeReplacementSignedDate('');
                          }
                          setScopeReplacementDocId(nextId);
                        }}
                        className="mt-1 block w-full rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        <option value="">Select newly uploaded signed document…</option>
                        {evidenceList
                          .filter(
                            (ev) =>
                              ev.id !==
                              extractRulesOfEngagementFromDetails(currentAudit.objectiveDetails)
                                ?.documentEvidenceId,
                          )
                          .map((ev) => (
                            <option key={ev.id} value={ev.id}>
                              {ev.fileName} ({formatEvidenceByteSize(ev.size)})
                            </option>
                          ))}
                      </select>
                    </div>

                    <div>
                      <label
                        htmlFor="audit-scope-replacement-signed-by"
                        className="block text-xs font-semibold text-amber-950"
                      >
                        Signed by (name and title) *
                      </label>
                      <input
                        id="audit-scope-replacement-signed-by"
                        data-testid="audit-scope-replacement-signed-by-input"
                        type="text"
                        disabled={savingScope}
                        value={scopeReplacementSignedBy}
                        onChange={(event) => setScopeReplacementSignedBy(event.target.value)}
                        placeholder="e.g. Dana Director, VP Security"
                        className="mt-1 block w-full rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-500 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      />
                    </div>

                    <div>
                      <label
                        htmlFor="audit-scope-replacement-signed-date"
                        className="block text-xs font-semibold text-amber-950"
                      >
                        Signed date *
                      </label>
                      <input
                        id="audit-scope-replacement-signed-date"
                        data-testid="audit-scope-replacement-signed-date-input"
                        type="date"
                        disabled={savingScope}
                        value={scopeReplacementSignedDate}
                        onChange={(event) => setScopeReplacementSignedDate(event.target.value)}
                        className="mt-1 block w-full rounded-lg border border-amber-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      />
                    </div>
                  </div>
                ) : null}
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setScopePanelOpen(false)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingScope}
                data-testid="save-scope-btn"
                className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {savingScope ? 'Saving…' : 'Save scope and dates'}
              </button>
            </div>
          </form>
        ) : null}

        {/* Inline Record Engagement Authorization form (FR-11 / PLAN 4.5) */}
        {authFormOpen && canRecordAuthorization ? (
          <form
            data-testid="record-authorization-form"
            onSubmit={(event) => void handleRecordAuthorization(event)}
            className="space-y-3 rounded-xl border border-amber-300 bg-amber-50/60 p-4"
          >
            <div>
              <h2 className="text-sm font-semibold text-slate-900">
                Record engagement authorization
              </h2>
              <p className="text-xs text-slate-700">
                Needed before the audit can start or be published.
              </p>
            </div>

            {authorizationError ? (
              <p
                role="alert"
                data-testid="record-authorization-error"
                className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
              >
                {authorizationError}
              </p>
            ) : null}

            <div className="grid gap-3 sm:grid-cols-3">
              <div>
                <label
                  htmlFor="workspace-auth-name"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Authorizer name *
                </label>
                <input
                  id="workspace-auth-name"
                  type="text"
                  required
                  value={authName}
                  data-testid="workspace-auth-name-input"
                  onChange={(event) => setAuthName(event.target.value)}
                  placeholder="e.g. Claire Moreau"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="workspace-auth-role"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Authorizer role *
                </label>
                <input
                  id="workspace-auth-role"
                  type="text"
                  required
                  value={authRole}
                  data-testid="workspace-auth-role-input"
                  onChange={(event) => setAuthRole(event.target.value)}
                  placeholder="e.g. CISO"
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>

              <div>
                <label
                  htmlFor="workspace-auth-date"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Authorization date *
                </label>
                <input
                  id="workspace-auth-date"
                  type="date"
                  required
                  value={authDate}
                  data-testid="workspace-auth-date-input"
                  onChange={(event) => setAuthDate(event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                />
              </div>
            </div>

            {evidenceList.length > 0 ? (
              <div>
                <label
                  htmlFor="workspace-auth-evidence"
                  className="block text-xs font-semibold text-slate-800"
                >
                  Signed authorization evidence document (optional)
                </label>
                <select
                  id="workspace-auth-evidence"
                  value={authDocumentEvidenceId}
                  data-testid="workspace-auth-evidence-select"
                  onChange={(event) => setAuthDocumentEvidenceId(event.target.value)}
                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  <option value="">None linked</option>
                  {evidenceList.map((ev) => (
                    <option key={ev.id} value={ev.id}>
                      {ev.fileName}
                    </option>
                  ))}
                </select>
              </div>
            ) : null}

            <div className="flex flex-wrap items-center justify-end gap-2">
              <button
                type="button"
                onClick={() => setAuthFormOpen(false)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={savingAuthorization}
                data-testid="save-authorization-btn"
                className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                {savingAuthorization ? 'Saving…' : 'Save authorization'}
              </button>
            </div>
          </form>
        ) : null}

        {transitionError ? (
          <div
            role="alert"
            data-testid="audit-transition-error"
            className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
          >
            {transitionError}
          </div>
        ) : null}

        {saveError ? (
          <div
            role="alert"
            className="rounded-lg border border-rose-300 bg-rose-50 px-3.5 py-2 text-xs font-medium text-rose-950"
          >
            {saveError}
          </div>
        ) : null}

        {/* Secondary workspace view (Findings / Risk matrix / Next steps / Report / Modules) */}
        {activeModuleKey === 'control_mapping' ? (
          <ControlsWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            frameworks={liveComplianceControls?.frameworks ?? []}
            overallCoverage={liveComplianceControls?.overallCoverage ?? coverage([])}
            loading={loadingControls}
            loadError={controlsLoadError}
            canOverrideControls={effectiveCanOverrideControls}
            onOverrideSaved={handleControlOverrideSaved}
            onJumpToChecklistItem={handleJumpToChecklistItemFromControls}
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'evidence_requests' ? (
          <EvidenceRequestsWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            requests={evidenceRequests}
            responders={auditResponders}
            pendingInvitations={pendingResponderInvitations}
            items={items}
            availableControlRefs={availableControlRefsForRequests}
            canManageEvidenceRequests={effectiveCanManageEvidenceRequests}
            canManageResponders={canAssignAuditors}
            onRequestsChange={(next) => {
              setEvidenceRequests(next);
              void refreshActivityFeed();
            }}
            onRespondersChange={handleRespondersStateChange}
            onJumpToChecklistItem={handleJumpToChecklistItemById}
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'auditee_responses' ? (
          <CorrectiveActionPlansWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            auditeeName={currentAudit.auditee.name}
            publishedAt={currentAudit.publishedAt}
            partyDetails={currentAudit.partyDetails}
            findings={findings}
            correctiveActionPlans={correctiveActionPlans}
            responders={auditResponders}
            pendingInvitations={pendingResponderInvitations}
            canShareFindingsWithAuditee={effectiveCanShareFindingsWithAuditee}
            canDecideCaps={effectiveCanDecideCaps}
            canManageResponders={canAssignAuditors}
            onCapsChange={(nextCaps) => {
              setCorrectiveActionPlans(nextCaps);
              void refreshActivityFeed();
            }}
            onFindingUpdated={(updatedFinding) => {
              setFindings((prev) =>
                prev.map((existing) =>
                  existing.id === updatedFinding.id ? updatedFinding : existing,
                ),
              );
              void refreshActivityFeed();
            }}
            onActionCreatedFromCap={handleActionCreated}
            onRespondersChange={handleRespondersStateChange}
            onJumpToFinding={(findingId) => {
              setFocusedFindingId(findingId);
              setActiveModuleKey(null);
              setActiveTopView('findings');
            }}
            onJumpToNextSteps={() => {
              setActiveModuleKey(null);
              setActiveTopView('next-steps');
            }}
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'rules_of_engagement' ? (
          <RulesOfEngagementWorkspacePanel
            audit={currentAudit}
            evidenceList={evidenceList}
            isEditableAudit={isAuditChecklistEditable(currentAudit.status)}
            canUpdateAudit={canUpdateAudit}
            canManageEvidence={canManageEvidence}
            onAuditEnvelopeUpdated={handleAuditEnvelopeUpdated}
            onEvidenceCreated={handleFindingEvidenceCreated}
            onReturnToChecklist={() => setActiveModuleKey(null)}
            onEditScopeAndDates={handleOpenScopeEditor}
            scanSourceIp={scanSourceIp}
          />
        ) : activeModuleKey === 'attack_narrative' ? (
          <AttackNarrativeWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            steps={attackSteps}
            findings={findings}
            evidenceList={evidenceList}
            isEditableAudit={isAuditChecklistEditable(currentAudit.status)}
            canManageAttackSteps={effectiveCanManageAttackSteps}
            canManageEvidence={canManageEvidence}
            onStepsChange={(nextSteps) => {
              setAttackSteps(nextSteps);
              void refreshActivityFeed();
            }}
            onEvidenceCreated={handleFindingEvidenceCreated}
            onJumpToFinding={handleOpenFindingDetail}
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'social_engineering_campaigns' ? (
          <SeCampaignsWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            campaigns={seCampaigns}
            evidenceList={evidenceList}
            isEditableAudit={isAuditChecklistEditable(currentAudit.status)}
            canManageSeCampaigns={effectiveCanManageSeCampaigns}
            canManageEvidence={canManageEvidence}
            onCampaignsChange={(nextCampaigns, nextGateSeCampaigns) => {
              setSeCampaigns(nextCampaigns);
              setGateSnapshot((prev) => ({
                ...prev,
                seCampaigns: nextGateSeCampaigns,
              }));
              void refreshActivityFeed();
            }}
            onEvidenceCreated={handleFindingEvidenceCreated}
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'asset_register' ? (
          <AssetsWorkspacePanel
            auditeeId={currentAudit.auditee.id}
            auditeeName={currentAudit.auditee.name}
            assets={assets}
            canManageAssets={effectiveCanManageAssets}
            onAssetsChange={(nextAssets) => {
              setAssets(nextAssets);
              const assetById = new Map(nextAssets.map((a) => [a.id, a] as const));
              setRisks((prev) =>
                prev.map((r) => ({
                  ...r,
                  assets: r.assetIds
                    .map((id) => assetById.get(id))
                    .filter((a): a is AssetResponse => a !== undefined),
                })),
              );
              void refreshActivityFeed();
            }}
            onOpenRiskRegister={
              showRiskRegisterWorkspaceModule
                ? () => setActiveModuleKey('risk_register')
                : undefined
            }
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'risk_register' ? (
          <RiskRegisterWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            riskAppetite={riskAppetite}
            risks={risks}
            assets={assets}
            findings={findings}
            canManageRisks={effectiveCanManageRisks}
            canAcceptRisks={effectiveCanAcceptRisks}
            canManageActions={canManageActions}
            onRisksChange={(
              nextRisks: readonly RiskEntryResponse[],
              nextGateRisks: readonly GateRiskEntryInput[],
            ) => {
              setRisks(nextRisks);
              setGateSnapshot((prev) => ({
                ...prev,
                riskEntries: nextGateRisks,
              }));
              setTransitionError(null);
              void refreshActivityFeed();
            }}
            onActionsReplaced={handleActionsReplaced}
            onOpenAssets={
              showAssetRegisterWorkspaceModule
                ? () => setActiveModuleKey('asset_register')
                : undefined
            }
            onOpenNextSteps={() => {
              setActiveModuleKey(null);
              setActiveTopView('next-steps');
            }}
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'trigger_event' ? (
          <EventTriggerWorkspacePanel
            audit={currentAudit}
            profile={profile}
            canUpdateAudit={canUpdateAudit}
            onAuditEnvelopeUpdated={handleAuditEnvelopeUpdated}
            onOpenTimeline={
              showTimelineWorkspaceModule ? () => setActiveModuleKey('timeline') : undefined
            }
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey === 'timeline' ? (
          <TimelineWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            entries={timelineEntries}
            evidenceList={evidenceList}
            canManageTimeline={effectiveCanManageTimeline}
            canUploadEvidence={canUploadEvidence}
            onEntriesChange={(nextEntries) => {
              setTimelineEntries(nextEntries);
              void refreshActivityFeed();
            }}
            onEvidenceCreated={(confirmed) => {
              setEvidenceList((prev) => [...prev, confirmed]);
              void refreshActivityFeed();
            }}
            onOpenTriggerPanel={
              showTriggerEventWorkspaceModule
                ? () => setActiveModuleKey('trigger_event')
                : undefined
            }
            onReturnToChecklist={() => setActiveModuleKey(null)}
          />
        ) : activeModuleKey !== null ? (
          <section
            aria-label="Audit profile module"
            data-testid={`workspace-module-panel-${activeModuleKey}`}
            className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
          >
            <h2 className="text-lg font-semibold text-slate-900">
              {MODULE_KEY_DESCRIPTORS[activeModuleKey].label}
            </h2>
            <p className="mt-1 text-sm text-slate-700">
              {MODULE_KEY_DESCRIPTORS[activeModuleKey].summary}
            </p>
            <div className="mt-4">
              <button
                type="button"
                onClick={() => setActiveModuleKey(null)}
                className="rounded-lg bg-brand px-3.5 py-2 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Back to checklist
              </button>
            </div>
          </section>
        ) : activeTopView === 'activity' ? (
          <section
            aria-label="Audit activity feed"
            data-testid="workspace-activity-feed"
            className="space-y-4 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
          >
            <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 pb-4">
              <div>
                <h2 className="text-lg font-semibold text-slate-900">
                  Audit activity feed ({activityEntries.length})
                </h2>
                <p className="mt-0.5 text-xs text-slate-700">
                  Append-only log of audit creation, item result and notes updates, custom items,
                  and comments.
                </p>
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <button
                  type="button"
                  disabled={refreshingActivity}
                  onClick={() => void refreshActivityFeed()}
                  className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {refreshingActivity ? 'Refreshing…' : 'Refresh activity'}
                </button>
                <button
                  type="button"
                  onClick={() => setActiveTopView('checklist')}
                  className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  Back to checklist
                </button>
              </div>
            </div>

            {activityEntries.length === 0 ? (
              <p className="py-6 text-center text-sm text-slate-700">
                No activity recorded on this audit yet.
              </p>
            ) : (
              <ul data-testid="workspace-activity-list" className="divide-y divide-slate-200">
                {activityEntries.map((entry) => (
                  <li
                    key={entry.id}
                    data-testid={`activity-entry-${entry.action}`}
                    className="flex flex-wrap items-center justify-between gap-2 py-3 text-sm"
                  >
                    <div className="space-y-0.5">
                      <p className="font-medium text-slate-900">
                        {describeAuditActivityEntry({
                          action: entry.action,
                          entityType: entry.entityType,
                          actorName: entry.actor?.name ?? null,
                          meta: entry.meta,
                        })}
                      </p>
                      <p className="text-xs text-slate-700">
                        <code className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-xs text-slate-800">
                          {entry.action}
                        </code>
                        {' · '}
                        <span>{entry.entityType}</span>
                      </p>
                    </div>
                    <span className="text-xs font-medium text-slate-700">
                      {formatTestedTimestamp(entry.createdAt) ?? entry.createdAt}
                    </span>
                  </li>
                ))}
              </ul>
            )}
          </section>
        ) : activeTopView === 'findings' ? (
          <FindingsWorkspacePanel
            audit={currentAudit}
            profile={profile}
            items={items}
            findings={findings}
            comments={comments}
            evidenceList={evidenceList}
            actorRole={actorRole}
            isEditableAudit={isAuditChecklistEditable(currentAudit.status)}
            canCreateFindings={canCreateFindings}
            canUpdateFindings={canUpdateFindings}
            canDeleteFindings={canDeleteFindings}
            canVerifyFindings={canVerifyFindings}
            canManageEvidence={canManageEvidence}
            pendingDraft={pendingFindingDraft}
            focusedFindingId={focusedFindingId}
            matrixCellFilter={matrixCellFilter}
            scannerFilter={scannerFilter}
            onClearScannerFilter={() => setScannerFilter(null)}
            onConsumePendingDraft={handleConsumePendingDraft}
            onConsumeFocusedFinding={handleConsumeFocusedFinding}
            onClearMatrixCellFilter={() => setMatrixCellFilter(null)}
            onBackToRiskMatrix={() => setActiveTopView('risk-matrix')}
            onFindingCreated={handleFindingCreated}
            onFindingUpdated={handleFindingUpdated}
            onFindingDeleted={handleFindingDeleted}
            onFindingVerified={handleFindingVerified}
            onEvidenceCreated={handleFindingEvidenceCreated}
            onEvidenceUpdated={handleFindingEvidenceUpdated}
            onEvidenceDownloaded={() => void refreshActivityFeed()}
            onReturnToChecklist={() => setActiveTopView('checklist')}
          />
        ) : activeTopView === 'risk-matrix' ? (
          <RiskMatrixWorkspacePanel
            findings={findings}
            onSelectCell={handleSelectRiskMatrixCell}
            onOpenAllFindings={() => {
              setMatrixCellFilter(null);
              setActiveTopView('findings');
            }}
            onReturnToChecklist={() => setActiveTopView('checklist')}
          />
        ) : activeTopView === 'next-steps' ? (
          <ActionsWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            actions={actions}
            findings={findings}
            retestItems={retestItems}
            ownerMembers={actionOwnerMembers}
            slaDays={slaDays}
            reauditMonths={reauditMonths}
            followUps={followUps}
            canManageActions={canManageActions}
            canUpdateActionStatus={canUpdateActionStatus}
            canManageFollowUps={canManageFollowUps}
            canCreateAudit={canCreateAudit}
            onActionsReplaced={handleActionsReplaced}
            onActionCreated={handleActionCreated}
            onActionUpdated={handleActionUpdated}
            onActionDeleted={handleActionDeleted}
            onFollowUpUpdated={(updated) => {
              setFollowUps((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
              void refreshActivityFeed();
            }}
            onReturnToChecklist={() => setActiveTopView('checklist')}
          />
        ) : activeTopView === 'opinion' && showOpinionWorkspaceModule ? (
          <ExternalAuditOpinionWorkspacePanel
            audit={currentAudit}
            profile={profile}
            findings={findings}
            isEditableAudit={isAuditChecklistEditable(currentAudit.status)}
            canRecordOpinion={effectiveCanRecordOpinion}
            canUpdateAudit={canUpdateAudit}
            onAuditEnvelopeUpdated={handleAuditEnvelopeUpdated}
            onOpenFinding={handleOpenFindingDetail}
            onOpenAllFindings={() => {
              setMatrixCellFilter(null);
              setActiveTopView('findings');
            }}
            onReturnToChecklist={() => setActiveTopView('checklist')}
          />
        ) : activeTopView === 'retest' && retestItems.length > 0 ? (
          <RetestWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            items={retestItems}
            evidenceList={evidenceList}
            canManageRetest={effectiveCanManageRetest}
            canUploadEvidence={canUploadEvidence}
            draftsByItemId={retestDraftsById}
            onDraftChange={handleRetestDraftChange}
            uploadingByItemId={retestUploadingById}
            onUploadingChange={handleRetestUploadingChange}
            onItemUpdated={(updatedItem) => {
              handleRetestDraftChange(updatedItem.id, null);
              setRetestItems((prev) =>
                prev.map((existing) => (existing.id === updatedItem.id ? updatedItem : existing)),
              );
              setGateSnapshot((prev) => ({
                ...prev,
                retestItems: (prev.retestItems ?? []).map((entry) =>
                  entry.id === updatedItem.id
                    ? {
                        id: updatedItem.id,
                        code: updatedItem.sourceSnapshot.code,
                        outcome: updatedItem.outcome,
                      }
                    : entry,
                ),
              }));
              setTransitionError(null);
              void refreshActivityFeed();
            }}
            onEvidenceCreated={handleFindingEvidenceCreated}
            onOpenChecklist={() => setActiveTopView('checklist')}
          />
        ) : activeTopView !== 'checklist' ? (
          <ReportWorkspacePanel
            auditId={currentAudit.id}
            auditStatus={currentAudit.status}
            canPublishRole={can(actorRole, 'audit.publish')}
            canManageSharing={can(actorRole, 'shareLink.manage')}
            canManageFollowUps={canManageFollowUps}
            canCreateAudit={canCreateAudit}
            executiveSummaryDraft={executiveSummaryDraft}
            onExecutiveSummaryDraftChange={setExecutiveSummaryDraft}
            savedExecutiveSummaryOverview={savedExecutiveSummaryOverview}
            onSavedExecutiveSummaryOverviewChange={setSavedExecutiveSummaryOverview}
            onSharingChanged={() => void refreshActivityFeed()}
            onSummaryUpdated={({ hasReviewedSummaryOverview, summaryOverviewIsAiDraft }) => {
              setGateSnapshot((prev) => ({
                ...prev,
                hasReviewedSummaryOverview,
                summaryOverviewIsAiDraft,
              }));
              void refreshActivityFeed();
            }}
            onAuditPublished={(published: PublishAuditReportResponse) => {
              setCurrentAudit((prev) => ({
                ...prev,
                status: published.auditStatus,
                publishedAt: published.publishedAt,
              }));
              if (published.followUps) {
                setFollowUps(published.followUps);
              }
              setCustomItemFormOpen(false);
              setAuthFormOpen(false);
              setExecutiveSummaryDraft(null);
              void refreshActivityFeed();
            }}
            onFollowUpUpdated={(updated) => {
              setFollowUps((prev) => prev.map((item) => (item.id === updated.id ? updated : item)));
              void refreshActivityFeed();
            }}
            onReturnToChecklist={() => setActiveTopView('checklist')}
          />
        ) : (
          <>
            {/* MOBILE WEB FALLBACK SWITCHER (< 1024px stacked pane navigation per PLAN 4.2) */}
            <nav
              aria-label="Mobile workspace pane switcher"
              data-testid="mobile-pane-switcher"
              className="grid grid-cols-2 gap-1 rounded-xl border border-slate-200 bg-white p-1 lg:hidden"
            >
              {(
                [
                  { key: 'areas', label: 'Checklist' },
                  { key: 'detail', label: 'Check detail' },
                ] as const
              ).map((pane) => {
                const isCurrent = mobilePane === pane.key;
                return (
                  <button
                    key={pane.key}
                    type="button"
                    aria-current={isCurrent ? 'true' : undefined}
                    onClick={() => setMobilePane(pane.key)}
                    className={`rounded-lg px-3 py-2 text-sm font-semibold ${FOCUS_RING} ${
                      isCurrent ? 'bg-ink text-white' : 'text-slate-700 hover:bg-slate-100'
                    }`}
                  >
                    {pane.label}
                  </button>
                );
              })}
            </nav>

            {/* TWO-PANE WORKSPACE: area and check tree, then the selected check (SPEC §9.5 & PLAN 4.2) */}
            <div
              data-testid="audit-workspace-grid"
              className="grid items-start gap-5 lg:grid-cols-[21rem_minmax(0,1fr)]"
            >
              <section
                aria-label="Checklist areas and checks"
                data-testid="workspace-left-pane"
                className={`${mobilePane === 'areas' ? 'block' : 'hidden'} rounded-xl border border-slate-200 bg-white lg:sticky lg:top-4 lg:block lg:max-h-[calc(100vh-2rem)] lg:overflow-y-auto`}
              >
                <div className="border-b border-slate-200 p-3">
                  <h2 className="sr-only">Filter checks</h2>
                  <div className="flex flex-wrap gap-1.5">
                    {WORKSPACE_FILTER_OPTIONS.map((opt) => {
                      const isActive = activeFilter === opt.key;
                      return (
                        <button
                          key={opt.key}
                          type="button"
                          data-testid={`workspace-filter-${opt.key}`}
                          aria-pressed={isActive}
                          onClick={() => setActiveFilter(opt.key)}
                          className={`rounded-md border px-2 py-1 text-xs font-medium ${FOCUS_RING} ${
                            isActive
                              ? 'border-ink bg-ink text-white'
                              : 'border-slate-200 bg-white text-slate-700 hover:bg-slate-50'
                          }`}
                        >
                          {opt.label}{' '}
                          <span className={isActive ? 'text-slate-200' : 'text-slate-500'}>
                            {filterCounts[opt.key]}
                          </span>
                        </button>
                      );
                    })}
                  </div>
                </div>

                <div className="space-y-4 p-2">
                  {sections.templates.map((tplSection) => {
                    const tplProg = checklistProgress.byTemplate[tplSection.templateKey] ?? {
                      completed: 0,
                      total: 0,
                      percent: 0,
                    };
                    return (
                      <div key={tplSection.templateKey}>
                        <div className="flex items-center justify-between gap-2 px-2 pb-1 pt-2">
                          <h2 className="text-xs font-semibold text-slate-600">
                            {tplSection.templateName}
                          </h2>
                          <span className="text-xs font-medium tabular-nums text-slate-600">
                            {tplProg.percent}%
                          </span>
                        </div>
                        <ul>
                          {tplSection.areas.map((area) => {
                            const compId = compositeAreaId(tplSection.templateKey, area.areaKey);
                            const isSelected = selectedAreaEntry?.compositeId === compId;
                            const areaProg = checklistProgress.byTemplateArea[
                              tplSection.templateKey
                            ]?.[area.areaKey] ?? {
                              completed: 0,
                              total: 0,
                              percent: 0,
                            };
                            const isDone = area.hasApplicableItems && areaProg.percent === 100;

                            return (
                              <li key={compId}>
                                <button
                                  type="button"
                                  data-testid={`workspace-area-btn-${area.areaKey}`}
                                  aria-current={isSelected ? 'true' : undefined}
                                  aria-expanded={isSelected}
                                  onClick={() => handleSelectArea(compId)}
                                  className={`flex w-full items-baseline gap-2.5 rounded-lg px-2 py-2.5 text-left text-sm ${FOCUS_RING} ${
                                    isSelected
                                      ? 'font-semibold text-slate-900'
                                      : 'text-slate-800 hover:bg-slate-50'
                                  }`}
                                >
                                  <span className="w-5 shrink-0 font-mono text-xs tabular-nums text-slate-500">
                                    {String(area.number).padStart(2, '0')}
                                  </span>
                                  <span className="min-w-0 flex-1 leading-snug">{area.title}</span>
                                  <span
                                    data-testid={
                                      isSelected ? 'workspace-area-progress-text' : undefined
                                    }
                                    className={`shrink-0 text-xs tabular-nums ${
                                      isDone
                                        ? 'font-semibold text-emerald-800'
                                        : 'font-medium text-slate-600'
                                    }`}
                                  >
                                    {area.hasApplicableItems
                                      ? isDone
                                        ? `Done ${areaProg.completed}/${areaProg.total}`
                                        : `${areaProg.completed}/${areaProg.total}`
                                      : 'n/a'}
                                  </span>
                                </button>

                                {isSelected ? (
                                  <div
                                    data-testid="workspace-center-pane"
                                    className="mb-2 ml-[1.15rem] border-l border-slate-200"
                                  >
                                    {!area.hasApplicableItems ? (
                                      <p className="px-3 py-2 text-xs text-slate-600">
                                        {area.emptyStateLabel}
                                      </p>
                                    ) : visibleAreaItems.length === 0 ? (
                                      <p className="px-3 py-2 text-xs text-slate-600">
                                        No checks in this area match the filter.
                                      </p>
                                    ) : (
                                      <ul data-testid="workspace-area-items-list">
                                        {visibleAreaItems.map((item) => {
                                          const isItemSelected = item.id === selectedItemId;
                                          const resultMeta = ITEM_RESULT_META[item.result];
                                          const wasPriorFailed =
                                            currentAudit.followUpOrigin?.priorFailedItemKeys.includes(
                                              item.itemKey,
                                            ) ?? false;
                                          return (
                                            <li key={item.id}>
                                              <button
                                                type="button"
                                                data-testid={`workspace-item-row-${item.itemKey}`}
                                                aria-current={isItemSelected ? 'true' : undefined}
                                                onClick={() => handleSelectItem(item.id)}
                                                className={`-ml-px grid w-full grid-cols-[3.25rem_minmax(0,1fr)] gap-x-2 border-l-2 py-2 pl-3 pr-2 text-left text-[0.8125rem] ${FOCUS_RING} ${
                                                  isItemSelected
                                                    ? 'rounded-r-lg border-brand bg-mist'
                                                    : 'border-transparent hover:bg-slate-50'
                                                }`}
                                              >
                                                <code className="pt-px font-mono text-xs text-slate-600">
                                                  {item.itemKey}
                                                </code>
                                                <span className="min-w-0">
                                                  <span
                                                    className={`block leading-snug ${
                                                      isItemSelected
                                                        ? 'font-semibold text-slate-900'
                                                        : 'text-slate-800'
                                                    }`}
                                                  >
                                                    {item.title}
                                                  </span>
                                                  <span className="mt-0.5 flex flex-wrap items-center gap-x-2 text-xs">
                                                    <span
                                                      data-testid={`workspace-item-chip-${item.itemKey}`}
                                                      className={
                                                        item.result === 'NOT_STARTED'
                                                          ? 'sr-only'
                                                          : `font-semibold ${RESULT_TEXT_CLASS[item.result]}`
                                                      }
                                                    >
                                                      {resultMeta.label}
                                                    </span>
                                                    {item.isCustom ? (
                                                      <span className="text-slate-600">Custom</span>
                                                    ) : null}
                                                    {wasPriorFailed ? (
                                                      <span
                                                        data-testid={`workspace-prior-failed-badge-${item.itemKey}`}
                                                        className="font-medium text-amber-900"
                                                      >
                                                        Failed last time
                                                      </span>
                                                    ) : null}
                                                    <span
                                                      data-testid={`workspace-item-evidence-${item.itemKey}`}
                                                      className="sr-only"
                                                    >
                                                      Evidence: {item.evidenceCount}
                                                    </span>
                                                    {item.findingCount > 0 ? (
                                                      <span
                                                        data-testid={`workspace-item-findings-${item.itemKey}`}
                                                        className="text-slate-600"
                                                      >
                                                        {item.findingCount}{' '}
                                                        {item.findingCount === 1
                                                          ? 'finding'
                                                          : 'findings'}
                                                      </span>
                                                    ) : null}
                                                  </span>
                                                </span>
                                              </button>
                                            </li>
                                          );
                                        })}
                                      </ul>
                                    )}
                                    {canAddCustomItems ? (
                                      <button
                                        type="button"
                                        data-testid="open-custom-item-form-btn"
                                        aria-expanded={customItemFormOpen}
                                        onClick={() => {
                                          setCustomItemError(null);
                                          setCustomItemFormOpen((prev) => !prev);
                                          setMobilePane('detail');
                                        }}
                                        className={`ml-3 mt-1 rounded text-xs font-semibold text-brand underline-offset-4 hover:underline ${FOCUS_RING}`}
                                      >
                                        {customItemFormOpen
                                          ? 'Close custom check form'
                                          : 'Add custom check'}
                                      </button>
                                    ) : null}
                                  </div>
                                ) : null}
                              </li>
                            );
                          })}
                        </ul>
                      </div>
                    );
                  })}
                </div>

                {enabledModuleTabs.length > 0 || showOpinionWorkspaceModule ? (
                  <div
                    data-testid="workspace-profile-modules"
                    className="border-t border-slate-200 p-2"
                  >
                    <h2 className="px-2 pb-1 pt-2 text-xs font-semibold text-slate-600">
                      Audit modules
                    </h2>
                    <ul>
                      {showOpinionWorkspaceModule ? (
                        <li>
                          <button
                            type="button"
                            data-testid="workspace-module-tab-opinion"
                            onClick={() => {
                              setActiveModuleKey(null);
                              setActiveTopView('opinion');
                            }}
                            className={`flex w-full items-center justify-between rounded-lg px-2 py-2 text-left text-sm text-slate-800 hover:bg-slate-50 ${FOCUS_RING}`}
                          >
                            <span>Opinion and attestation</span>
                            {currentAudit.opinion ? (
                              <span className="text-xs font-semibold text-emerald-800">
                                Recorded
                              </span>
                            ) : null}
                          </button>
                        </li>
                      ) : null}
                      {enabledModuleTabs.map((mod) => (
                        <li key={mod.key}>
                          <button
                            type="button"
                            data-testid={`workspace-module-tab-${mod.key}`}
                            onClick={() => setActiveModuleKey(mod.key)}
                            className={`flex w-full items-center rounded-lg px-2 py-2 text-left text-sm text-slate-800 hover:bg-slate-50 ${FOCUS_RING}`}
                          >
                            {mod.label}
                          </button>
                        </li>
                      ))}
                    </ul>
                  </div>
                ) : null}
              </section>

              {/* SELECTED CHECK DETAIL */}
              <section
                aria-label="Selected checklist item detail"
                data-testid="workspace-right-pane"
                className={`${mobilePane === 'detail' ? 'block' : 'hidden'} min-w-0 space-y-6 rounded-xl border border-slate-200 bg-white p-5 sm:p-7 lg:block`}
              >
                <div className="lg:hidden">
                  <button
                    type="button"
                    onClick={() => setMobilePane('areas')}
                    className={`rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-50 ${FOCUS_RING}`}
                  >
                    Back to checklist
                  </button>
                </div>

                {customItemFormOpen && canAddCustomItems && selectedAreaEntry ? (
                  <form
                    data-testid="custom-item-form"
                    onSubmit={(e) => void handleCreateCustomItem(e)}
                    className="mt-3 space-y-3 rounded-xl border border-slate-300 bg-slate-50 p-4"
                  >
                    <div className="flex items-center justify-between">
                      <h3 className="text-xs font-semibold text-slate-800">
                        Add custom check to Area {selectedAreaEntry.area.areaKey} (this audit only)
                      </h3>
                    </div>

                    {customItemError ? (
                      <p
                        role="alert"
                        className="rounded-lg border border-rose-300 bg-rose-50 px-3 py-1.5 text-xs font-medium text-rose-950"
                      >
                        {customItemError}
                      </p>
                    ) : null}

                    <div className="grid gap-3 sm:grid-cols-3">
                      <div className="sm:col-span-2">
                        <label
                          htmlFor="custom-item-title"
                          className="block text-xs font-semibold text-slate-800"
                        >
                          Custom check title *
                        </label>
                        <input
                          id="custom-item-title"
                          type="text"
                          required
                          value={customTitle}
                          onChange={(event) => setCustomTitle(event.target.value)}
                          placeholder="e.g. Verify GraphQL introspection disabled in production"
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>

                      <div>
                        <label
                          htmlFor="custom-item-severity"
                          className="block text-xs font-semibold text-slate-800"
                        >
                          Default severity
                        </label>
                        <select
                          id="custom-item-severity"
                          value={customSeverity}
                          onChange={(event) => setCustomSeverity(event.target.value as RiskLevel)}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          {RiskLevelValues.map((lvl) => (
                            <option key={lvl} value={lvl}>
                              {lvl}
                            </option>
                          ))}
                        </select>
                      </div>
                    </div>

                    <div className="grid gap-3 sm:grid-cols-2">
                      <div>
                        <label
                          htmlFor="custom-item-why"
                          className="block text-xs font-semibold text-slate-800"
                        >
                          Why it matters (optional)
                        </label>
                        <textarea
                          id="custom-item-why"
                          rows={2}
                          value={customWhy}
                          onChange={(event) => setCustomWhy(event.target.value)}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>

                      <div>
                        <label
                          htmlFor="custom-item-pass-criteria"
                          className="block text-xs font-semibold text-slate-800"
                        >
                          Pass criteria (optional)
                        </label>
                        <textarea
                          id="custom-item-pass-criteria"
                          rows={2}
                          value={customPassCriteria}
                          onChange={(event) => setCustomPassCriteria(event.target.value)}
                          className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        />
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="custom-item-how"
                        className="block text-xs font-semibold text-slate-800"
                      >
                        How to test (one step per line, optional)
                      </label>
                      <textarea
                        id="custom-item-how"
                        rows={2}
                        value={customHowToTest}
                        onChange={(event) => setCustomHowToTest(event.target.value)}
                        className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      />
                    </div>

                    <div className="flex flex-wrap items-center justify-end gap-2">
                      <button
                        type="button"
                        onClick={() => setCustomItemFormOpen(false)}
                        className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        Cancel
                      </button>
                      <button
                        type="submit"
                        disabled={creatingCustomItem}
                        data-testid="submit-custom-item-btn"
                        className="rounded-lg bg-brand px-3.5 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        {creatingCustomItem ? 'Adding…' : 'Create custom item'}
                      </button>
                    </div>
                  </form>
                ) : null}

                {selectedItem ? (
                  <>
                    <header className="space-y-2">
                      <div className="flex flex-wrap items-center justify-between gap-2 text-sm text-slate-600">
                        <p className="flex flex-wrap items-center gap-x-2">
                          {selectedAreaEntry ? <span>{selectedAreaEntry.area.title}</span> : null}
                          <span aria-hidden="true">·</span>
                          <code
                            data-testid="detail-item-key"
                            className="font-mono text-[0.8125rem] font-medium text-slate-800"
                          >
                            {selectedItem.itemKey}
                          </code>
                          {selectedItemIndex >= 0 ? (
                            <>
                              <span aria-hidden="true">·</span>
                              <span>
                                {selectedItemIndex + 1} of {visibleAreaItems.length}
                              </span>
                            </>
                          ) : null}
                        </p>
                        <span
                          className={`inline-flex items-center rounded-full border px-2.5 py-0.5 text-xs font-semibold ${SEVERITY_BADGE_META[selectedItem.guidance.defaultSeverity].className}`}
                        >
                          {SEVERITY_BADGE_META[selectedItem.guidance.defaultSeverity].label} by
                          default
                        </span>
                      </div>

                      <h2 className="text-xl font-bold leading-snug tracking-tight text-slate-900 sm:text-2xl">
                        {selectedItem.title}
                      </h2>
                      {selectedItem.guidance.why ? (
                        <p className="max-w-3xl text-[0.95rem] leading-relaxed text-slate-700">
                          {selectedItem.guidance.why}
                        </p>
                      ) : null}
                      {selectedItem.testedBy ? (
                        <p data-testid="detail-tested-by" className="text-xs text-slate-600">
                          Tested by{' '}
                          <strong className="font-semibold text-slate-800">
                            {selectedItem.testedBy.name}
                          </strong>
                          {formatTestedTimestamp(selectedItem.testedAt)
                            ? `, ${formatTestedTimestamp(selectedItem.testedAt)}`
                            : ''}
                        </p>
                      ) : (
                        <p className="text-xs text-slate-600">Not tested yet</p>
                      )}
                    </header>

                    <div role="group" aria-label="Result" className="flex flex-wrap gap-2">
                      {(
                        [...PRIMARY_RESULT_SHORTCUT_BUTTONS, 'NEEDS_REVIEW', 'NOT_STARTED'] as const
                      ).map((resKey) => {
                        const meta = ITEM_RESULT_META[resKey];
                        const isSelected = selectedItem.result === resKey;
                        return (
                          <button
                            key={resKey}
                            type="button"
                            disabled={!canEditChecklist}
                            data-testid={`item-result-btn-${resKey}`}
                            aria-pressed={isSelected}
                            onClick={() => handleSetItemResult(selectedItem.id, resKey)}
                            className={`inline-flex items-center gap-2.5 rounded-lg border px-3.5 py-2 text-sm font-semibold transition disabled:opacity-50 ${FOCUS_RING} ${
                              isSelected
                                ? meta.activeButtonClassName
                                : resKey === 'NOT_STARTED'
                                  ? 'border-transparent text-slate-600 hover:bg-slate-50'
                                  : 'border-slate-200 bg-white text-slate-900 hover:bg-slate-50'
                            }`}
                          >
                            <span>{meta.label}</span>
                            {meta.shortcut ? (
                              <kbd className="rounded border border-slate-200 border-b-2 bg-white px-1.5 font-mono text-[0.6875rem] font-medium text-slate-700">
                                {meta.shortcut}
                              </kbd>
                            ) : null}
                          </button>
                        );
                      })}
                    </div>

                    {/* Create finding prompt when FAIL or PARTIAL (FR-34 / SPEC §9.5) */}
                    {(selectedItem.result === 'FAIL' || selectedItem.result === 'PARTIAL') &&
                    canCreateFindings &&
                    isAuditChecklistEditable(currentAudit.status) &&
                    findingPromptDismissedForItem !== selectedItem.id ? (
                      <div
                        data-testid="create-finding-prompt"
                        className="flex flex-wrap items-center gap-3 rounded-xl border border-rose-200 bg-rose-50 px-4 py-3 text-sm text-rose-950"
                      >
                        <div className="min-w-0 flex-1">
                          <p className="font-semibold">
                            Marked as {ITEM_RESULT_META[selectedItem.result].label.toLowerCase()}.
                            Record a finding?
                          </p>
                          <p className="mt-0.5 text-rose-900">
                            The finding starts with{' '}
                            {SEVERITY_BADGE_META[
                              selectedItem.guidance.defaultSeverity
                            ].label.toLowerCase()}{' '}
                            risk and this check&apos;s remediation guidance.
                          </p>
                        </div>
                        <div className="flex flex-wrap items-center gap-2">
                          <button
                            type="button"
                            data-testid="create-finding-prompt-btn"
                            onClick={() => handleStartCreateFindingFromItem(selectedItem)}
                            className="rounded-lg bg-rose-800 px-3 py-1.5 text-sm font-semibold text-white hover:bg-rose-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            Create finding
                          </button>
                          <button
                            type="button"
                            onClick={() => setFindingPromptDismissedForItem(selectedItem.id)}
                            className="rounded-lg border border-rose-200 bg-white px-3 py-1.5 text-sm font-medium text-rose-950 hover:bg-rose-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            Dismiss
                          </button>
                        </div>
                      </div>
                    ) : null}

                    <div className="grid gap-x-8 gap-y-6 border-t border-slate-200 pt-6 xl:grid-cols-[minmax(0,1.1fr)_minmax(0,1fr)]">
                      <div className="min-w-0 space-y-6">
                        <div>
                          <div className="flex items-baseline justify-between gap-2">
                            <label
                              htmlFor="workspace-item-notes"
                              className="block text-sm font-semibold text-slate-900"
                            >
                              Auditor notes
                            </label>
                            <span className="text-xs text-slate-600">Markdown supported</span>
                          </div>
                          <textarea
                            id="workspace-item-notes"
                            rows={5}
                            disabled={!canEditChecklist}
                            value={selectedItem.notes ?? ''}
                            onChange={(event) =>
                              handleNotesChange(selectedItem.id, event.target.value)
                            }
                            onBlur={() => flushDebouncedNotesForItem(selectedItem.id)}
                            placeholder="Observations, tested endpoints, configuration, or your reasoning"
                            className={`mt-2 block w-full rounded-lg border border-slate-200 bg-white px-3 py-2.5 text-sm leading-relaxed text-slate-900 placeholder:text-slate-500 disabled:bg-slate-50 ${FOCUS_RING}`}
                          />
                        </div>

                        {/* Linked findings & direct Create finding trigger (FR-34 / SPEC §9.5) */}
                        {selectedItemFindings.length > 0 ||
                        (canCreateFindings && isAuditChecklistEditable(currentAudit.status)) ? (
                          <div
                            data-testid="item-linked-findings-panel"
                            className="space-y-2.5 text-sm text-slate-800"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <h3 className="font-semibold text-slate-900">
                                Linked findings{' '}
                                <span className="font-medium text-slate-500">
                                  {selectedItemFindings.length}
                                </span>
                              </h3>
                              {canCreateFindings &&
                              isAuditChecklistEditable(currentAudit.status) ? (
                                <button
                                  type="button"
                                  data-testid="item-create-finding-btn"
                                  onClick={() => handleStartCreateFindingFromItem(selectedItem)}
                                  className="rounded-lg border border-slate-200 bg-white px-3 py-1.5 text-sm font-semibold text-slate-900 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  Create finding
                                </button>
                              ) : null}
                            </div>

                            {selectedItemFindings.length > 0 ? (
                              <div className="flex flex-wrap gap-1.5">
                                {selectedItemFindings.map((finding) => {
                                  const sevMeta = SEVERITY_BADGE_META[finding.riskLevel];
                                  return (
                                    <button
                                      key={finding.id}
                                      type="button"
                                      data-testid={`item-finding-link-${finding.code}`}
                                      onClick={() => handleOpenFindingDetail(finding.id)}
                                      className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold hover:opacity-90 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${sevMeta.className}`}
                                    >
                                      {sevMeta.icon ? (
                                        <span aria-hidden="true">{sevMeta.icon}</span>
                                      ) : null}
                                      <span>
                                        {finding.code} · {sevMeta.label} ({finding.likelihood}×
                                        {finding.impact})
                                      </span>
                                    </button>
                                  );
                                })}
                              </div>
                            ) : (
                              <p className="text-slate-600">
                                No findings linked to this check yet.
                              </p>
                            )}
                          </div>
                        ) : null}

                        <div
                          data-testid="item-evidence-panel"
                          className="space-y-3 text-sm text-slate-800"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <h3 className="font-semibold text-slate-900">
                              Evidence{' '}
                              <span className="font-medium text-slate-500">
                                {selectedItemEvidence.length}
                              </span>
                            </h3>
                            <span className="text-xs text-slate-600">
                              PNG, JPEG, WebP, PDF, TXT, JSON or HAR, up to 25 MB
                            </span>
                          </div>

                          {evidenceError ? (
                            <p
                              role="alert"
                              data-testid="item-evidence-error"
                              className="rounded border border-rose-300 bg-rose-50 px-2.5 py-1.5 text-xs font-medium text-rose-950"
                            >
                              {evidenceError}
                            </p>
                          ) : null}

                          {selectedItemEvidence.length === 0 ? (
                            <p className="text-slate-600">
                              No evidence attached to this check yet.
                            </p>
                          ) : (
                            <ul data-testid="item-evidence-list" className="space-y-2">
                              {selectedItemEvidence.map((ev) => {
                                const isToggling = togglingEvidenceId === ev.id;
                                const isDownloading = downloadingEvidenceId === ev.id;
                                return (
                                  <li
                                    key={ev.id}
                                    data-testid={`item-evidence-row-${ev.id}`}
                                    className="space-y-2 rounded-lg border border-slate-200 bg-white p-3"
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
                                        data-testid={`evidence-visibility-badge-${ev.id}`}
                                        className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${
                                          ev.internalOnly
                                            ? 'border-amber-300 bg-amber-50 text-amber-950'
                                            : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                                        }`}
                                      >
                                        <span>
                                          {ev.internalOnly ? 'Internal only' : 'External-safe'}
                                        </span>
                                      </span>
                                    </div>

                                    <div className="flex flex-wrap items-center justify-end gap-2 border-t border-slate-100 pt-2">
                                      {canManageEvidence ? (
                                        <button
                                          type="button"
                                          disabled={isToggling}
                                          aria-pressed={ev.internalOnly}
                                          data-testid={`evidence-toggle-internal-${ev.id}`}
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
                                        data-testid={`evidence-download-btn-${ev.id}`}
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
                              <label className="flex cursor-pointer items-center gap-2 text-xs font-medium text-slate-800">
                                <input
                                  type="checkbox"
                                  checked={uploadInternalOnly}
                                  disabled={uploadingEvidence}
                                  data-testid="evidence-upload-internal-checkbox"
                                  onChange={(event) => setUploadInternalOnly(event.target.checked)}
                                />
                                <span>
                                  Internal only (hide from external viewers &amp; responders)
                                </span>
                              </label>

                              <div>
                                <label
                                  htmlFor="workspace-item-evidence-file"
                                  className="block text-xs font-semibold text-slate-800"
                                >
                                  {uploadingEvidence
                                    ? 'Uploading & verifying magic bytes…'
                                    : `Attach evidence file on ${selectedItem.itemKey}`}
                                </label>
                                <input
                                  ref={evidenceFileInputRef}
                                  id="workspace-item-evidence-file"
                                  type="file"
                                  accept={EVIDENCE_FILE_INPUT_ACCEPT}
                                  disabled={uploadingEvidence}
                                  data-testid="workspace-item-evidence-file"
                                  onChange={(event) => void handleEvidenceFileChange(event)}
                                  className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 file:mr-2.5 file:rounded-md file:border-0 file:bg-slate-900 file:px-2.5 file:py-1 file:text-xs file:font-semibold file:text-white hover:file:bg-slate-800 disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                />
                              </div>
                            </div>
                          ) : null}
                        </div>
                      </div>

                      <div className="min-w-0 space-y-6">
                        <div className="space-y-4 text-sm">
                          <h3 className="text-sm font-semibold text-slate-900">Guidance</h3>
                          <div>
                            <h4 className="font-semibold text-slate-800">How to test</h4>
                            <ol className="mt-1 list-decimal space-y-1 pl-5 leading-relaxed text-slate-700">
                              {selectedItem.guidance.howToTest.map((step, idx) => (
                                <li key={idx}>{step}</li>
                              ))}
                            </ol>
                          </div>
                          <div>
                            <h4 className="font-semibold text-slate-800">Pass criteria</h4>
                            <p className="mt-1 leading-relaxed text-slate-700">
                              {selectedItem.guidance.passCriteria}
                            </p>
                          </div>
                          {selectedItem.guidance.remediationHint ? (
                            <div>
                              <h4 className="font-semibold text-slate-800">Remediation hint</h4>
                              <p className="mt-1 leading-relaxed text-slate-700">
                                {selectedItem.guidance.remediationHint}
                              </p>
                            </div>
                          ) : null}
                          {selectedItem.guidance.tools.length > 0 ? (
                            <div>
                              <h4 className="font-semibold text-slate-800">Suggested tools</h4>
                              <p className="mt-1 leading-relaxed text-slate-700">
                                {selectedItem.guidance.tools.join(', ')}
                              </p>
                            </div>
                          ) : null}
                          {selectedItem.guidance.references.length > 0 ? (
                            <div>
                              <h4 className="font-semibold text-slate-800">References</h4>
                              <div className="mt-1.5 flex flex-wrap gap-1.5">
                                {selectedItem.guidance.references.map((ref) => (
                                  <code
                                    key={ref}
                                    className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-700"
                                  >
                                    {ref}
                                  </code>
                                ))}
                              </div>
                            </div>
                          ) : null}
                          {selectedItem.guidance.controls.length > 0 ? (
                            <div>
                              <h4 className="font-semibold text-slate-800">
                                Mapped framework controls
                              </h4>
                              <div className="mt-1.5 flex flex-wrap gap-1.5">
                                {selectedItem.guidance.controls.map((ctrl) => (
                                  <code
                                    key={ctrl}
                                    className="rounded-md border border-slate-200 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-700"
                                  >
                                    {ctrl}
                                  </code>
                                ))}
                              </div>
                            </div>
                          ) : null}
                        </div>

                        <div className="space-y-3 border-t border-slate-200 pt-6 text-sm text-slate-800">
                          <h3 className="font-semibold text-slate-900">
                            Comments{' '}
                            <span className="font-medium text-slate-500">
                              {selectedItemComments.length}
                            </span>
                          </h3>

                          {selectedItemComments.length === 0 ? (
                            <p className="text-slate-600">No comments yet.</p>
                          ) : (
                            <ul data-testid="item-comments-list" className="space-y-2.5">
                              {selectedItemComments.map((comment) => (
                                <li
                                  key={comment.id}
                                  className="rounded-lg border border-slate-200 bg-white p-2.5"
                                >
                                  <div className="flex flex-wrap items-center justify-between gap-2 text-xs text-slate-700">
                                    <strong className="font-semibold text-slate-900">
                                      {comment.author.name}
                                    </strong>
                                    <span>
                                      {formatTestedTimestamp(comment.createdAt) ??
                                        comment.createdAt}
                                    </span>
                                  </div>
                                  <p className="mt-1 whitespace-pre-wrap text-xs text-slate-900">
                                    {comment.body}
                                  </p>
                                </li>
                              ))}
                            </ul>
                          )}

                          {canPostComments ? (
                            <form
                              onSubmit={(e) => void handlePostItemComment(e)}
                              className="space-y-2 border-t border-slate-200 pt-2.5"
                            >
                              {commentError ? (
                                <p
                                  role="alert"
                                  className="rounded border border-rose-300 bg-rose-50 px-2.5 py-1 text-xs font-medium text-rose-950"
                                >
                                  {commentError}
                                </p>
                              ) : null}

                              <label
                                htmlFor="workspace-item-comment-input"
                                className="block text-xs font-semibold text-slate-800"
                              >
                                Add comment on {selectedItem.itemKey}
                              </label>
                              <textarea
                                id="workspace-item-comment-input"
                                rows={2}
                                value={commentDraft}
                                onChange={(event) => setCommentDraft(event.target.value)}
                                placeholder="Ask a question or add context for the team"
                                className="block w-full rounded-lg border border-slate-300 bg-white px-2.5 py-1.5 text-xs text-slate-900 placeholder:text-slate-600 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                              />
                              <div className="flex justify-end">
                                <button
                                  type="submit"
                                  disabled={postingComment}
                                  data-testid="post-item-comment-btn"
                                  className="rounded-lg bg-brand px-3 py-1.5 text-xs font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                                >
                                  {postingComment ? 'Posting…' : 'Post comment'}
                                </button>
                              </div>
                            </form>
                          ) : null}
                        </div>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-5">
                      <button
                        type="button"
                        disabled={!previousItem}
                        onClick={() => previousItem && handleSelectItem(previousItem.id)}
                        className={`rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-50 disabled:invisible ${FOCUS_RING}`}
                      >
                        {previousItem ? `Previous: ${previousItem.itemKey}` : 'Previous'}
                      </button>
                      <p className="hidden text-xs text-slate-600 sm:block">
                        Shortcuts{' '}
                        {(['P', 'F', 'R', 'N'] as const).map((key) => (
                          <kbd
                            key={key}
                            className="mx-0.5 rounded border border-slate-200 border-b-2 bg-white px-1.5 font-mono text-[0.6875rem] text-slate-700"
                          >
                            {key}
                          </kbd>
                        ))}{' '}
                        set the result,{' '}
                        <kbd className="mx-0.5 rounded border border-slate-200 border-b-2 bg-white px-1.5 font-mono text-[0.6875rem] text-slate-700">
                          J
                        </kbd>
                        <kbd className="mx-0.5 rounded border border-slate-200 border-b-2 bg-white px-1.5 font-mono text-[0.6875rem] text-slate-700">
                          K
                        </kbd>{' '}
                        move between checks
                      </p>
                      <button
                        type="button"
                        disabled={!nextItem}
                        onClick={() => nextItem && handleSelectItem(nextItem.id)}
                        className={`rounded-lg border border-slate-200 px-3 py-1.5 text-sm font-semibold text-slate-800 hover:bg-slate-50 disabled:invisible ${FOCUS_RING}`}
                      >
                        {nextItem ? `Next: ${nextItem.itemKey}` : 'Next'}
                      </button>
                    </div>
                  </>
                ) : (
                  <div className="py-16 text-center text-sm text-slate-600">
                    Select a check to see its guidance, record a result and take notes.
                  </div>
                )}
              </section>
            </div>
          </>
        )}
      </div>
    </div>
  );
}
