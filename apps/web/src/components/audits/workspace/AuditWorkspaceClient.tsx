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
  type RiskEntryResponse,
  type ScheduledAuditResponse,
  type SeCampaignResponse,
  type TimelineEntryResponse,
} from '@auditdeck/api-client';
import {
  buildChecklistSections,
  buildDraftFindingFromItem,
  can,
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
  doesProfileSupportAuditResponders,
  enqueueItemPatch,
  evaluatePublishGate,
  EVIDENCE_FILE_INPUT_ACCEPT,
  extractAuditRiskAppetite,
  extractProfileDeadlineInfo,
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
  type ProgressSummary,
  type QueuedItemPatch,
  type ResolvedProfile,
  type RiskLevel,
  type RiskMatrixCellSelection,
  type Role,
  type SlaDays,
  type WorkspaceItemFilter,
} from '@auditdeck/core';

import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../../targets/TargetFormFields';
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
import { ReportWorkspacePanel } from './ReportWorkspacePanel';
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
  readonly canTransitionAudit: boolean;
}

type WorkspaceTopView =
  'checklist' | 'findings' | 'risk-matrix' | 'next-steps' | 'opinion' | 'report' | 'activity';
type MobilePaneKey = 'areas' | 'items' | 'detail';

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

function AreaProgressRing({ percent }: { readonly percent: number }) {
  const radius = 11;
  const circumference = 2 * Math.PI * radius;
  const clamped = Math.max(0, Math.min(100, percent));
  const strokeDashoffset = circumference - (clamped / 100) * circumference;

  return (
    <svg aria-hidden="true" viewBox="0 0 28 28" className="h-7 w-7 shrink-0 -rotate-90">
      <circle cx="14" cy="14" r={radius} fill="none" strokeWidth="3" className="stroke-slate-200" />
      <circle
        cx="14"
        cy="14"
        r={radius}
        fill="none"
        strokeWidth="3"
        strokeDasharray={circumference}
        strokeDashoffset={strokeDashoffset}
        strokeLinecap="round"
        className={clamped === 100 ? 'stroke-emerald-700' : 'stroke-slate-900'}
      />
    </svg>
  );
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
  canTransitionAudit,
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

  const [activeTopView, setActiveTopView] = useState<WorkspaceTopView>('checklist');
  const [activeModuleKey, setActiveModuleKey] = useState<ModuleKey | null>(null);
  const [activeFilter, setActiveFilter] = useState<WorkspaceItemFilter>('ALL');
  const [mobilePane, setMobilePane] = useState<MobilePaneKey>('items');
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
      setMobilePane('items');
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

  async function handleTransitionStatus(nextStatus: AuditStatus) {
    if (!canTransitionAudit || transitioningToStatus !== null) {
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
                })),
          controlStatuses: liveComplianceControls
            ? liveComplianceControls.gateControlStatuses
            : gateSnapshot.controlStatuses,
          riskEntries: gateSnapshot.riskEntries,
          seCampaigns: gateSnapshot.seCampaigns,
        },
      ),
    [currentAudit, profile, items, actorRole, findings, gateSnapshot, liveComplianceControls],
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
  const selectedAreaProgress: ProgressSummary = useMemo(() => {
    if (!selectedAreaEntry) {
      return { completed: 0, total: 0, percent: 0 };
    }
    const byTpl = checklistProgress.byTemplateArea[selectedAreaEntry.templateKey];
    return (
      byTpl?.[selectedAreaEntry.area.areaKey] ?? {
        completed: 0,
        total: 0,
        percent: 0,
      }
    );
  }, [selectedAreaEntry, checklistProgress]);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-2">
        <Link
          href="/"
          className="inline-flex items-center gap-1 text-sm font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <span aria-hidden="true">←</span>
          <span>Back to dashboard</span>
        </Link>
        <Link
          href={`/audits/${encodeURIComponent(currentAudit.id)}/automation`}
          data-testid="audit-automation-link"
          className="inline-flex items-center rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          Automation
        </Link>
      </div>

      {/* TOP BAR (SPEC §9.5) */}
      <section
        aria-label="Audit overview"
        data-testid="audit-detail-header"
        className="space-y-5 rounded-2xl border border-slate-200 bg-white p-6 shadow-sm"
      >
        <div className="flex flex-col gap-6 lg:flex-row lg:items-start lg:justify-between">
          <div className="min-w-0 flex-1 space-y-3">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-2xl leading-tight text-slate-900 sm:text-3xl">
                {currentAudit.title}
              </h1>
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-3 py-0.5 text-xs font-semibold ${statusMeta.className}`}
              >
                {statusMeta.icon ? <span aria-hidden="true">{statusMeta.icon}</span> : null}
                <span data-testid="audit-status-badge">{statusMeta.label}</span>
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                {AUDIT_PARTY_LABELS[currentAudit.party]}
              </span>
              {currentAudit.objectives.map((obj, idx) => (
                <span
                  key={obj}
                  className="rounded-md border border-indigo-200 bg-indigo-50 px-2.5 py-0.5 text-xs font-medium text-indigo-950"
                >
                  {idx === 0 ? '★ ' : ''}
                  {AUDIT_OBJECTIVE_LABELS[obj]}
                </span>
              ))}
              {deadlineInfo ? (
                <span
                  data-testid="workspace-deadline-badge"
                  className={`inline-flex items-center gap-1 rounded-md border px-2.5 py-0.5 text-xs font-semibold ${DEADLINE_STATUS_META[deadlineInfo.status].className}`}
                >
                  {DEADLINE_STATUS_META[deadlineInfo.status].icon ? (
                    <span aria-hidden="true">{DEADLINE_STATUS_META[deadlineInfo.status].icon}</span>
                  ) : null}
                  <span>
                    Deadline {deadlineInfo.deadline} ·{' '}
                    {DEADLINE_STATUS_META[deadlineInfo.status].label}
                  </span>
                </span>
              ) : null}
            </div>

            <p className="text-sm text-slate-700">
              Auditee: <strong className="text-slate-900">{currentAudit.auditee.name}</strong> ·
              Lead: <strong className="text-slate-900">{currentAudit.lead.name}</strong> ·{' '}
              <span data-testid="audit-item-count">{items.length} checklist items</span>
            </p>

            {currentAudit.followUpOrigin ? (
              <div
                data-testid="workspace-followup-origin-banner"
                className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950"
              >
                <p className="font-semibold">
                  <span aria-hidden="true">↻ </span>
                  {currentAudit.followUpOrigin.kind === 'RETEST'
                    ? 'Re-test follow-up audit'
                    : 'Periodic follow-up audit'}
                  {currentAudit.followUpOrigin.sourceAuditTitle
                    ? ` from "${currentAudit.followUpOrigin.sourceAuditTitle}"`
                    : ''}
                </p>
                {currentAudit.followUpOrigin.priorFailedItemKeys.length > 0 ? (
                  <p className="mt-0.5 text-amber-900">
                    Highlighted prior failed checks (
                    {currentAudit.followUpOrigin.priorFailedItemKeys.length}):{' '}
                    <code className="font-mono font-semibold">
                      {currentAudit.followUpOrigin.priorFailedItemKeys.join(', ')}
                    </code>
                  </p>
                ) : null}
              </div>
            ) : null}

            {/* Assigned auditors summary & toggle (FR-31 / PLAN 4.5) */}
            <div
              data-testid="audit-assignees-summary"
              className="flex flex-wrap items-center gap-1.5 text-xs text-slate-700"
            >
              <span className="font-semibold text-slate-800">Assigned auditors:</span>
              {currentAudit.assignees.length === 0 ? (
                <span className="text-slate-700">None assigned</span>
              ) : (
                currentAudit.assignees.map((assignee) => (
                  <span
                    key={assignee.id}
                    data-testid={`audit-assignee-chip-${assignee.id}`}
                    className="rounded-full border border-slate-300 bg-slate-100 px-2.5 py-0.5 font-medium text-slate-900"
                  >
                    {assignee.name}
                  </span>
                ))
              )}
              {canEditAssignees ? (
                <button
                  type="button"
                  data-testid="toggle-assignees-panel-btn"
                  aria-expanded={assigneesPanelOpen}
                  onClick={handleToggleAssigneesPanel}
                  className="rounded-md border border-slate-300 bg-white px-2.5 py-0.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {assigneesPanelOpen ? 'Close assignees' : 'Manage assignees'}
                </button>
              ) : null}
            </div>

            {showAuditRespondersSupport ? (
              <div
                data-testid="audit-responders-summary"
                className="flex flex-wrap items-center gap-1.5 text-xs text-slate-700"
              >
                <span className="font-semibold text-slate-800">Auditee responders:</span>
                {auditResponders.length === 0 && pendingResponderInvitations.length === 0 ? (
                  <span className="text-slate-700">None invited</span>
                ) : (
                  <>
                    {auditResponders.map((responder) => (
                      <span
                        key={responder.userId}
                        data-testid={`audit-responder-chip-${responder.userId}`}
                        className="rounded-full border border-emerald-300 bg-emerald-50 px-2.5 py-0.5 font-medium text-emerald-950"
                      >
                        {responder.name}
                      </span>
                    ))}
                    {pendingResponderInvitations.length > 0 ? (
                      <span className="rounded-full border border-amber-300 bg-amber-50 px-2.5 py-0.5 font-medium text-amber-950">
                        {pendingResponderInvitations.length} pending invite
                        {pendingResponderInvitations.length === 1 ? '' : 's'}
                      </span>
                    ) : null}
                  </>
                )}
                {canAssignAuditors ? (
                  <button
                    type="button"
                    data-testid="toggle-responders-panel-btn"
                    aria-expanded={respondersPanelOpen}
                    onClick={() => setRespondersPanelOpen((prev) => !prev)}
                    className="rounded-md border border-slate-300 bg-white px-2.5 py-0.5 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {respondersPanelOpen ? 'Close responders' : 'Manage responders'}
                  </button>
                ) : null}
              </div>
            ) : null}

            <div className="flex flex-wrap items-center gap-1.5">
              {currentAudit.targets.map((target) => (
                <span
                  key={target.id}
                  className="inline-flex items-center gap-1 rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-xs text-slate-800"
                >
                  <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]}</span>
                  <span>
                    {target.name} ({TARGET_TYPE_LABELS[target.type]} · {target.environment})
                  </span>
                </span>
              ))}
              {currentAudit.frameworks.map((fw) => (
                <code
                  key={fw.id}
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono text-xs text-emerald-950"
                >
                  {fw.key}
                </code>
              ))}
            </div>
          </div>

          <div className="flex w-full shrink-0 flex-col items-start gap-2.5 lg:w-80 lg:items-end">
            {/* Autosave / Offline indicator (FR-37 & PLAN 4.2) */}
            <div className="flex flex-wrap items-center gap-2">
              <div
                role="status"
                aria-live="polite"
                data-testid="workspace-save-indicator"
                className={`inline-flex items-center gap-1.5 rounded-full border px-3 py-1 text-xs font-semibold ${
                  isOfflineState
                    ? 'border-amber-300 bg-amber-50 text-amber-950'
                    : isSavingState
                      ? 'border-indigo-300 bg-indigo-50 text-indigo-950'
                      : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                }`}
              >
                <span aria-hidden="true">{isOfflineState ? '⚠' : isSavingState ? '⟳' : '✓'}</span>
                <span>
                  {isOfflineState
                    ? patchQueue.length > 0
                      ? `Offline (${patchQueue.length} queued)`
                      : 'Offline'
                    : isSavingState
                      ? 'Saving…'
                      : 'Saved'}
                </span>
              </div>

              {isOfflineState && patchQueue.length > 0 ? (
                <button
                  type="button"
                  onClick={() => void flushPatchQueue()}
                  className="rounded-lg border border-amber-400 bg-white px-2.5 py-1 text-xs font-semibold text-amber-950 hover:bg-amber-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  Retry sync
                </button>
              ) : null}
            </div>

            {/* Overall progress bar (FR-32) */}
            <div className="w-full rounded-xl border border-slate-200 bg-slate-50 px-4 py-3">
              <div className="flex items-center justify-between text-xs font-semibold text-slate-800">
                <span>Overall progress</span>
                <span data-testid="workspace-overall-progress">
                  {checklistProgress.overall.completed}/{checklistProgress.overall.total} (
                  {checklistProgress.overall.percent}%)
                </span>
              </div>
              <div
                role="progressbar"
                aria-label="Overall checklist completion"
                aria-valuenow={checklistProgress.overall.percent}
                aria-valuemin={0}
                aria-valuemax={100}
                className="mt-1.5 h-2 w-full overflow-hidden rounded-full bg-slate-200"
              >
                <div
                  className="h-full rounded-full bg-slate-900 transition-all"
                  style={{ width: `${checklistProgress.overall.percent}%` }}
                />
              </div>
            </div>

            {/* Audit status transition actions (FR-31 / PLAN 4.5) */}
            {permittedNextStatuses.length > 0 ? (
              <div
                data-testid="audit-status-actions"
                className="flex flex-wrap items-center gap-2 sm:justify-end"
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
                      disabled={transitioningToStatus !== null}
                      data-testid={`audit-transition-btn-${nextStatus}`}
                      onClick={() => void handleTransitionStatus(nextStatus)}
                      className={`rounded-lg px-3 py-1.5 text-xs font-semibold disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                        isPrimary
                          ? 'bg-brand text-white hover:bg-brand-hover'
                          : 'border border-slate-300 bg-white text-slate-900 hover:bg-slate-100'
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

            {!currentAudit.authorization ? (
              <div
                data-testid="missing-authorization-banner"
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs text-amber-950"
              >
                <span>
                  <span aria-hidden="true">⚠ </span>
                  Authorization pending — required before moving past DRAFT or publishing.
                </span>
                {canRecordAuthorization ? (
                  <button
                    type="button"
                    data-testid="toggle-record-authorization-btn"
                    aria-expanded={authFormOpen}
                    onClick={() => {
                      setAuthorizationError(null);
                      setAuthFormOpen((prev) => !prev);
                    }}
                    className="rounded-md border border-amber-400 bg-white px-2.5 py-1 text-xs font-semibold text-amber-950 hover:bg-amber-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  >
                    {authFormOpen ? 'Cancel' : 'Record authorization'}
                  </button>
                ) : null}
              </div>
            ) : null}

            {doesProfileRequireIndependenceDeclaration(profile) && !hasIndependenceDeclaration ? (
              <div
                data-testid="missing-independence-declaration-banner"
                className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs text-amber-950"
              >
                <span>
                  <span aria-hidden="true">⚠ </span>
                  Independence declaration pending — required before moving past DRAFT.
                </span>
                <button
                  type="button"
                  data-testid="open-independence-declaration-btn"
                  onClick={() => {
                    setActiveModuleKey(null);
                    setActiveTopView('opinion');
                  }}
                  className="rounded-md border border-amber-400 bg-white px-2.5 py-1 text-xs font-semibold text-amber-950 hover:bg-amber-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {canUpdateAudit && isAuditChecklistEditable(currentAudit.status)
                    ? 'Record independence declaration'
                    : 'View attestation'}
                </button>
              </div>
            ) : null}
          </div>
        </div>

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
                Required before moving this audit from DRAFT to IN_PROGRESS or publishing.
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

        {/* Top bar workspace navigation & publish blockers summary (SPEC §9.5) */}
        <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-200 pt-3">
          <nav aria-label="Audit workspace views" className="flex flex-wrap items-center gap-2">
            {(
              [
                { key: 'checklist' as const, label: 'Checklist' },
                { key: 'findings' as const, label: `Findings (${findings.length})` },
                { key: 'risk-matrix' as const, label: 'Risk matrix' },
                { key: 'next-steps' as const, label: `Next steps (${actions.length})` },
                ...(showOpinionWorkspaceModule
                  ? [
                      {
                        key: 'opinion' as const,
                        label: currentAudit.opinion ? 'Opinion ✓' : 'Opinion',
                      },
                    ]
                  : []),
                { key: 'report' as const, label: 'Report' },
                { key: 'activity' as const, label: `Activity (${activityEntries.length})` },
              ] satisfies ReadonlyArray<{ readonly key: WorkspaceTopView; readonly label: string }>
            ).map((tab) => {
              const isActive = activeTopView === tab.key && activeModuleKey === null;
              return (
                <button
                  key={tab.key}
                  type="button"
                  data-testid={`workspace-tab-${tab.key}`}
                  aria-current={isActive ? 'true' : undefined}
                  onClick={() => {
                    setActiveTopView(tab.key);
                    setActiveModuleKey(null);
                    if (tab.key === 'findings') {
                      setMatrixCellFilter(null);
                    }
                    if (tab.key === 'activity') {
                      void refreshActivityFeed();
                    }
                  }}
                  className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                    isActive
                      ? 'bg-slate-900 text-white'
                      : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                  }`}
                >
                  {tab.label}
                </button>
              );
            })}
            {showControlsWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-controls"
                aria-current={activeModuleKey === 'control_mapping' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('control_mapping');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'control_mapping'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {liveComplianceControls
                  ? `Controls (${liveComplianceControls.overallCoverage.percent}%)`
                  : 'Controls'}
              </button>
            ) : null}
            {showEvidenceRequestsWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-evidence-requests"
                aria-current={activeModuleKey === 'evidence_requests' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('evidence_requests');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'evidence_requests'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`Evidence requests (${evidenceRequests.length})`}
              </button>
            ) : null}
            {showAuditeeResponsesWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-auditee-responses"
                aria-current={activeModuleKey === 'auditee_responses' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('auditee_responses');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'auditee_responses'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`Corrective action plans (${correctiveActionPlans.length})`}
              </button>
            ) : null}
            {showRulesOfEngagementWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-rules-of-engagement"
                aria-current={activeModuleKey === 'rules_of_engagement' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('rules_of_engagement');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'rules_of_engagement'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {hasSignedRulesOfEngagement ? 'Rules of engagement ✓' : 'Rules of engagement'}
              </button>
            ) : null}
            {showAttackNarrativeWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-attack-narrative"
                aria-current={activeModuleKey === 'attack_narrative' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('attack_narrative');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'attack_narrative'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`Attack narrative (${attackSteps.length})`}
              </button>
            ) : null}
            {showSeCampaignsWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-se-campaigns"
                aria-current={
                  activeModuleKey === 'social_engineering_campaigns' ? 'true' : undefined
                }
                onClick={() => {
                  setActiveModuleKey('social_engineering_campaigns');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'social_engineering_campaigns'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`SE campaigns (${seCampaigns.length})`}
              </button>
            ) : null}
            {showAssetRegisterWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-assets"
                aria-current={activeModuleKey === 'asset_register' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('asset_register');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'asset_register'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`Assets (${assets.length})`}
              </button>
            ) : null}
            {showRiskRegisterWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-risk-register"
                aria-current={activeModuleKey === 'risk_register' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('risk_register');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'risk_register'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`Risk register (${risks.length})`}
              </button>
            ) : null}
            {showTriggerEventWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-trigger-event"
                aria-current={activeModuleKey === 'trigger_event' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('trigger_event');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'trigger_event'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                Trigger &amp; root cause
              </button>
            ) : null}
            {showTimelineWorkspaceModule ? (
              <button
                type="button"
                data-testid="workspace-tab-timeline"
                aria-current={activeModuleKey === 'timeline' ? 'true' : undefined}
                onClick={() => {
                  setActiveModuleKey('timeline');
                }}
                className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                  activeModuleKey === 'timeline'
                    ? 'bg-slate-900 text-white'
                    : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                }`}
              >
                {`Timeline (${timelineEntries.length})`}
              </button>
            ) : null}
          </nav>

          <div
            data-testid="workspace-publish-blockers-summary"
            className={`rounded-lg border px-3 py-1 text-xs font-medium ${
              currentPublishBlockers.length > 0
                ? 'border-amber-300 bg-amber-50 text-amber-950'
                : 'border-emerald-300 bg-emerald-50 text-emerald-950'
            }`}
          >
            {currentPublishBlockers.length > 0 ? (
              <span>
                <span aria-hidden="true">⚠ </span>
                {currentPublishBlockers.length}{' '}
                {currentPublishBlockers.length === 1 ? 'publish blocker' : 'publish blockers'}
              </span>
            ) : (
              <span>
                <span aria-hidden="true">✓ </span>No publish blockers
              </span>
            )}
          </div>
        </div>

        {/* Itemized publish blockers & warnings list (FR-31, FR-43 / PLAN 4.5) */}
        {isAuditChecklistEditable(currentAudit.status) && currentPublishBlockers.length > 0 ? (
          <div
            data-testid="workspace-publish-blockers-panel"
            className="rounded-lg border border-amber-300 bg-amber-50 px-3.5 py-2.5 text-xs text-amber-950"
          >
            <p className="font-semibold text-amber-950">
              Publish blockers ({currentPublishBlockers.length})
            </p>
            <ul
              data-testid="workspace-publish-blockers-list"
              className="mt-1 list-disc space-y-0.5 pl-4"
            >
              {currentPublishBlockers.map((blocker, idx) => (
                <li key={`${blocker.code}-${idx}`} data-testid={`publish-blocker-${blocker.code}`}>
                  {blocker.message}
                </li>
              ))}
            </ul>
          </div>
        ) : null}

        {currentAudit.status === 'IN_REVIEW' && currentPublishWarnings.length > 0 ? (
          <div
            data-testid="workspace-publish-warnings-panel"
            className="rounded-lg border border-slate-300 bg-slate-50 px-3.5 py-2 text-xs text-slate-800"
          >
            <p className="font-semibold text-slate-900">
              Non-blocking publish warnings ({currentPublishWarnings.length})
            </p>
            <ul
              data-testid="workspace-publish-warnings-list"
              className="mt-1 list-disc space-y-0.5 pl-4"
            >
              {currentPublishWarnings.map((warning) => (
                <li key={warning.code}>{warning.message}</li>
              ))}
            </ul>
          </div>
        ) : null}
      </section>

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
            showRiskRegisterWorkspaceModule ? () => setActiveModuleKey('risk_register') : undefined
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
            showTriggerEventWorkspaceModule ? () => setActiveModuleKey('trigger_event') : undefined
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
              ← Return to checklist areas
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
                Append-only log of audit creation, item result and notes updates, custom items, and
                comments.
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
                ← Return to checklist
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
      ) : activeTopView !== 'checklist' ? (
        <ReportWorkspacePanel
          auditId={currentAudit.id}
          auditStatus={currentAudit.status}
          canPublishRole={can(actorRole, 'audit.publish')}
          canManageSharing={can(actorRole, 'shareLink.manage')}
          canManageFollowUps={canManageFollowUps}
          canCreateAudit={canCreateAudit}
          onSharingChanged={() => void refreshActivityFeed()}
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
            className="grid grid-cols-3 gap-2 rounded-xl border border-slate-200 bg-white p-2 shadow-xs lg:hidden"
          >
            {(
              [
                { key: 'areas', label: '1. Areas & filters' },
                { key: 'items', label: '2. Area items' },
                { key: 'detail', label: '3. Item detail' },
              ] as const
            ).map((pane) => {
              const isCurrent = mobilePane === pane.key;
              return (
                <button
                  key={pane.key}
                  type="button"
                  aria-current={isCurrent ? 'true' : undefined}
                  onClick={() => setMobilePane(pane.key)}
                  className={`rounded-lg px-2.5 py-2 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                    isCurrent
                      ? 'bg-slate-900 text-white'
                      : 'border border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                  }`}
                >
                  {pane.label}
                </button>
              );
            })}
          </nav>

          {/* THREE-PANE WORKSPACE LAYOUT (SPEC §9.5 & PLAN 4.2) */}
          <div
            data-testid="audit-workspace-grid"
            className="grid items-start gap-4 lg:grid-cols-[17.5rem_minmax(0,1fr)_25rem]"
          >
            {/* LEFT PANE: Filters, Templates & Areas with Progress Rings, and Profile Modules */}
            <section
              aria-label="Checklist areas and filters"
              data-testid="workspace-left-pane"
              className={`${mobilePane === 'areas' ? 'block' : 'hidden'} space-y-5 rounded-xl border border-slate-200 bg-white p-4 shadow-xs lg:block`}
            >
              <div>
                <h2 className="text-sm font-semibold text-slate-900">Filter items</h2>
                <div className="mt-2 flex flex-wrap gap-1.5">
                  {WORKSPACE_FILTER_OPTIONS.map((opt) => {
                    const isActive = activeFilter === opt.key;
                    const count = filterCounts[opt.key];
                    return (
                      <button
                        key={opt.key}
                        type="button"
                        data-testid={`workspace-filter-${opt.key}`}
                        aria-pressed={isActive}
                        onClick={() => setActiveFilter(opt.key)}
                        className={`rounded-lg border px-2.5 py-1 text-xs font-medium focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                          isActive
                            ? 'border-slate-900 bg-slate-900 text-white'
                            : 'border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                        }`}
                      >
                        {opt.label} ({count})
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="space-y-4 border-t border-slate-200 pt-4">
                <h2 className="text-sm font-semibold text-slate-900">Templates &amp; areas</h2>
                {sections.templates.map((tplSection) => {
                  const tplProg = checklistProgress.byTemplate[tplSection.templateKey] ?? {
                    completed: 0,
                    total: 0,
                    percent: 0,
                  };
                  return (
                    <div key={tplSection.templateKey} className="space-y-2">
                      <div className="flex items-center justify-between gap-2">
                        <h3 className="text-xs font-semibold text-slate-700">
                          {tplSection.templateName}
                        </h3>
                        <span className="text-xs font-semibold text-slate-700">
                          {tplProg.percent}%
                        </span>
                      </div>

                      <ul className="space-y-1.5">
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

                          return (
                            <li key={compId}>
                              <button
                                type="button"
                                data-testid={`workspace-area-btn-${area.areaKey}`}
                                aria-current={isSelected ? 'true' : undefined}
                                onClick={() => handleSelectArea(compId)}
                                className={`flex w-full items-center gap-2.5 rounded-lg border p-2.5 text-left transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                                  isSelected
                                    ? 'border-slate-900 bg-slate-100 text-slate-950'
                                    : 'border-slate-200 bg-white text-slate-800 hover:border-slate-300 hover:bg-slate-50'
                                }`}
                              >
                                <AreaProgressRing percent={areaProg.percent} />
                                <div className="min-w-0 flex-1">
                                  <p className="truncate text-xs font-semibold text-slate-900">
                                    {area.number}. {area.title} ({area.areaKey})
                                  </p>
                                  <p className="mt-0.5 text-xs text-slate-700">
                                    {area.hasApplicableItems
                                      ? `${areaProg.completed}/${areaProg.total} · ${areaProg.percent}%`
                                      : area.emptyStateLabel}
                                  </p>
                                </div>
                              </button>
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
                  className="space-y-2 border-t border-slate-200 pt-4"
                >
                  <h2 className="text-sm font-semibold text-slate-900">Audit modules</h2>
                  <ul className="space-y-1.5">
                    {showOpinionWorkspaceModule ? (
                      <li>
                        <button
                          type="button"
                          data-testid="workspace-module-tab-opinion"
                          onClick={() => {
                            setActiveModuleKey(null);
                            setActiveTopView('opinion');
                          }}
                          className="flex w-full items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-left text-xs font-semibold text-slate-800 hover:border-slate-300 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          <span>Opinion &amp; attestation{currentAudit.opinion ? ' (✓)' : ''}</span>
                          <span aria-hidden="true">→</span>
                        </button>
                      </li>
                    ) : null}
                    {enabledModuleTabs.map((mod) => (
                      <li key={mod.key}>
                        <button
                          type="button"
                          data-testid={`workspace-module-tab-${mod.key}`}
                          onClick={() => setActiveModuleKey(mod.key)}
                          className="flex w-full items-center justify-between rounded-lg border border-slate-200 bg-slate-50 px-3 py-2 text-left text-xs font-semibold text-slate-800 hover:border-slate-300 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          <span>{mod.label}</span>
                          <span aria-hidden="true">→</span>
                        </button>
                      </li>
                    ))}
                  </ul>
                </div>
              ) : null}
            </section>

            {/* CENTER PANE: Selected Area Item List */}
            <section
              aria-label="Selected area checklist items"
              data-testid="workspace-center-pane"
              className={`${mobilePane === 'items' ? 'block' : 'hidden'} space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs lg:block`}
            >
              {selectedAreaEntry ? (
                <>
                  <div className="space-y-2 border-b border-slate-200 pb-4">
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div>
                        <p className="text-xs font-semibold text-slate-700">
                          {selectedAreaEntry.templateName} (v{selectedAreaEntry.version})
                        </p>
                        <h2 className="text-lg font-semibold text-slate-900">
                          Area {selectedAreaEntry.area.number} ({selectedAreaEntry.area.areaKey}):{' '}
                          {selectedAreaEntry.area.title}
                        </h2>
                      </div>
                      <div className="flex flex-wrap items-center gap-2">
                        <span
                          data-testid="workspace-area-progress-text"
                          className="rounded-full border border-slate-300 bg-slate-100 px-3 py-0.5 text-xs font-semibold text-slate-800"
                        >
                          {selectedAreaProgress.completed}/{selectedAreaProgress.total} (
                          {selectedAreaProgress.percent}%)
                        </span>
                        {canAddCustomItems ? (
                          <button
                            type="button"
                            data-testid="open-custom-item-form-btn"
                            aria-expanded={customItemFormOpen}
                            onClick={() => {
                              setCustomItemError(null);
                              setCustomItemFormOpen((prev) => !prev);
                            }}
                            className="rounded-lg border border-slate-900 bg-brand px-3 py-1 text-xs font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            {customItemFormOpen ? 'Close custom item form' : '+ Add custom item'}
                          </button>
                        ) : null}
                      </div>
                    </div>

                    {customItemFormOpen && canAddCustomItems ? (
                      <form
                        data-testid="custom-item-form"
                        onSubmit={(e) => void handleCreateCustomItem(e)}
                        className="mt-3 space-y-3 rounded-xl border border-slate-300 bg-slate-50 p-4"
                      >
                        <div className="flex items-center justify-between">
                          <h3 className="text-xs font-semibold text-slate-800">
                            Add custom check to Area {selectedAreaEntry.area.areaKey} (this audit
                            only)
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
                              onChange={(event) =>
                                setCustomSeverity(event.target.value as RiskLevel)
                              }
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

                    <p className="text-xs text-slate-700">{selectedAreaEntry.area.objective}</p>

                    <div
                      role="progressbar"
                      aria-label={`Area ${selectedAreaEntry.area.areaKey} checklist completion`}
                      aria-valuenow={selectedAreaProgress.percent}
                      aria-valuemin={0}
                      aria-valuemax={100}
                      className="h-2 w-full overflow-hidden rounded-full bg-slate-200"
                    >
                      <div
                        className="h-full rounded-full bg-slate-900 transition-all"
                        style={{ width: `${selectedAreaProgress.percent}%` }}
                      />
                    </div>

                    <p className="text-xs text-slate-700">
                      Keyboard shortcuts:{' '}
                      <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono">
                        P
                      </kbd>{' '}
                      Pass ·{' '}
                      <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono">
                        F
                      </kbd>{' '}
                      Fail ·{' '}
                      <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono">
                        R
                      </kbd>{' '}
                      Partial ·{' '}
                      <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono">
                        N
                      </kbd>{' '}
                      N/A ·{' '}
                      <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono">
                        J
                      </kbd>
                      /
                      <kbd className="rounded border border-slate-300 bg-slate-100 px-1.5 py-0.5 font-mono">
                        K
                      </kbd>{' '}
                      Next/Prev
                    </p>
                  </div>

                  {!selectedAreaEntry.area.hasApplicableItems ? (
                    <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-sm text-slate-700">
                      {selectedAreaEntry.area.emptyStateLabel}
                    </div>
                  ) : visibleAreaItems.length === 0 ? (
                    <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-sm text-slate-700">
                      No items in this area match the selected filter.
                    </div>
                  ) : (
                    <ul data-testid="workspace-area-items-list" className="space-y-2">
                      {visibleAreaItems.map((item) => {
                        const isSelected = item.id === selectedItemId;
                        const resultMeta = ITEM_RESULT_META[item.result];

                        return (
                          <li key={item.id}>
                            <button
                              type="button"
                              data-testid={`workspace-item-row-${item.itemKey}`}
                              aria-current={isSelected ? 'true' : undefined}
                              onClick={() => handleSelectItem(item.id)}
                              className={`flex w-full flex-wrap items-center justify-between gap-3 rounded-xl border p-3.5 text-left transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                                isSelected
                                  ? 'border-slate-900 bg-slate-100 ring-1 ring-slate-900'
                                  : 'border-slate-200 bg-white hover:border-slate-300 hover:bg-slate-50'
                              }`}
                            >
                              <div className="min-w-0 flex-1 space-y-1">
                                <div className="flex flex-wrap items-center gap-2">
                                  <code className="rounded border border-slate-300 bg-slate-50 px-1.5 py-0.5 font-mono text-xs font-semibold text-slate-900">
                                    {item.itemKey}
                                  </code>
                                  {item.isCustom ? (
                                    <span className="rounded-full border border-indigo-300 bg-indigo-50 px-2 py-0.5 text-xs font-semibold text-indigo-950">
                                      ◆ Custom
                                    </span>
                                  ) : null}
                                  {currentAudit.followUpOrigin?.priorFailedItemKeys.includes(
                                    item.itemKey,
                                  ) ? (
                                    <span
                                      data-testid={`workspace-prior-failed-badge-${item.itemKey}`}
                                      className="rounded-full border border-amber-300 bg-amber-50 px-2 py-0.5 text-xs font-semibold text-amber-950"
                                    >
                                      ↺ Failed in prior audit
                                    </span>
                                  ) : null}
                                  <span className="text-sm font-semibold text-slate-900">
                                    {item.title}
                                  </span>
                                </div>
                                <div className="flex flex-wrap items-center gap-3 text-xs text-slate-700">
                                  <span data-testid={`workspace-item-evidence-${item.itemKey}`}>
                                    Evidence: {item.evidenceCount}
                                  </span>
                                  {item.findingCount > 0 ? (
                                    <span data-testid={`workspace-item-findings-${item.itemKey}`}>
                                      Findings: {item.findingCount}
                                    </span>
                                  ) : null}
                                  {item.commentCount > 0 ? (
                                    <span>Comments: {item.commentCount}</span>
                                  ) : null}
                                  {item.notes && item.notes.trim().length > 0 ? (
                                    <span>Notes recorded</span>
                                  ) : null}
                                  {item.testedBy ? (
                                    <span>Tested by {item.testedBy.name}</span>
                                  ) : null}
                                </div>
                              </div>

                              <span
                                data-testid={`workspace-item-chip-${item.itemKey}`}
                                className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2.5 py-1 text-xs font-semibold ${resultMeta.chipClassName}`}
                              >
                                {resultMeta.icon ? (
                                  <span aria-hidden="true">{resultMeta.icon}</span>
                                ) : null}
                                <span>{resultMeta.label}</span>
                              </span>
                            </button>
                          </li>
                        );
                      })}
                    </ul>
                  )}
                </>
              ) : null}
            </section>

            {/* RIGHT DRAWER / PANE: Selected Item Detail */}
            <section
              aria-label="Selected checklist item detail"
              data-testid="workspace-right-pane"
              className={`${mobilePane === 'detail' ? 'block' : 'hidden'} space-y-5 rounded-xl border border-slate-200 bg-white p-5 shadow-xs lg:block`}
            >
              <div className="lg:hidden">
                <button
                  type="button"
                  onClick={() => setMobilePane('items')}
                  className="rounded-lg border border-slate-300 bg-slate-50 px-3 py-1.5 text-xs font-semibold text-slate-800 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  ← Back to area items
                </button>
              </div>

              {selectedItem ? (
                <>
                  <div className="space-y-2 border-b border-slate-200 pb-4">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <code
                        data-testid="detail-item-key"
                        className="rounded border border-slate-300 bg-slate-100 px-2 py-0.5 font-mono text-xs font-semibold text-slate-900"
                      >
                        {selectedItem.itemKey}
                      </code>
                      <span
                        className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-xs font-semibold ${SEVERITY_BADGE_META[selectedItem.guidance.defaultSeverity].className}`}
                      >
                        <span aria-hidden="true">
                          {SEVERITY_BADGE_META[selectedItem.guidance.defaultSeverity].icon}
                        </span>
                        <span>
                          Default severity:{' '}
                          {SEVERITY_BADGE_META[selectedItem.guidance.defaultSeverity].label}
                        </span>
                      </span>
                    </div>

                    <h2 className="text-base font-semibold text-slate-900">{selectedItem.title}</h2>

                    {selectedItem.testedBy ? (
                      <p
                        data-testid="detail-tested-by"
                        className="text-xs font-medium text-slate-700"
                      >
                        Tested by{' '}
                        <strong className="text-slate-900">{selectedItem.testedBy.name}</strong>
                        {formatTestedTimestamp(selectedItem.testedAt)
                          ? ` · ${formatTestedTimestamp(selectedItem.testedAt)}`
                          : ''}
                      </p>
                    ) : (
                      <p className="text-xs text-slate-700">Not tested yet</p>
                    )}
                  </div>

                  {/* Result buttons (P / F / R / N + Needs review + Reset) */}
                  <div className="space-y-2.5">
                    <h3 className="text-xs font-semibold text-slate-700">Result</h3>
                    <div className="grid grid-cols-2 gap-2">
                      {PRIMARY_RESULT_SHORTCUT_BUTTONS.map((resKey) => {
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
                            className={`flex items-center justify-between rounded-lg border px-3 py-2 text-xs font-semibold transition disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                              isSelected
                                ? meta.activeButtonClassName
                                : 'border-slate-300 bg-white text-slate-900 hover:bg-slate-50'
                            }`}
                          >
                            <span className="inline-flex items-center gap-1.5">
                              {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                              <span>{meta.label}</span>
                            </span>
                            {meta.shortcut ? (
                              <kbd
                                className={`rounded px-1.5 py-0.5 font-mono text-xs ${
                                  isSelected
                                    ? 'bg-black/20 text-white'
                                    : 'border border-slate-300 bg-slate-100 text-slate-800'
                                }`}
                              >
                                {meta.shortcut}
                              </kbd>
                            ) : null}
                          </button>
                        );
                      })}
                    </div>

                    <div className="flex flex-wrap gap-2">
                      {(['NEEDS_REVIEW', 'NOT_STARTED'] as const).map((secondaryKey) => {
                        const meta = ITEM_RESULT_META[secondaryKey];
                        const isSelected = selectedItem.result === secondaryKey;
                        return (
                          <button
                            key={secondaryKey}
                            type="button"
                            disabled={!canEditChecklist}
                            data-testid={`item-result-btn-${secondaryKey}`}
                            aria-pressed={isSelected}
                            onClick={() => handleSetItemResult(selectedItem.id, secondaryKey)}
                            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-xs font-semibold disabled:opacity-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                              isSelected
                                ? meta.activeButtonClassName
                                : 'border-slate-300 bg-slate-50 text-slate-800 hover:bg-slate-100'
                            }`}
                          >
                            {meta.icon ? <span aria-hidden="true">{meta.icon}</span> : null}
                            <span>{meta.label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Create finding prompt when FAIL or PARTIAL (FR-34 / SPEC §9.5) */}
                  {(selectedItem.result === 'FAIL' || selectedItem.result === 'PARTIAL') &&
                  canCreateFindings &&
                  isAuditChecklistEditable(currentAudit.status) &&
                  findingPromptDismissedForItem !== selectedItem.id ? (
                    <div
                      data-testid="create-finding-prompt"
                      className="rounded-xl border border-rose-300 bg-rose-50 p-3.5 text-xs text-rose-950"
                    >
                      <p className="font-semibold">
                        Item marked {ITEM_RESULT_META[selectedItem.result].label} — record a
                        finding?
                      </p>
                      <p className="mt-1 text-rose-900">
                        Pre-fills {selectedItem.guidance.defaultSeverity} risk and remediation
                        guidance from {selectedItem.itemKey}.
                      </p>
                      <div className="mt-2.5 flex flex-wrap items-center gap-2">
                        <button
                          type="button"
                          data-testid="create-finding-prompt-btn"
                          onClick={() => handleStartCreateFindingFromItem(selectedItem)}
                          className="rounded-lg bg-rose-800 px-3 py-1.5 text-xs font-semibold text-white hover:bg-rose-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Create finding
                        </button>
                        <button
                          type="button"
                          onClick={() => setFindingPromptDismissedForItem(selectedItem.id)}
                          className="rounded-lg border border-rose-300 bg-white px-2.5 py-1.5 text-xs font-medium text-rose-950 hover:bg-rose-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Dismiss
                        </button>
                      </div>
                    </div>
                  ) : null}

                  {/* Linked findings & direct Create finding trigger (FR-34 / SPEC §9.5) */}
                  {selectedItemFindings.length > 0 ||
                  (canCreateFindings && isAuditChecklistEditable(currentAudit.status)) ? (
                    <div
                      data-testid="item-linked-findings-panel"
                      className="space-y-2 rounded-lg border border-slate-200 bg-slate-50 p-3 text-xs text-slate-800"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="font-semibold text-slate-900">
                          Linked findings ({selectedItemFindings.length})
                        </h3>
                        {canCreateFindings && isAuditChecklistEditable(currentAudit.status) ? (
                          <button
                            type="button"
                            data-testid="item-create-finding-btn"
                            onClick={() => handleStartCreateFindingFromItem(selectedItem)}
                            className="rounded-lg border border-slate-900 bg-white px-2.5 py-1 text-xs font-semibold text-slate-900 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                          >
                            + Create finding from {selectedItem.itemKey}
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
                        <p className="text-slate-700">No findings linked to this item yet.</p>
                      )}
                    </div>
                  ) : null}

                  {/* Notes editor with debounced autosave (FR-33 & FR-37) */}
                  <div>
                    <label
                      htmlFor="workspace-item-notes"
                      className="block text-xs font-semibold text-slate-700"
                    >
                      Auditor notes (Markdown)
                    </label>
                    <textarea
                      id="workspace-item-notes"
                      rows={4}
                      disabled={!canEditChecklist}
                      value={selectedItem.notes ?? ''}
                      onChange={(event) => handleNotesChange(selectedItem.id, event.target.value)}
                      onBlur={() => flushDebouncedNotesForItem(selectedItem.id)}
                      placeholder="Record observations, tested endpoints, configurations, or rationale…"
                      className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 placeholder:text-slate-500 disabled:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                    />
                  </div>

                  {/* Guidance details: Why, How to test (numbered), Pass criteria, Tools, References */}
                  <div className="space-y-4 border-t border-slate-200 pt-4 text-xs text-slate-800">
                    <div>
                      <h3 className="font-semibold text-slate-700">Why it matters</h3>
                      <p className="mt-1 leading-relaxed text-slate-800">
                        {selectedItem.guidance.why}
                      </p>
                    </div>

                    <div>
                      <h3 className="font-semibold text-slate-700">How to test</h3>
                      <ol className="mt-1.5 list-decimal space-y-1 pl-5 leading-relaxed text-slate-800">
                        {selectedItem.guidance.howToTest.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ol>
                    </div>

                    <div>
                      <h3 className="font-semibold text-slate-700">Pass criteria</h3>
                      <p className="mt-1 leading-relaxed text-slate-800">
                        {selectedItem.guidance.passCriteria}
                      </p>
                    </div>

                    {selectedItem.guidance.remediationHint ? (
                      <div>
                        <h3 className="font-semibold text-slate-700">Remediation hint</h3>
                        <p className="mt-1 leading-relaxed text-slate-800">
                          {selectedItem.guidance.remediationHint}
                        </p>
                      </div>
                    ) : null}

                    {selectedItem.guidance.tools.length > 0 ? (
                      <div>
                        <h3 className="font-semibold text-slate-700">Suggested tools</h3>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {selectedItem.guidance.tools.map((tool) => (
                            <code
                              key={tool}
                              className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 font-mono text-xs text-slate-800"
                            >
                              {tool}
                            </code>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {selectedItem.guidance.references.length > 0 ? (
                      <div>
                        <h3 className="font-semibold text-slate-700">References</h3>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {selectedItem.guidance.references.map((ref) => (
                            <span
                              key={ref}
                              className="rounded border border-slate-300 bg-slate-50 px-2 py-0.5 text-xs text-slate-800"
                            >
                              {ref}
                            </span>
                          ))}
                        </div>
                      </div>
                    ) : null}

                    {selectedItem.guidance.controls.length > 0 ? (
                      <div>
                        <h3 className="font-semibold text-slate-700">Mapped framework controls</h3>
                        <div className="mt-1.5 flex flex-wrap gap-1.5">
                          {selectedItem.guidance.controls.map((ctrl) => (
                            <code
                              key={ctrl}
                              className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono text-xs text-emerald-950"
                            >
                              {ctrl}
                            </code>
                          ))}
                        </div>
                      </div>
                    ) : null}
                  </div>

                  {/* Evidence & Comments summary regions (SPEC §9.5, FR-33, PLAN 4.4) */}
                  <div className="space-y-3 border-t border-slate-200 pt-4 text-xs">
                    <div
                      data-testid="item-evidence-panel"
                      className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-slate-800"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <h3 className="font-semibold text-slate-900">
                          Evidence ({selectedItemEvidence.length})
                        </h3>
                        <span className="text-slate-700">
                          PNG, JPEG, WebP, PDF, TXT, JSON, HAR · max 25 MB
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
                        <p className="text-slate-700">No evidence attached to this item yet.</p>
                      ) : (
                        <ul data-testid="item-evidence-list" className="space-y-2">
                          {selectedItemEvidence.map((ev) => {
                            const isToggling = togglingEvidenceId === ev.id;
                            const isDownloading = downloadingEvidenceId === ev.id;
                            return (
                              <li
                                key={ev.id}
                                data-testid={`item-evidence-row-${ev.id}`}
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
                                    data-testid={`evidence-visibility-badge-${ev.id}`}
                                    className={`inline-flex shrink-0 items-center gap-1 rounded-full border px-2 py-0.5 text-xs font-semibold ${
                                      ev.internalOnly
                                        ? 'border-amber-300 bg-amber-50 text-amber-950'
                                        : 'border-emerald-300 bg-emerald-50 text-emerald-950'
                                    }`}
                                  >
                                    <span aria-hidden="true">{ev.internalOnly ? '🔒' : '🌐'}</span>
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
                                    {isDownloading ? 'Preparing…' : '↓ Download'}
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
                            <span>Internal only (hide from external viewers &amp; responders)</span>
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

                    <div className="space-y-3 rounded-lg border border-slate-200 bg-slate-50 p-3.5 text-slate-800">
                      <h3 className="font-semibold text-slate-900">
                        Comments ({selectedItemComments.length})
                      </h3>

                      {selectedItemComments.length === 0 ? (
                        <p className="text-slate-700">No item comments recorded yet.</p>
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
                                  {formatTestedTimestamp(comment.createdAt) ?? comment.createdAt}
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
                            placeholder="Share verification context or questions with assigned auditors…"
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
                </>
              ) : (
                <div className="py-10 text-center text-sm text-slate-700">
                  Select a checklist item to view test guidance, mark results, and record notes.
                </div>
              )}
            </section>
          </div>
        </>
      )}
    </div>
  );
}
