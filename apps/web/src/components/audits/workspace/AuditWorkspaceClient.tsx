'use client';

import Link from 'next/link';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditDetailResponse,
  type AuditItemResponse,
} from '@auditdeck/api-client';
import {
  buildChecklistSections,
  countWorkspaceFilterMatches,
  enqueueItemPatch,
  extractProfileDeadlineInfo,
  filterWorkspaceItems,
  isAuditChecklistEditable,
  progress,
  publishBlockers,
  removeDeliveredItemPatch,
  resolveWorkspaceKeyAction,
  selectAdjacentItemId,
  type ItemPatchQueueEntry,
  type ItemResult,
  type ModuleKey,
  type ProgressSummary,
  type QueuedItemPatch,
  type ResolvedProfile,
  type WorkspaceItemFilter,
} from '@auditdeck/core';

import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../../targets/TargetFormFields';
import {
  AUDIT_OBJECTIVE_LABELS,
  AUDIT_PARTY_LABELS,
  SEVERITY_BADGE_META,
} from '../../templates/template-labels';
import {
  AUDIT_STATUS_META,
  DEADLINE_STATUS_META,
  ITEM_RESULT_META,
  MODULE_KEY_DESCRIPTORS,
  PRIMARY_RESULT_SHORTCUT_BUTTONS,
  WORKSPACE_FILTER_OPTIONS,
} from './workspace-labels';

export interface AuditWorkspaceClientProps {
  readonly audit: AuditDetailResponse;
  readonly profile: ResolvedProfile;
  readonly initialItems: readonly AuditItemResponse[];
  readonly currentUser: {
    readonly id: string;
    readonly name: string;
  };
  readonly isAssignedToAudit: boolean;
  readonly canUpdateItems: boolean;
}

type WorkspaceTopView = 'checklist' | 'findings' | 'risk-matrix' | 'next-steps' | 'report';
type MobilePaneKey = 'areas' | 'items' | 'detail';

const NOTES_AUTOSAVE_DEBOUNCE_MS = 500;
const OFFLINE_AUTO_RETRY_MS = 2_500;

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

function compositeAreaId(templateKey: string, areaKey: string): string {
  return `${templateKey}::${areaKey}`;
}

export function AuditWorkspaceClient({
  audit,
  profile,
  initialItems,
  currentUser,
  isAssignedToAudit,
  canUpdateItems,
}: AuditWorkspaceClientProps) {
  const [items, setItems] = useState<readonly AuditItemResponse[]>(initialItems);
  const [activeTopView, setActiveTopView] = useState<WorkspaceTopView>('checklist');
  const [activeModuleKey, setActiveModuleKey] = useState<ModuleKey | null>(null);
  const [activeFilter, setActiveFilter] = useState<WorkspaceItemFilter>('ALL');
  const [mobilePane, setMobilePane] = useState<MobilePaneKey>('items');
  const [findingPromptDismissedForItem, setFindingPromptDismissedForItem] = useState<string | null>(
    null,
  );

  const canEditChecklist = canUpdateItems && isAuditChecklistEditable(audit.status);

  const sections = useMemo(
    () =>
      buildChecklistSections(
        audit.templates.map((tpl) => tpl.content),
        items,
      ),
    [audit.templates, items],
  );

  const checklistProgress = useMemo(() => progress(items), [items]);

  const filterCtx = useMemo(
    () => ({
      currentUserId: currentUser.id,
      isAssignedToAudit,
    }),
    [currentUser.id, isAssignedToAudit],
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
            audit.id,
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
  }, [audit.id]);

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
      setExplicitSelectedItemId(itemId);
      setMobilePane('detail');
    },
    [flushDebouncedNotesForItem, selectedItemId],
  );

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

  const deadlineInfo = useMemo(
    () => extractProfileDeadlineInfo(profile, audit.partyDetails, audit.objectiveDetails),
    [profile, audit.partyDetails, audit.objectiveDetails],
  );

  const currentPublishBlockers = useMemo(
    () =>
      publishBlockers(
        {
          status: audit.status,
          partyDetails: audit.partyDetails,
          objectiveDetails: audit.objectiveDetails,
          authorization: audit.authorization,
          scope: audit.scope,
        },
        profile,
        {
          items: items.map((item) => ({ itemKey: item.itemKey, result: item.result })),
          findings: [],
        },
      ),
    [audit, profile, items],
  );

  const enabledModuleTabs = useMemo(
    () => profile.modules.map((modKey) => MODULE_KEY_DESCRIPTORS[modKey]),
    [profile.modules],
  );

  const isOfflineState = browserOffline || syncFailedOffline;
  const isSavingState =
    !isOfflineState && (isFlushing || pendingNotesItemIds.length > 0 || patchQueue.length > 0);

  const statusMeta = AUDIT_STATUS_META[audit.status];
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
      <div>
        <Link
          href="/"
          className="inline-flex items-center gap-1 text-sm font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
        >
          <span aria-hidden="true">←</span>
          <span>Back to dashboard</span>
        </Link>
      </div>

      {/* TOP BAR (SPEC §9.5) */}
      <section
        aria-label="Audit overview"
        data-testid="audit-detail-header"
        className="space-y-4 rounded-xl border border-slate-200 bg-white p-5 shadow-xs"
      >
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <h1 className="text-xl font-semibold tracking-tight text-slate-900 sm:text-2xl">
                {audit.title}
              </h1>
              <span
                className={`inline-flex items-center gap-1 rounded-full border px-3 py-0.5 text-xs font-semibold ${statusMeta.className}`}
              >
                <span aria-hidden="true">{statusMeta.icon}</span>
                <span data-testid="audit-status-badge">{audit.status}</span>
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-1.5">
              <span className="rounded-md border border-slate-300 bg-slate-50 px-2.5 py-0.5 text-xs font-medium text-slate-800">
                {AUDIT_PARTY_LABELS[audit.party]}
              </span>
              {audit.objectives.map((obj, idx) => (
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
                  <span aria-hidden="true">{DEADLINE_STATUS_META[deadlineInfo.status].icon}</span>
                  <span>
                    Deadline {deadlineInfo.deadline} ·{' '}
                    {DEADLINE_STATUS_META[deadlineInfo.status].label}
                  </span>
                </span>
              ) : null}
            </div>

            <p className="text-sm text-slate-700">
              Auditee: <strong className="text-slate-900">{audit.auditee.name}</strong> · Lead:{' '}
              <strong className="text-slate-900">{audit.lead.name}</strong> ·{' '}
              <span data-testid="audit-item-count">{items.length} checklist items</span>
            </p>

            <div className="flex flex-wrap items-center gap-1.5">
              {audit.targets.map((target) => (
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
              {audit.frameworks.map((fw) => (
                <code
                  key={fw.id}
                  className="rounded border border-emerald-300 bg-emerald-50 px-2 py-0.5 font-mono text-xs text-emerald-950"
                >
                  {fw.key}
                </code>
              ))}
            </div>
          </div>

          <div className="flex flex-col items-start gap-2 sm:items-end">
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
            <div className="w-full min-w-52 rounded-lg border border-slate-200 bg-slate-50 px-3 py-2">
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

            {!audit.authorization ? (
              <div
                data-testid="missing-authorization-banner"
                className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-1.5 text-xs text-amber-950"
              >
                <span aria-hidden="true">⚠ </span>
                Authorization pending — required before moving past DRAFT or publishing.
              </div>
            ) : null}
          </div>
        </div>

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
                { key: 'checklist', label: 'Checklist' },
                { key: 'findings', label: `Findings (${audit.findingCount})` },
                { key: 'risk-matrix', label: 'Risk matrix' },
                { key: 'next-steps', label: `Next steps (${audit.actionCount})` },
                { key: 'report', label: 'Report' },
              ] as const
            ).map((tab) => {
              const isActive = activeTopView === tab.key && activeModuleKey === null;
              return (
                <button
                  key={tab.key}
                  type="button"
                  aria-current={isActive ? 'true' : undefined}
                  onClick={() => {
                    setActiveTopView(tab.key);
                    setActiveModuleKey(null);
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
      </section>

      {/* Secondary workspace view placeholder (Findings / Risk matrix / Next steps / Report / Modules) */}
      {activeModuleKey !== null ? (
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
              className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Return to checklist areas
            </button>
          </div>
        </section>
      ) : activeTopView !== 'checklist' ? (
        <section
          aria-label="Audit workspace section"
          data-testid={`workspace-top-view-${activeTopView}`}
          className="rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <h2 className="text-lg font-semibold text-slate-900">
            {activeTopView === 'findings'
              ? `Findings (${audit.findingCount})`
              : activeTopView === 'risk-matrix'
                ? '5×5 Risk assessment matrix'
                : activeTopView === 'next-steps'
                  ? `Next steps (${audit.actionCount})`
                  : 'Audit report preview & publication'}
          </h2>
          <p className="mt-1 text-sm text-slate-700">
            {currentPublishBlockers.length > 0
              ? `Current publish blockers (${currentPublishBlockers.length}): ${currentPublishBlockers
                  .map((b) => b.message)
                  .join(' · ')}`
              : 'No active publish blockers recorded on this audit yet.'}
          </p>
          <div className="mt-4">
            <button
              type="button"
              onClick={() => setActiveTopView('checklist')}
              className="rounded-lg bg-slate-900 px-3.5 py-2 text-xs font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Return to checklist workspace
            </button>
          </div>
        </section>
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
                        <h3 className="text-xs font-semibold tracking-wide text-slate-700 uppercase">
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

              {enabledModuleTabs.length > 0 ? (
                <div
                  data-testid="workspace-profile-modules"
                  className="space-y-2 border-t border-slate-200 pt-4"
                >
                  <h2 className="text-sm font-semibold text-slate-900">Audit modules</h2>
                  <ul className="space-y-1.5">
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
                        <p className="text-xs font-semibold tracking-wide text-slate-700 uppercase">
                          {selectedAreaEntry.templateName} (v{selectedAreaEntry.version})
                        </p>
                        <h2 className="text-lg font-semibold text-slate-900">
                          Area {selectedAreaEntry.area.number} ({selectedAreaEntry.area.areaKey}):{' '}
                          {selectedAreaEntry.area.title}
                        </h2>
                      </div>
                      <span
                        data-testid="workspace-area-progress-text"
                        className="rounded-full border border-slate-300 bg-slate-100 px-3 py-0.5 text-xs font-semibold text-slate-800"
                      >
                        {selectedAreaProgress.completed}/{selectedAreaProgress.total} (
                        {selectedAreaProgress.percent}%)
                      </span>
                    </div>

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
                                  <span className="text-sm font-semibold text-slate-900">
                                    {item.title}
                                  </span>
                                </div>
                                <div className="flex flex-wrap items-center gap-3 text-xs text-slate-700">
                                  <span data-testid={`workspace-item-evidence-${item.itemKey}`}>
                                    Evidence: {item.evidenceCount}
                                  </span>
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
                                <span aria-hidden="true">{resultMeta.icon}</span>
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
                    <h3 className="text-xs font-semibold tracking-wide text-slate-700 uppercase">
                      Result
                    </h3>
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
                              <span aria-hidden="true">{meta.icon}</span>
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
                            <span aria-hidden="true">{meta.icon}</span>
                            <span>{meta.label}</span>
                          </button>
                        );
                      })}
                    </div>
                  </div>

                  {/* Create finding prompt when FAIL or PARTIAL (FR-34 / SPEC §9.5) */}
                  {(selectedItem.result === 'FAIL' || selectedItem.result === 'PARTIAL') &&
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
                          onClick={() => setActiveTopView('findings')}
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

                  {/* Notes editor with debounced autosave (FR-33 & FR-37) */}
                  <div>
                    <label
                      htmlFor="workspace-item-notes"
                      className="block text-xs font-semibold tracking-wide text-slate-700 uppercase"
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
                      <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                        Why it matters
                      </h3>
                      <p className="mt-1 leading-relaxed text-slate-800">
                        {selectedItem.guidance.why}
                      </p>
                    </div>

                    <div>
                      <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                        How to test
                      </h3>
                      <ol className="mt-1.5 list-decimal space-y-1 pl-5 leading-relaxed text-slate-800">
                        {selectedItem.guidance.howToTest.map((step, idx) => (
                          <li key={idx}>{step}</li>
                        ))}
                      </ol>
                    </div>

                    <div>
                      <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                        Pass criteria
                      </h3>
                      <p className="mt-1 leading-relaxed text-slate-800">
                        {selectedItem.guidance.passCriteria}
                      </p>
                    </div>

                    {selectedItem.guidance.remediationHint ? (
                      <div>
                        <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                          Remediation hint
                        </h3>
                        <p className="mt-1 leading-relaxed text-slate-800">
                          {selectedItem.guidance.remediationHint}
                        </p>
                      </div>
                    ) : null}

                    {selectedItem.guidance.tools.length > 0 ? (
                      <div>
                        <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                          Suggested tools
                        </h3>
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
                        <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                          References
                        </h3>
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
                        <h3 className="font-semibold tracking-wide text-slate-700 uppercase">
                          Mapped framework controls
                        </h3>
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

                  {/* Evidence & Comments summary regions (SPEC §9.5) */}
                  <div className="space-y-3 border-t border-slate-200 pt-4 text-xs">
                    <div className="rounded-lg border border-dashed border-slate-300 bg-slate-50 p-3 text-slate-700">
                      <h3 className="font-semibold text-slate-900">
                        Evidence ({selectedItem.evidenceCount})
                      </h3>
                      <p className="mt-0.5">
                        Attach screenshots, PDFs, HAR captures, or logs (up to 25 MB each).
                      </p>
                    </div>

                    <div className="rounded-lg border border-slate-200 bg-slate-50 p-3 text-slate-700">
                      <h3 className="font-semibold text-slate-900">
                        Comments ({selectedItem.commentCount})
                      </h3>
                      <p className="mt-0.5">No item comments recorded yet.</p>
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
