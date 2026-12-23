'use client';

import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { useMemo, useState } from 'react';

import {
  ApiClientError,
  apiClient,
  type AuditeeResponse,
  type FollowUpDetailResponse,
  type FrameworkCatalogSummaryResponse,
  type TargetResponse,
} from '@auditdeck/api-client';
import {
  buildAuditWizardPreview,
  doesProfileRequireIndependenceDeclaration,
  doesProfileRequireSignedRulesOfEngagement,
  extractProfileEventTrigger,
  moveListItem,
  normalizeWizardDetailsForProfile,
  resolveProfile,
  type AuditObjective,
  type AuditParty,
  type AuditProfilesConfig,
  type FollowUpFailedItemSummary,
  type FollowUpWizardPrefill,
  type ResolvedProfile,
  type ResolvedProfileField,
  type ScanKind,
  type TemplateContent,
} from '@auditdeck/core';

import { TARGET_TYPE_ICONS, TARGET_TYPE_LABELS } from '../targets/TargetFormFields';
import { AUDIT_OBJECTIVE_LABELS } from '../templates/template-labels';
import {
  EMPTY_AUTOMATED_SCANNING_DRAFT,
  toAutomatedScanningFormDraft,
  toProposedAutomatedScanningInput,
  validateAutomatedScanningDraft,
} from './AutomatedScanningFields';
import {
  EMPTY_ROE_DRAFT,
  getProfileFieldPath,
  ProfileDetailsFields,
  splitNonEmptyLines,
  type RulesOfEngagementFormDraft,
} from './ProfileDetailsFields';

export interface WizardTemplateOption {
  readonly id: string;
  readonly orgId: string | null;
  readonly isSystem: boolean;
  readonly key: string;
  readonly name: string;
  readonly description: string | null;
  readonly latestVersion: number;
  readonly versions: ReadonlyArray<{
    readonly id: string;
    readonly version: number;
    readonly locked: boolean;
    readonly content: TemplateContent;
  }>;
}

export interface NewAuditWizardClientProps {
  readonly profilesConfig: AuditProfilesConfig;
  readonly initialAuditees: readonly AuditeeResponse[];
  readonly initialTargets: readonly TargetResponse[];
  readonly templates: readonly WizardTemplateOption[];
  readonly frameworks: readonly FrameworkCatalogSummaryResponse[];
  readonly followUpDetail?: FollowUpDetailResponse | undefined;
  readonly initialObjective?: AuditObjective | undefined;
  readonly scanSourceIp?: string | null | undefined;
  readonly availableScanKinds?: readonly ScanKind[] | undefined;
}

type WizardStepNumber = 1 | 2 | 3 | 4 | 5 | 6;

const WIZARD_STEPS: ReadonlyArray<{ readonly step: WizardStepNumber; readonly label: string }> = [
  { step: 1, label: '1. Audit type' },
  { step: 2, label: '2. Auditee & targets' },
  { step: 3, label: '3. Profile details' },
  { step: 4, label: '4. Templates' },
  { step: 5, label: '5. Scope & authorization' },
  { step: 6, label: '6. Review & create' },
];

function deriveDefaultScopeLines(selectedTargets: readonly TargetResponse[]): string[] {
  const lines: string[] = [];
  for (const target of selectedTargets) {
    const urls = [
      ...target.identifiers.urls,
      ...target.identifiers.apiBaseUrls,
      ...target.identifiers.domains,
      ...target.identifiers.bundleIds,
      ...target.identifiers.ipRanges,
      ...target.identifiers.cloudAccounts,
    ];
    if (urls.length > 0) {
      for (const item of urls) {
        if (!lines.includes(item)) {
          lines.push(item);
        }
      }
    } else if (!lines.includes(target.name)) {
      lines.push(`${target.name} (${target.environment})`);
    }
  }
  return lines;
}

function serializeDetailValuesForPayload(
  profile: ResolvedProfile,
  valuesByPath: Readonly<Record<string, unknown>>,
): {
  readonly partyDetails: Record<string, unknown>;
  readonly objectiveDetails: Record<string, Record<string, unknown>>;
} {
  const partyDetails: Record<string, unknown> = {};
  const objectiveDetails: Record<string, Record<string, unknown>> = {};

  const allFields: readonly ResolvedProfileField[] = [
    ...profile.requiredFields,
    ...profile.optionalFields,
  ];

  for (const field of allFields) {
    if (field.type === 'auditee') {
      continue;
    }
    const path = getProfileFieldPath(field);
    let raw = Object.hasOwn(valuesByPath, path) ? valuesByPath[path] : undefined;
    if (raw === undefined && field.default !== undefined) {
      raw = field.default;
    }

    let serialized: unknown = undefined;

    switch (field.type) {
      case 'text':
      case 'enum':
      case 'trigger':
      case 'date': {
        if (typeof raw === 'string' && raw.trim().length > 0) {
          serialized = raw.trim();
        }
        break;
      }
      case 'list': {
        if (typeof raw === 'string') {
          const items = splitNonEmptyLines(raw);
          if (items.length > 0) {
            serialized = items;
          }
        } else if (Array.isArray(raw) && raw.length > 0) {
          serialized = raw;
        }
        break;
      }
      case 'frameworkList': {
        if (Array.isArray(raw) && raw.length > 0) {
          serialized = raw;
        }
        break;
      }
      case 'number': {
        if (typeof raw === 'number' && Number.isFinite(raw)) {
          serialized = raw;
        } else if (typeof raw === 'string' && raw.trim().length > 0) {
          const parsed = Number(raw);
          serialized = Number.isFinite(parsed) ? parsed : raw;
        }
        break;
      }
      case 'dateRange': {
        if (typeof raw === 'object' && raw !== null) {
          const start =
            'start' in raw && typeof (raw as { start?: unknown }).start === 'string'
              ? (raw as { start: string }).start.trim()
              : '';
          const end =
            'end' in raw && typeof (raw as { end?: unknown }).end === 'string'
              ? (raw as { end: string }).end.trim()
              : '';
          if (start.length > 0 || end.length > 0) {
            serialized = {
              ...(start.length > 0 ? { start } : {}),
              ...(end.length > 0 ? { end } : {}),
            };
          }
        }
        break;
      }
      case 'rulesOfEngagement': {
        if (typeof raw === 'object' && raw !== null) {
          const roe = { ...EMPTY_ROE_DRAFT, ...(raw as Partial<RulesOfEngagementFormDraft>) };
          const allowedTechniques = splitNonEmptyLines(roe.allowedTechniquesText);
          const forbiddenTechniques = splitNonEmptyLines(roe.forbiddenTechniquesText);
          const sourceIps = splitNonEmptyLines(roe.sourceIpsText);
          const automatedScanning = toProposedAutomatedScanningInput(
            roe.automatedScanning ?? EMPTY_AUTOMATED_SCANNING_DRAFT,
          );
          const hasAnyRoeInput =
            allowedTechniques.length > 0 ||
            forbiddenTechniques.length > 0 ||
            sourceIps.length > 0 ||
            roe.testingWindows.trim().length > 0 ||
            roe.emergencyStopContact.trim().length > 0 ||
            roe.dataHandling.trim().length > 0 ||
            roe.thirdPartyPermission.trim().length > 0 ||
            roe.stopConditions.trim().length > 0 ||
            roe.signedBy.trim().length > 0 ||
            roe.signedDate.trim().length > 0 ||
            automatedScanning !== undefined;

          if (hasAnyRoeInput) {
            serialized = {
              allowedTechniques,
              forbiddenTechniques,
              ...(roe.testingWindows.trim().length > 0
                ? { testingWindows: roe.testingWindows.trim() }
                : {}),
              sourceIps,
              emergencyStopContact: roe.emergencyStopContact.trim(),
              dataHandling: roe.dataHandling.trim(),
              ...(roe.thirdPartyPermission.trim().length > 0
                ? { thirdPartyPermission: roe.thirdPartyPermission.trim() }
                : {}),
              ...(roe.stopConditions.trim().length > 0
                ? { stopConditions: roe.stopConditions.trim() }
                : {}),
              ...(automatedScanning !== undefined ? { automatedScanning } : {}),
              ...(roe.signedBy.trim().length > 0 ? { signedBy: roe.signedBy.trim() } : {}),
              ...(roe.signedDate.trim().length > 0 ? { signedDate: roe.signedDate.trim() } : {}),
            };
          }
        }
        break;
      }
      default:
        break;
    }

    if (serialized !== undefined) {
      if (field.source.kind === 'party') {
        partyDetails[field.key] = serialized;
      } else {
        const objKey = field.source.objective;
        const bucket = objectiveDetails[objKey] ?? {};
        bucket[field.key] = serialized;
        objectiveDetails[objKey] = bucket;
      }
    }
  }

  return { partyDetails, objectiveDetails };
}

function resolveSuggestedTemplateIds(
  suggestedKeys: readonly string[],
  templates: readonly WizardTemplateOption[],
): string[] {
  const ids: string[] = [];
  for (const key of suggestedKeys) {
    const match =
      templates.find((tpl) => tpl.key === key && tpl.isSystem) ??
      templates.find((tpl) => tpl.key === key);
    if (match && !ids.includes(match.id)) {
      ids.push(match.id);
    }
  }
  return ids;
}

function hydrateWizardFieldValue(fieldType: ResolvedProfileField['type'], raw: unknown): unknown {
  if (raw === undefined || raw === null) {
    return undefined;
  }
  if (fieldType === 'list' && Array.isArray(raw)) {
    return raw.filter((v): v is string => typeof v === 'string').join('\n');
  }
  if (fieldType === 'rulesOfEngagement' && typeof raw === 'object' && !Array.isArray(raw)) {
    const rec = raw as Record<string, unknown>;
    const toLines = (v: unknown) =>
      Array.isArray(v) ? v.filter((x): x is string => typeof x === 'string').join('\n') : '';
    const draft: RulesOfEngagementFormDraft = {
      allowedTechniquesText: toLines(rec['allowedTechniques']),
      forbiddenTechniquesText: toLines(rec['forbiddenTechniques']),
      testingWindows: typeof rec['testingWindows'] === 'string' ? rec['testingWindows'] : '',
      sourceIpsText: toLines(rec['sourceIps']),
      emergencyStopContact:
        typeof rec['emergencyStopContact'] === 'string' ? rec['emergencyStopContact'] : '',
      dataHandling: typeof rec['dataHandling'] === 'string' ? rec['dataHandling'] : '',
      thirdPartyPermission:
        typeof rec['thirdPartyPermission'] === 'string' ? rec['thirdPartyPermission'] : '',
      stopConditions: typeof rec['stopConditions'] === 'string' ? rec['stopConditions'] : '',
      signedBy: typeof rec['signedBy'] === 'string' ? rec['signedBy'] : '',
      signedDate: typeof rec['signedDate'] === 'string' ? rec['signedDate'] : '',
      automatedScanning: toAutomatedScanningFormDraft(rec['automatedScanning']),
    };
    return draft;
  }
  return raw;
}

function hydrateDetailValuesWithFollowUp(
  profilesConfig: AuditProfilesConfig,
  prefill: FollowUpWizardPrefill | null,
): Record<string, unknown> {
  const values: Record<string, unknown> = {};
  for (const partyDef of profilesConfig.parties) {
    for (const field of [...partyDef.requiredFields, ...(partyDef.optionalFields ?? [])]) {
      if (field.default !== undefined) {
        values[`partyDetails.${field.key}`] = field.default;
      }
      if (prefill && Object.hasOwn(prefill.partyDetails, field.key)) {
        const hydrated = hydrateWizardFieldValue(field.type, prefill.partyDetails[field.key]);
        if (hydrated !== undefined) {
          values[`partyDetails.${field.key}`] = hydrated;
        }
      }
    }
  }
  for (const objDef of profilesConfig.objectives) {
    const objBucket =
      prefill &&
      Object.hasOwn(prefill.objectiveDetails, objDef.key) &&
      typeof prefill.objectiveDetails[objDef.key] === 'object' &&
      prefill.objectiveDetails[objDef.key] !== null
        ? (prefill.objectiveDetails[objDef.key] as Record<string, unknown>)
        : null;

    for (const field of [...(objDef.requiredFields ?? []), ...(objDef.optionalFields ?? [])]) {
      if (field.default !== undefined) {
        values[`objectiveDetails.${objDef.key}.${field.key}`] = field.default;
      }
      if (objBucket && Object.hasOwn(objBucket, field.key)) {
        const hydrated = hydrateWizardFieldValue(field.type, objBucket[field.key]);
        if (hydrated !== undefined) {
          values[`objectiveDetails.${objDef.key}.${field.key}`] = hydrated;
        }
      }
    }
  }
  return values;
}

function resolvePrefilledTemplateSelection(
  prefill: FollowUpWizardPrefill | null,
  templates: readonly WizardTemplateOption[],
): {
  readonly customized: boolean;
  readonly selectedTemplateIds: readonly string[];
  readonly versionIdByTemplateId: Readonly<Record<string, string>>;
} {
  const baseVersionMap = Object.fromEntries(
    templates
      .filter((tpl) => tpl.versions[0] !== undefined)
      .map((tpl) => [tpl.id, tpl.versions[0]!.id] as const),
  );
  if (!prefill) {
    return {
      customized: false,
      selectedTemplateIds: [],
      versionIdByTemplateId: baseVersionMap,
    };
  }

  const chosenTemplateIds: string[] = [];
  const nextVersionMap: Record<string, string> = { ...baseVersionMap };

  for (const verId of prefill.templateVersionIds) {
    const matchingTpl = templates.find((tpl) => tpl.versions.some((ver) => ver.id === verId));
    if (matchingTpl) {
      if (!chosenTemplateIds.includes(matchingTpl.id)) {
        chosenTemplateIds.push(matchingTpl.id);
      }
      nextVersionMap[matchingTpl.id] = verId;
    }
  }

  if (chosenTemplateIds.length === 0 && prefill.templateKeys.length > 0) {
    const byKey = resolveSuggestedTemplateIds(prefill.templateKeys, templates);
    for (const id of byKey) {
      if (!chosenTemplateIds.includes(id)) {
        chosenTemplateIds.push(id);
      }
    }
  }

  return {
    customized: chosenTemplateIds.length > 0,
    selectedTemplateIds: chosenTemplateIds,
    versionIdByTemplateId: nextVersionMap,
  };
}

export function NewAuditWizardClient({
  profilesConfig,
  initialAuditees,
  initialTargets,
  templates,
  frameworks,
  followUpDetail,
  initialObjective,
  scanSourceIp,
  availableScanKinds,
}: NewAuditWizardClientProps) {
  const router = useRouter();
  const followUpPrefill = followUpDetail?.prefill ?? null;
  const followUpSummary = followUpDetail?.followUp ?? null;

  const defaultParty = profilesConfig.parties[0]?.key ?? 'INTERNAL';
  const defaultObjective =
    (initialObjective && profilesConfig.objectives.find((o) => o.key === initialObjective)?.key) ??
    profilesConfig.objectives.find((o) => o.key === 'VULNERABILITY_CONFIGURATION')?.key ??
    profilesConfig.objectives[0]!.key;

  const [currentStep, setCurrentStep] = useState<WizardStepNumber>(() =>
    followUpPrefill &&
    followUpPrefill.sourceAuditId !== null &&
    followUpPrefill.authorization !== null
      ? 6
      : 1,
  );
  const [party, setParty] = useState<AuditParty>(() => followUpPrefill?.party ?? defaultParty);
  const [objectives, setObjectives] = useState<readonly AuditObjective[]>(() =>
    followUpPrefill && followUpPrefill.objectives.length > 0
      ? [...followUpPrefill.objectives]
      : [defaultObjective],
  );

  const baseProfile = useMemo(
    () => resolveProfile(profilesConfig, party, objectives),
    [profilesConfig, party, objectives],
  );

  // Step 2: Auditee & targets
  const selfAuditee = initialAuditees.find((a) => a.isSelf) ?? null;
  const externalAuditees = initialAuditees.filter((a) => !a.isSelf);

  const [selectedExternalAuditeeId, setSelectedExternalAuditeeId] = useState<string>(() => {
    if (
      followUpPrefill &&
      externalAuditees.some((auditee) => auditee.id === followUpPrefill.auditeeId)
    ) {
      return followUpPrefill.auditeeId;
    }
    return externalAuditees[0]?.id ?? '';
  });
  const effectiveAuditee = baseProfile.auditeeIsSelf
    ? selfAuditee
    : (externalAuditees.find((a) => a.id === selectedExternalAuditeeId) ??
      externalAuditees[0] ??
      null);

  const availableTargetsForAuditee = useMemo(
    () =>
      effectiveAuditee
        ? initialTargets.filter((target) => target.auditeeId === effectiveAuditee.id)
        : [],
    [effectiveAuditee, initialTargets],
  );

  const [selectedTargetIdsByAuditee, setSelectedTargetIdsByAuditee] = useState<
    Readonly<Record<string, readonly string[]>>
  >(() => {
    const initialMap: Record<string, readonly string[]> = {};
    for (const auditee of initialAuditees) {
      const matching = initialTargets.filter((t) => t.auditeeId === auditee.id);
      if (matching.length === 1 && matching[0]) {
        initialMap[auditee.id] = [matching[0].id];
      }
    }
    if (followUpPrefill && followUpPrefill.targetIds.length > 0) {
      initialMap[followUpPrefill.auditeeId] = [...followUpPrefill.targetIds];
    }
    return initialMap;
  });

  const selectedTargetIds: readonly string[] = useMemo(() => {
    if (!effectiveAuditee) {
      return [];
    }
    const stored = selectedTargetIdsByAuditee[effectiveAuditee.id];
    if (stored !== undefined) {
      const validIds = new Set(availableTargetsForAuditee.map((t) => t.id));
      return stored.filter((id) => validIds.has(id));
    }
    return availableTargetsForAuditee.length === 1 && availableTargetsForAuditee[0]
      ? [availableTargetsForAuditee[0].id]
      : [];
  }, [effectiveAuditee, selectedTargetIdsByAuditee, availableTargetsForAuditee]);

  const selectedTargets = useMemo(
    () =>
      selectedTargetIds
        .map((id) => availableTargetsForAuditee.find((t) => t.id === id))
        .filter((t): t is TargetResponse => t !== undefined),
    [selectedTargetIds, availableTargetsForAuditee],
  );

  // Step 3: Profile details values keyed by canonical field path
  const [detailValuesByPath, setDetailValuesByPath] = useState<Readonly<Record<string, unknown>>>(
    () => hydrateDetailValuesWithFollowUp(profilesConfig, followUpPrefill),
  );

  // Step 4: Templates (auto-synced with `baseProfile.suggestedTemplates` until customized)
  const initialPrefilledTemplates = useMemo(
    () => resolvePrefilledTemplateSelection(followUpPrefill, templates),
    [followUpPrefill, templates],
  );
  const [templatesCustomized, setTemplatesCustomized] = useState<boolean>(
    () => initialPrefilledTemplates.customized,
  );
  const [customSelectedTemplateIds, setCustomSelectedTemplateIds] = useState<readonly string[]>(
    () => initialPrefilledTemplates.selectedTemplateIds,
  );
  const [versionIdByTemplateId, setVersionIdByTemplateId] = useState<
    Readonly<Record<string, string>>
  >(() => initialPrefilledTemplates.versionIdByTemplateId);

  const selectedTemplateIds: readonly string[] = useMemo(() => {
    if (templatesCustomized) {
      return customSelectedTemplateIds;
    }
    return resolveSuggestedTemplateIds(baseProfile.suggestedTemplates, templates);
  }, [templatesCustomized, customSelectedTemplateIds, baseProfile.suggestedTemplates, templates]);

  const selectedTemplateVersionEntries = useMemo(() => {
    return selectedTemplateIds
      .map((tplId) => {
        const tpl = templates.find((item) => item.id === tplId);
        if (!tpl || tpl.versions.length === 0) {
          return null;
        }
        const chosenVerId = versionIdByTemplateId[tpl.id];
        const versionObj = tpl.versions.find((ver) => ver.id === chosenVerId) ?? tpl.versions[0]!;
        return {
          template: tpl,
          version: versionObj,
        };
      })
      .filter((entry): entry is NonNullable<typeof entry> => entry !== null);
  }, [selectedTemplateIds, templates, versionIdByTemplateId]);

  // Step 5: Scope & authorization
  const [customTitle, setCustomTitle] = useState(() => followUpPrefill?.suggestedTitle ?? '');
  const [inScopeText, setInScopeText] = useState(() =>
    followUpPrefill && followUpPrefill.scope.inScope.length > 0
      ? followUpPrefill.scope.inScope.join('\n')
      : '',
  );
  const [inScopeTouched, setInScopeTouched] = useState(() =>
    Boolean(followUpPrefill && followUpPrefill.scope.inScope.length > 0),
  );
  const [outOfScopeText, setOutOfScopeText] = useState(() =>
    followUpPrefill && followUpPrefill.scope.outOfScope.length > 0
      ? followUpPrefill.scope.outOfScope.join('\n')
      : '',
  );
  const [windowStart, setWindowStart] = useState('');
  const [windowEnd, setWindowEnd] = useState('');
  const [recordAuthorizationNow, setRecordAuthorizationNow] = useState(true);
  const [authorizerName, setAuthorizerName] = useState(
    () => followUpPrefill?.authorization?.name ?? '',
  );
  const [authorizerRole, setAuthorizerRole] = useState(
    () => followUpPrefill?.authorization?.role ?? '',
  );
  const [authorizationDate, setAuthorizationDate] = useState(() =>
    new Date().toISOString().slice(0, 10),
  );

  const failedItemsByAreaKey = useMemo(() => {
    const byArea = new Map<string, FollowUpFailedItemSummary[]>();
    for (const failed of followUpPrefill?.failedItems ?? []) {
      const list = byArea.get(failed.areaKey) ?? [];
      list.push(failed);
      byArea.set(failed.areaKey, list);
    }
    return byArea;
  }, [followUpPrefill]);

  // Submission & validation state
  const [submitting, setSubmitting] = useState(false);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [fieldErrors, setFieldErrors] = useState<Readonly<Record<string, string>>>({});

  const serializedDetails = useMemo(
    () => serializeDetailValuesForPayload(baseProfile, detailValuesByPath),
    [baseProfile, detailValuesByPath],
  );

  const activeTrigger = useMemo(
    () =>
      extractProfileEventTrigger(
        baseProfile,
        serializedDetails.partyDetails,
        serializedDetails.objectiveDetails,
      ),
    [baseProfile, serializedDetails],
  );

  const contextualProfile = useMemo(
    () =>
      resolveProfile(profilesConfig, party, objectives, {
        ...(activeTrigger !== undefined ? { trigger: activeTrigger } : {}),
        ...(effectiveAuditee ? { auditee: effectiveAuditee.name } : {}),
        ...(selectedTargets.length > 0
          ? {
              targets: selectedTargets.map((t) => t.name),
              targetTypes: selectedTargets.map((t) => t.type),
            }
          : {}),
      }),
    [profilesConfig, party, objectives, activeTrigger, effectiveAuditee, selectedTargets],
  );

  const previewResult = useMemo(() => {
    try {
      const preview = buildAuditWizardPreview({
        config: profilesConfig,
        party,
        objectives,
        auditeeName: effectiveAuditee?.name,
        targets: selectedTargets.map((t) => ({ name: t.name, type: t.type })),
        templates: selectedTemplateVersionEntries.map((entry) => entry.version.content),
        partyDetails: serializedDetails.partyDetails,
        objectiveDetails: serializedDetails.objectiveDetails,
        explicitTitle: customTitle,
      });
      return { ok: true as const, preview };
    } catch (err) {
      return {
        ok: false as const,
        error: err instanceof Error ? err.message : 'Conflicting template selection',
      };
    }
  }, [
    profilesConfig,
    party,
    objectives,
    effectiveAuditee,
    selectedTargets,
    selectedTemplateVersionEntries,
    serializedDetails,
    customTitle,
  ]);

  const effectiveInScopeText = inScopeTouched
    ? inScopeText
    : deriveDefaultScopeLines(selectedTargets).join('\n');

  function handleToggleObjective(objective: AuditObjective) {
    setErrorMessage(null);
    setObjectives((prev) => {
      if (prev.includes(objective)) {
        if (prev.length <= 1) {
          return prev;
        }
        return prev.filter((item) => item !== objective);
      }
      return [...prev, objective];
    });
  }

  function handlePromotePrimaryObjective(objective: AuditObjective) {
    setObjectives((prev) => [objective, ...prev.filter((item) => item !== objective)]);
  }

  function handleToggleTarget(targetId: string) {
    if (!effectiveAuditee) {
      return;
    }
    setErrorMessage(null);
    setFieldErrors((prev) => {
      if (!Object.hasOwn(prev, 'targetIds')) {
        return prev;
      }
      const next = { ...prev };
      delete next.targetIds;
      return next;
    });

    setSelectedTargetIdsByAuditee((prev) => {
      const current = prev[effectiveAuditee.id] ?? selectedTargetIds;
      const nextList = current.includes(targetId)
        ? current.filter((id) => id !== targetId)
        : [...current, targetId];
      return {
        ...prev,
        [effectiveAuditee.id]: nextList,
      };
    });
  }

  function handleDetailFieldChange(path: string, value: unknown) {
    setErrorMessage(null);
    setDetailValuesByPath((prev) => ({
      ...prev,
      [path]: value,
    }));
    const lastSeg = path.split('.').pop() ?? '';
    setFieldErrors((prev) => {
      if (!Object.hasOwn(prev, path) && !Object.hasOwn(prev, lastSeg)) {
        return prev;
      }
      const next = { ...prev };
      delete next[path];
      delete next[lastSeg];
      return next;
    });
  }

  function handleToggleTemplate(templateId: string) {
    setErrorMessage(null);
    const current = [...selectedTemplateIds];
    const next = current.includes(templateId)
      ? current.filter((id) => id !== templateId)
      : [...current, templateId];
    setTemplatesCustomized(true);
    setCustomSelectedTemplateIds(next);
  }

  function handleMoveSelectedTemplate(index: number, direction: 'up' | 'down') {
    const moved = moveListItem(selectedTemplateIds, index, direction);
    setTemplatesCustomized(true);
    setCustomSelectedTemplateIds(moved);
  }

  function goToStep(step: WizardStepNumber) {
    setErrorMessage(null);
    setCurrentStep(step);
  }

  async function handleCreateAudit() {
    setErrorMessage(null);
    setFieldErrors({});

    if (!effectiveAuditee) {
      setErrorMessage('Select an auditee in Step 2 before creating the audit.');
      setFieldErrors({ auditeeId: 'Auditee is required' });
      return;
    }
    if (selectedTargetIds.length === 0) {
      setErrorMessage('Select at least one target in Step 2 before creating the audit.');
      setFieldErrors({ targetIds: 'Select at least one target for this audit' });
      return;
    }
    if (selectedTemplateVersionEntries.length === 0) {
      setErrorMessage('Select at least one checklist template in Step 4.');
      setFieldErrors({ templateVersionIds: 'Select at least one checklist template' });
      return;
    }

    const inScopeList = splitNonEmptyLines(effectiveInScopeText);
    if (inScopeList.length === 0) {
      setErrorMessage('Provide at least one in-scope item in Step 5.');
      setFieldErrors({ 'scope.inScope': 'At least one in-scope item is required' });
      return;
    }

    if (
      recordAuthorizationNow &&
      (authorizerName.trim().length === 0 ||
        authorizerRole.trim().length === 0 ||
        authorizationDate.trim().length === 0)
    ) {
      setErrorMessage(
        'Complete all authorization fields or choose "Record authorization later" in Step 5.',
      );
      setFieldErrors({
        authorization:
          'Authorizer name, role, and authorization date are required when recording authorization now',
      });
      return;
    }

    for (const field of [...baseProfile.requiredFields, ...baseProfile.optionalFields]) {
      if (field.type !== 'rulesOfEngagement') {
        continue;
      }
      const path = getProfileFieldPath(field);
      const rawRoe = Object.hasOwn(detailValuesByPath, path) ? detailValuesByPath[path] : undefined;
      if (typeof rawRoe === 'object' && rawRoe !== null) {
        const roeDraft = rawRoe as Partial<RulesOfEngagementFormDraft>;
        if (roeDraft.automatedScanning) {
          const scanningError = validateAutomatedScanningDraft(roeDraft.automatedScanning);
          if (scanningError) {
            setErrorMessage(scanningError);
            setFieldErrors({ [path]: scanningError });
            return;
          }
        }
      }
    }

    const normalized = normalizeWizardDetailsForProfile(
      baseProfile,
      effectiveAuditee.id,
      serializedDetails.partyDetails,
      serializedDetails.objectiveDetails,
    );

    setSubmitting(true);
    try {
      const created = await apiClient.audits.create({
        ...(customTitle.trim().length > 0 ? { title: customTitle.trim() } : {}),
        auditeeId: effectiveAuditee.id,
        targetIds: [...selectedTargetIds],
        party,
        objectives: [...objectives],
        partyDetails: { ...normalized.partyDetails },
        objectiveDetails: { ...normalized.objectiveDetails },
        templateVersionIds: selectedTemplateVersionEntries.map((entry) => entry.version.id),
        scope: {
          inScope: inScopeList,
          outOfScope: splitNonEmptyLines(outOfScopeText),
          ...(windowStart.trim().length > 0 ? { windowStart: windowStart.trim() } : {}),
          ...(windowEnd.trim().length > 0 ? { windowEnd: windowEnd.trim() } : {}),
        },
        authorization: recordAuthorizationNow
          ? {
              name: authorizerName.trim(),
              role: authorizerRole.trim(),
              date: authorizationDate.trim(),
            }
          : null,
        toolsUsed: [],
        ...(followUpPrefill ? { scheduledAuditId: followUpPrefill.followUpId } : {}),
      });

      router.push(`/audits/${created.audit.id}`);
    } catch (err) {
      if (err instanceof ApiClientError) {
        setErrorMessage(err.message);
        if (err.fields && Object.keys(err.fields).length > 0) {
          setFieldErrors(err.fields);
        }
      } else {
        setErrorMessage('Unable to create audit right now.');
      }
      setSubmitting(false);
    }
  }

  return (
    <div className="space-y-6">
      <nav
        aria-label="New audit wizard steps"
        className="flex flex-wrap gap-2 rounded-xl border border-slate-200 bg-white p-3 shadow-xs"
      >
        {WIZARD_STEPS.map(({ step, label }) => {
          const isActive = currentStep === step;
          return (
            <button
              key={step}
              type="button"
              aria-current={isActive ? 'step' : undefined}
              onClick={() => goToStep(step)}
              className={`rounded-lg px-3 py-1.5 text-xs font-semibold focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                isActive
                  ? 'bg-slate-900 text-white'
                  : 'border border-slate-200 bg-slate-50 text-slate-700 hover:bg-slate-100'
              }`}
            >
              {label}
            </button>
          );
        })}
      </nav>

      {followUpPrefill ? (
        <section
          aria-label="Follow-up audit summary and prior failed items"
          data-testid="wizard-followup-banner"
          className="space-y-3 rounded-xl border border-amber-300 bg-amber-50 p-4 text-xs text-amber-950 shadow-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-2">
            <div>
              <p className="text-sm font-semibold text-amber-950">
                <span aria-hidden="true">{followUpPrefill.kind === 'RETEST' ? '↻ ' : '⟳ '}</span>
                {followUpPrefill.kind === 'RETEST'
                  ? 'Re-test follow-up audit'
                  : 'Periodic full re-audit'}{' '}
                — scheduled for{' '}
                <span className="font-mono">{followUpPrefill.dueDate.slice(0, 10)}</span>
              </p>
              <p className="mt-0.5 text-amber-900">
                {followUpPrefill.sourceAuditTitle ? (
                  <>
                    Source audit: <strong>{followUpPrefill.sourceAuditTitle}</strong> ·{' '}
                  </>
                ) : null}
                Pre-selected target(s):{' '}
                <strong data-testid="wizard-followup-targets">
                  {selectedTargets.length > 0
                    ? selectedTargets.map((t) => `${t.name} (${t.environment})`).join(', ')
                    : (followUpSummary?.targets.map((t) => t.name).join(', ') ?? 'None')}
                </strong>
              </p>
            </div>

            {followUpSummary?.createdAudit ? (
              <Link
                href={`/audits/${encodeURIComponent(followUpSummary.createdAudit.id)}`}
                data-testid="wizard-existing-followup-audit-link"
                className="rounded-lg border border-amber-400 bg-white px-3 py-1.5 font-semibold text-amber-950 underline hover:bg-amber-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              >
                Follow-up already created — view audit →
              </Link>
            ) : null}
          </div>

          {followUpPrefill.failedItems.length > 0 ? (
            <div
              data-testid="wizard-followup-failed-items"
              className="space-y-2 rounded-lg border border-rose-300 bg-white p-3 text-slate-900"
            >
              <p className="font-semibold text-rose-950">
                <span aria-hidden="true">❌ </span>
                Failed checklist items from previous audit ({
                  followUpPrefill.failedItems.length
                }{' '}
                highlighted for re-verification):
              </p>
              <ul className="space-y-1.5">
                {followUpPrefill.failedItems.map((failed) => (
                  <li
                    key={failed.itemKey}
                    data-testid={`wizard-failed-item-${failed.itemKey}`}
                    className="flex flex-wrap items-center justify-between gap-2 rounded-md border border-rose-200 bg-rose-50 px-2.5 py-1.5"
                  >
                    <span className="flex flex-wrap items-center gap-2">
                      <code className="rounded border border-rose-300 bg-white px-1.5 py-0.5 font-mono text-xs font-bold text-rose-950">
                        {failed.itemKey}
                      </code>
                      <span className="rounded border border-slate-300 bg-white px-1.5 py-0.5 font-mono text-[11px] font-semibold text-slate-800">
                        Area {failed.areaKey}
                      </span>
                      <span className="font-medium text-slate-900">{failed.title}</span>
                    </span>
                    <span className="inline-flex items-center gap-1 rounded-full border border-rose-300 bg-white px-2 py-0.5 text-[11px] font-semibold text-rose-950">
                      <span aria-hidden="true">❌</span>
                      <span>Failed in prior audit</span>
                    </span>
                  </li>
                ))}
              </ul>
            </div>
          ) : (
            <p
              data-testid="wizard-followup-no-failed-items"
              className="rounded-lg border border-amber-200 bg-white px-3 py-2 text-slate-800"
            >
              No checklist items were marked Fail in the source audit. Full checklist pre-selected.
            </p>
          )}
        </section>
      ) : null}

      {errorMessage ? (
        <div
          role="alert"
          className="rounded-xl border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-950"
        >
          <p className="font-medium">{errorMessage}</p>
          {Object.keys(fieldErrors).length > 0 ? (
            <ul
              data-testid="wizard-field-errors"
              className="mt-2 list-disc space-y-1 pl-5 text-xs text-rose-900"
            >
              {Object.entries(fieldErrors).map(([key, msg]) => (
                <li key={key}>
                  <code className="rounded bg-rose-100 px-1.5 py-0.5 font-mono font-semibold text-rose-950">
                    {key}
                  </code>
                  : {msg}
                </li>
              ))}
            </ul>
          ) : null}
        </div>
      ) : null}

      {/* STEP 1: AUDIT TYPE */}
      {currentStep === 1 ? (
        <section
          aria-label="Step 1: Audit type"
          data-testid="wizard-step-1"
          className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Who runs this audit? (Party)</h2>
            <p className="mt-1 text-sm text-slate-600">
              Select the audit relationship. This sets required engagement declarations, audience,
              and finding classification rules.
            </p>

            <div className="mt-3 grid gap-3 sm:grid-cols-3">
              {profilesConfig.parties.map((partyDef) => {
                const isSelected = party === partyDef.key;
                return (
                  <button
                    key={partyDef.key}
                    type="button"
                    data-testid={`party-card-${partyDef.key}`}
                    aria-pressed={isSelected}
                    onClick={() => setParty(partyDef.key)}
                    className={`flex flex-col items-start rounded-xl border p-4 text-left transition focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900 ${
                      isSelected
                        ? 'border-slate-900 bg-slate-900 text-white'
                        : 'border-slate-200 bg-slate-50 text-slate-900 hover:border-slate-300 hover:bg-white'
                    }`}
                  >
                    <span className="text-sm font-semibold">{partyDef.label}</span>
                    <span
                      className={`mt-1.5 text-xs ${
                        isSelected ? 'text-slate-200' : 'text-slate-600'
                      }`}
                    >
                      {partyDef.description}
                    </span>
                  </button>
                );
              })}
            </div>
          </div>

          <div className="border-t border-slate-200 pt-6">
            <h2 className="text-lg font-semibold text-slate-900">
              What is this audit for? (Objectives)
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Select one or more objectives. The first selected objective is the primary objective
              and determines the report title pattern.
            </p>

            <div className="mt-3 grid gap-3 sm:grid-cols-2">
              {profilesConfig.objectives.map((objDef) => {
                const selectedIndex = objectives.indexOf(objDef.key);
                const isSelected = selectedIndex !== -1;
                const isPrimary = selectedIndex === 0;

                return (
                  <div
                    key={objDef.key}
                    data-testid={`objective-card-${objDef.key}`}
                    className={`rounded-xl border p-4 ${
                      isSelected
                        ? 'border-slate-900 bg-slate-50'
                        : 'border-slate-200 bg-white hover:border-slate-300'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <label className="flex cursor-pointer items-start gap-2.5">
                        <input
                          type="checkbox"
                          checked={isSelected}
                          onChange={() => handleToggleObjective(objDef.key)}
                          className="mt-1"
                        />
                        <div>
                          <span className="text-sm font-semibold text-slate-900">
                            {objDef.label}
                          </span>
                          <p className="mt-0.5 text-xs text-slate-600">{objDef.question}</p>
                        </div>
                      </label>

                      {isPrimary ? (
                        <span className="shrink-0 rounded-full border border-indigo-300 bg-indigo-50 px-2.5 py-0.5 text-xs font-semibold text-indigo-950">
                          ★ Primary
                        </span>
                      ) : isSelected ? (
                        <button
                          type="button"
                          onClick={() => handlePromotePrimaryObjective(objDef.key)}
                          className="shrink-0 rounded border border-slate-300 bg-white px-2 py-0.5 text-xs font-medium text-slate-700 hover:bg-slate-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                        >
                          Make primary
                        </button>
                      ) : null}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {contextualProfile.recommendations.length > 0 ? (
            <div
              data-testid="wizard-recommendations"
              className="rounded-xl border border-indigo-200 bg-indigo-50 p-4 text-xs text-indigo-950"
            >
              <p className="font-semibold">Recommended for this audit type (optional):</p>
              <ul className="mt-2 space-y-2">
                {contextualProfile.recommendations.map((rec, idx) => (
                  <li key={idx} className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      {rec.note ? <p>{rec.note}</p> : null}
                      {rec.suggestTemplates && rec.suggestTemplates.length > 0 ? (
                        <p className="text-indigo-800">
                          Suggested templates: <code>{rec.suggestTemplates.join(', ')}</code>
                        </p>
                      ) : null}
                    </div>
                    {rec.suggestObjectives?.map((suggestedObj) => (
                      <button
                        key={suggestedObj}
                        type="button"
                        onClick={() => handleToggleObjective(suggestedObj)}
                        className="rounded-lg border border-indigo-300 bg-white px-2.5 py-1 text-xs font-semibold text-indigo-950 hover:bg-indigo-100 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                      >
                        + Add {AUDIT_OBJECTIVE_LABELS[suggestedObj]}
                      </button>
                    ))}
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          <div className="flex justify-end border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={() => goToStep(2)}
              className="inline-flex items-center justify-center rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Next: Auditee &amp; targets →
            </button>
          </div>
        </section>
      ) : null}

      {/* STEP 2: AUDITEE & TARGETS */}
      {currentStep === 2 ? (
        <section
          aria-label="Step 2: Auditee and targets"
          data-testid="wizard-step-2"
          className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Select auditee</h2>
            {baseProfile.auditeeIsSelf ? (
              <div
                data-testid="preselected-self-auditee"
                className="mt-2 rounded-lg border border-emerald-300 bg-emerald-50 p-4 text-sm text-emerald-950"
              >
                <p className="font-semibold">
                  ★ {selfAuditee?.name ?? 'Own organization'} (Own organization — preselected)
                </p>
                <p className="mt-0.5 text-xs text-emerald-900">
                  This audit profile audits your own organization&apos;s systems and controls.
                </p>
              </div>
            ) : externalAuditees.length === 0 ? (
              <div className="mt-2 rounded-lg border border-amber-300 bg-amber-50 p-4 text-sm text-amber-950">
                <p className="font-medium">No supplier or client auditees registered yet.</p>
                <p className="mt-1 text-xs">
                  Create a supplier or client auditee and its targets in{' '}
                  <Link href="/auditees" className="font-semibold underline">
                    Auditees &amp; targets
                  </Link>{' '}
                  first.
                </p>
              </div>
            ) : (
              <div className="mt-2">
                <label
                  htmlFor="wizard-auditee-select"
                  className="block text-sm font-medium text-slate-800"
                >
                  Supplier / client auditee
                </label>
                <select
                  id="wizard-auditee-select"
                  value={effectiveAuditee?.id ?? ''}
                  onChange={(event) => setSelectedExternalAuditeeId(event.target.value)}
                  className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                >
                  {externalAuditees.map((auditee) => (
                    <option key={auditee.id} value={auditee.id}>
                      {auditee.name}
                    </option>
                  ))}
                </select>
              </div>
            )}
          </div>

          <div className="border-t border-slate-200 pt-5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h3 className="text-base font-semibold text-slate-900">
                  Targets in scope ({selectedTargetIds.length} selected)
                </h3>
                <p className="text-xs text-slate-600">
                  Checklist items are filtered automatically by the selected target types.
                </p>
              </div>
              {effectiveAuditee ? (
                <Link
                  href={`/auditees/${effectiveAuditee.id}`}
                  className="text-xs font-medium text-slate-700 underline hover:text-slate-900"
                >
                  Manage targets for {effectiveAuditee.name}
                </Link>
              ) : null}
            </div>

            {availableTargetsForAuditee.length === 0 ? (
              <div className="mt-3 rounded-lg border border-dashed border-slate-300 bg-slate-50 p-6 text-center text-sm text-slate-600">
                No targets registered for this auditee yet.{' '}
                {effectiveAuditee ? (
                  <Link
                    href={`/auditees/${effectiveAuditee.id}`}
                    className="font-semibold text-slate-900 underline"
                  >
                    Add a target
                  </Link>
                ) : null}
              </div>
            ) : (
              <div data-testid="wizard-targets-list" className="mt-3 grid gap-2.5 sm:grid-cols-2">
                {availableTargetsForAuditee.map((target) => {
                  const isChecked = selectedTargetIds.includes(target.id);
                  return (
                    <label
                      key={target.id}
                      className={`flex cursor-pointer items-start gap-2.5 rounded-lg border p-3 text-sm ${
                        isChecked
                          ? 'border-slate-900 bg-slate-50'
                          : 'border-slate-200 bg-white hover:border-slate-300'
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={isChecked}
                        onChange={() => handleToggleTarget(target.id)}
                        className="mt-1"
                      />
                      <div>
                        <p className="font-semibold text-slate-900">{target.name}</p>
                        <p className="text-xs text-slate-600">
                          <span aria-hidden="true">{TARGET_TYPE_ICONS[target.type]} </span>
                          {TARGET_TYPE_LABELS[target.type]} · {target.environment}
                        </p>
                      </div>
                    </label>
                  );
                })}
              </div>
            )}
          </div>

          <div className="flex items-center justify-between border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={() => goToStep(1)}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={() => goToStep(3)}
              className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Next: Profile details →
            </button>
          </div>
        </section>
      ) : null}

      {/* STEP 3: PROFILE DETAILS */}
      {currentStep === 3 ? (
        <section
          aria-label="Step 3: Profile details"
          data-testid="wizard-step-3"
          className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              Engagement &amp; profile details
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Fields below are generated from the resolved audit profile for your selected party and
              objectives.
            </p>
          </div>

          {contextualProfile.recommendations.length > 0 ? (
            <div
              data-testid="wizard-details-recommendations"
              className="rounded-xl border border-indigo-200 bg-indigo-50 p-4 text-xs text-indigo-950"
            >
              {contextualProfile.recommendations.map((rec, idx) => (
                <div key={idx} className="flex flex-wrap items-center justify-between gap-2">
                  <span>{rec.note}</span>
                  {rec.suggestObjectives?.map((suggestedObj) => (
                    <button
                      key={suggestedObj}
                      type="button"
                      onClick={() => handleToggleObjective(suggestedObj)}
                      className="rounded-lg border border-indigo-300 bg-white px-2.5 py-1 text-xs font-semibold text-indigo-950 hover:bg-indigo-100"
                    >
                      + Add {AUDIT_OBJECTIVE_LABELS[suggestedObj]}
                    </button>
                  ))}
                </div>
              ))}
            </div>
          ) : null}

          <div className="space-y-4">
            <h3 className="text-sm font-semibold text-slate-700">Required details</h3>
            <ProfileDetailsFields
              fields={baseProfile.requiredFields}
              required={true}
              deferrableInDraftKeys={(() => {
                const keys = new Set<string>();
                if (doesProfileRequireIndependenceDeclaration(baseProfile)) {
                  keys.add('independenceDeclaration');
                }
                if (doesProfileRequireSignedRulesOfEngagement(baseProfile)) {
                  keys.add('rulesOfEngagement');
                }
                return keys.size > 0 ? keys : undefined;
              })()}
              valuesByPath={detailValuesByPath}
              selectedAuditeeName={effectiveAuditee?.name ?? null}
              availableFrameworks={frameworks}
              fieldErrors={fieldErrors}
              onChangeField={handleDetailFieldChange}
              scanSourceIp={scanSourceIp}
              availableScanKinds={availableScanKinds}
            />
          </div>

          {baseProfile.optionalFields.length > 0 ? (
            <div className="space-y-4 border-t border-slate-200 pt-5">
              <h3 className="text-sm font-semibold text-slate-700">Optional details</h3>
              <ProfileDetailsFields
                fields={baseProfile.optionalFields}
                required={false}
                valuesByPath={detailValuesByPath}
                selectedAuditeeName={effectiveAuditee?.name ?? null}
                availableFrameworks={frameworks}
                fieldErrors={fieldErrors}
                onChangeField={handleDetailFieldChange}
                scanSourceIp={scanSourceIp}
                availableScanKinds={availableScanKinds}
              />
            </div>
          ) : null}

          <div className="flex items-center justify-between border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={() => goToStep(2)}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={() => goToStep(4)}
              className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Next: Templates →
            </button>
          </div>
        </section>
      ) : null}

      {/* STEP 4: TEMPLATES */}
      {currentStep === 4 ? (
        <section
          aria-label="Step 4: Checklist templates"
          data-testid="wizard-step-4"
          className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-lg font-semibold text-slate-900">
                Checklist templates ({selectedTemplateIds.length} selected)
              </h2>
              <p className="mt-1 text-sm text-slate-600">
                Recommended templates for your selected objectives are preselected. You can add,
                remove, or reorder templates and pick versions.
              </p>
            </div>
            {templatesCustomized ? (
              <button
                type="button"
                onClick={() => setTemplatesCustomized(false)}
                className="rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-xs font-medium text-slate-800 hover:bg-slate-50"
              >
                Reset to suggested templates
              </button>
            ) : null}
          </div>

          {!previewResult.ok ? (
            <div
              role="alert"
              className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-xs text-rose-950"
            >
              {previewResult.error}
            </div>
          ) : null}

          <div data-testid="wizard-templates-list" className="space-y-3">
            {templates.map((tpl) => {
              const selectedIdx = selectedTemplateIds.indexOf(tpl.id);
              const isSelected = selectedIdx !== -1;
              const isSuggested = baseProfile.suggestedTemplates.includes(tpl.key);
              const chosenVersionId = versionIdByTemplateId[tpl.id] ?? tpl.versions[0]?.id ?? '';

              return (
                <div
                  key={tpl.id}
                  data-testid={`wizard-template-${tpl.key}`}
                  className={`rounded-xl border p-4 ${
                    isSelected
                      ? 'border-slate-900 bg-slate-50'
                      : 'border-slate-200 bg-white hover:border-slate-300'
                  }`}
                >
                  <div className="flex flex-wrap items-start justify-between gap-3">
                    <label className="flex cursor-pointer items-start gap-2.5">
                      <input
                        type="checkbox"
                        checked={isSelected}
                        onChange={() => handleToggleTemplate(tpl.id)}
                        className="mt-1"
                      />
                      <div>
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="text-sm font-semibold text-slate-900">{tpl.name}</span>
                          <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-700">
                            {tpl.key}
                          </code>
                          {isSuggested ? (
                            <span className="rounded-full border border-indigo-300 bg-indigo-50 px-2 py-0.5 text-xs font-medium text-indigo-950">
                              Suggested
                            </span>
                          ) : null}
                          <span className="rounded-full border border-slate-300 bg-white px-2 py-0.5 text-xs text-slate-700">
                            {tpl.isSystem ? '★ System' : '◆ Organization'}
                          </span>
                        </div>
                        {tpl.description ? (
                          <p className="mt-1 text-xs text-slate-600">{tpl.description}</p>
                        ) : null}
                      </div>
                    </label>

                    <div className="flex flex-wrap items-center gap-2">
                      {tpl.versions.length > 1 ? (
                        <div>
                          <label htmlFor={`tpl-ver-${tpl.id}`} className="sr-only">
                            Version for {tpl.name}
                          </label>
                          <select
                            id={`tpl-ver-${tpl.id}`}
                            value={chosenVersionId}
                            onChange={(event) =>
                              setVersionIdByTemplateId((prev) => ({
                                ...prev,
                                [tpl.id]: event.target.value,
                              }))
                            }
                            className="rounded-lg border border-slate-300 bg-white px-2.5 py-1 text-xs text-slate-900"
                          >
                            {tpl.versions.map((ver) => (
                              <option key={ver.id} value={ver.id}>
                                v{ver.version}
                              </option>
                            ))}
                          </select>
                        </div>
                      ) : (
                        <span className="text-xs font-medium text-slate-600">
                          v{tpl.latestVersion}
                        </span>
                      )}

                      {isSelected && selectedTemplateIds.length > 1 ? (
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            disabled={selectedIdx === 0}
                            aria-label={`Move template ${tpl.name} up`}
                            onClick={() => handleMoveSelectedTemplate(selectedIdx, 'up')}
                            className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs text-slate-700 disabled:opacity-40"
                          >
                            ↑
                          </button>
                          <button
                            type="button"
                            disabled={selectedIdx === selectedTemplateIds.length - 1}
                            aria-label={`Move template ${tpl.name} down`}
                            onClick={() => handleMoveSelectedTemplate(selectedIdx, 'down')}
                            className="rounded border border-slate-300 bg-white px-2 py-0.5 text-xs text-slate-700 disabled:opacity-40"
                          >
                            ↓
                          </button>
                        </div>
                      ) : null}
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          <div className="flex items-center justify-between border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={() => goToStep(3)}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={() => goToStep(5)}
              className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Next: Scope &amp; authorization →
            </button>
          </div>
        </section>
      ) : null}

      {/* STEP 5: SCOPE & AUTHORIZATION */}
      {currentStep === 5 ? (
        <section
          aria-label="Step 5: Scope and authorization"
          data-testid="wizard-step-5"
          className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div>
            <h2 className="text-lg font-semibold text-slate-900">
              Engagement scope &amp; authorization
            </h2>
            <p className="mt-1 text-sm text-slate-600">
              Define authorized scope boundaries and testing dates. Audits without authorization
              stay in DRAFT and cannot start or publish.
            </p>
          </div>

          <div>
            <label
              htmlFor="wizard-audit-title"
              className="block text-sm font-medium text-slate-800"
            >
              Audit title (optional — defaults to profile title)
            </label>
            <input
              id="wizard-audit-title"
              type="text"
              value={customTitle}
              onChange={(event) => setCustomTitle(event.target.value)}
              placeholder={
                previewResult.ok
                  ? previewResult.preview.defaultTitle
                  : contextualProfile.reportTitle
              }
              className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            />
          </div>

          <div className="grid gap-4 sm:grid-cols-2">
            <div className="sm:col-span-2">
              <label htmlFor="wizard-in-scope" className="block text-sm font-medium text-slate-800">
                In-scope items (one per line) *
              </label>
              <textarea
                id="wizard-in-scope"
                rows={3}
                value={effectiveInScopeText}
                onChange={(event) => {
                  setInScopeTouched(true);
                  setInScopeText(event.target.value);
                }}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div className="sm:col-span-2">
              <label
                htmlFor="wizard-out-of-scope"
                className="block text-sm font-medium text-slate-800"
              >
                Out-of-scope exclusions (one per line, optional)
              </label>
              <textarea
                id="wizard-out-of-scope"
                rows={2}
                value={outOfScopeText}
                onChange={(event) => setOutOfScopeText(event.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 font-mono text-xs text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="wizard-window-start"
                className="block text-sm font-medium text-slate-800"
              >
                Testing window start (optional)
              </label>
              <input
                id="wizard-window-start"
                type="date"
                value={windowStart}
                onChange={(event) => setWindowStart(event.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>

            <div>
              <label
                htmlFor="wizard-window-end"
                className="block text-sm font-medium text-slate-800"
              >
                Testing window end (optional)
              </label>
              <input
                id="wizard-window-end"
                type="date"
                value={windowEnd}
                onChange={(event) => setWindowEnd(event.target.value)}
                className="mt-1.5 block w-full rounded-lg border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
              />
            </div>
          </div>

          <div className="space-y-4 rounded-xl border border-slate-200 bg-slate-50 p-4">
            <label className="flex cursor-pointer items-center gap-2.5 text-sm font-semibold text-slate-900">
              <input
                type="checkbox"
                checked={recordAuthorizationNow}
                onChange={(event) => setRecordAuthorizationNow(event.target.checked)}
              />
              <span>Record engagement authorization now</span>
            </label>

            {recordAuthorizationNow ? (
              <div className="grid gap-3 sm:grid-cols-3">
                <div>
                  <label
                    htmlFor="wizard-auth-name"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Authorizer name *
                  </label>
                  <input
                    id="wizard-auth-name"
                    type="text"
                    value={authorizerName}
                    onChange={(event) => setAuthorizerName(event.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
                <div>
                  <label
                    htmlFor="wizard-auth-role"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Authorizer role *
                  </label>
                  <input
                    id="wizard-auth-role"
                    type="text"
                    value={authorizerRole}
                    onChange={(event) => setAuthorizerRole(event.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
                <div>
                  <label
                    htmlFor="wizard-auth-date"
                    className="block text-xs font-medium text-slate-700"
                  >
                    Authorization date *
                  </label>
                  <input
                    id="wizard-auth-date"
                    type="date"
                    value={authorizationDate}
                    onChange={(event) => setAuthorizationDate(event.target.value)}
                    className="mt-1 block w-full rounded-lg border border-slate-300 bg-white px-3 py-1.5 text-sm text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
                  />
                </div>
                <p className="text-xs text-slate-600 sm:col-span-3">
                  Signed authorization document file upload can be attached from the audit workspace
                  via Evidence.
                </p>
              </div>
            ) : (
              <p
                data-testid="deferred-authorization-warning"
                className="rounded-lg border border-amber-300 bg-amber-50 px-3 py-2 text-xs text-amber-950"
              >
                <span aria-hidden="true">⚠ </span>
                Authorization will be added later. This audit will be created in DRAFT, and moving
                to IN_PROGRESS or publishing the report will remain blocked until authorization is
                recorded.
              </p>
            )}
          </div>

          <div className="flex items-center justify-between border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={() => goToStep(4)}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Back
            </button>
            <button
              type="button"
              onClick={() => goToStep(6)}
              className="rounded-lg bg-brand px-4 py-2 text-sm font-semibold text-white hover:bg-brand-hover focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Next: Review summary →
            </button>
          </div>
        </section>
      ) : null}

      {/* STEP 6: REVIEW SUMMARY & CREATE */}
      {currentStep === 6 ? (
        <section
          aria-label="Step 6: Summary and create"
          data-testid="wizard-step-6"
          className="space-y-6 rounded-xl border border-slate-200 bg-white p-6 shadow-xs"
        >
          <div>
            <h2 className="text-lg font-semibold text-slate-900">Review &amp; create audit</h2>
            <p className="mt-1 text-sm text-slate-600">
              Confirm checklist item counts per template and area before snapshotting the audit
              checklist.
            </p>
          </div>

          {previewResult.ok ? (
            <>
              <div className="grid gap-4 rounded-xl border border-slate-200 bg-slate-50 p-4 text-sm sm:grid-cols-2">
                <div>
                  <p className="text-xs font-medium text-slate-500">Title</p>
                  <p className="mt-0.5 font-semibold text-slate-900">
                    {previewResult.preview.resolvedTitle}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Auditee &amp; targets</p>
                  <p className="mt-0.5 font-semibold text-slate-900">
                    {effectiveAuditee?.name ?? 'None selected'} ({selectedTargets.length}{' '}
                    {selectedTargets.length === 1 ? 'target' : 'targets'})
                  </p>
                  {selectedTargets.length > 0 ? (
                    <p
                      data-testid="wizard-summary-targets"
                      className="mt-0.5 text-xs text-slate-700"
                    >
                      {selectedTargets.map((t) => `${t.name} (${t.type})`).join(', ')}
                    </p>
                  ) : null}
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Audit type</p>
                  <p className="mt-0.5 text-slate-800">
                    {party} · {objectives.map((o) => AUDIT_OBJECTIVE_LABELS[o]).join(', ')}
                  </p>
                </div>
                <div>
                  <p className="text-xs font-medium text-slate-500">Generated checklist items</p>
                  <p
                    data-testid="wizard-total-item-count"
                    className="mt-0.5 text-lg font-semibold text-slate-900"
                  >
                    {previewResult.preview.totalItems} applicable items
                  </p>
                </div>
              </div>

              <div data-testid="wizard-summary-templates" className="space-y-4">
                {previewResult.preview.templateSummaries.map((tplSummary) => (
                  <div
                    key={tplSummary.templateKey}
                    data-testid={`summary-template-${tplSummary.templateKey}`}
                    className="rounded-xl border border-slate-200 bg-white p-4"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 pb-2.5">
                      <div className="flex items-center gap-2">
                        <h3 className="text-sm font-semibold text-slate-900">
                          {tplSummary.templateName}
                        </h3>
                        <code className="rounded bg-slate-100 px-1.5 py-0.5 font-mono text-xs text-slate-700">
                          {tplSummary.templateKey} v{tplSummary.version}
                        </code>
                      </div>
                      <span className="text-xs font-semibold text-slate-800">
                        {tplSummary.applicableItemCount} applicable items
                      </span>
                    </div>

                    <ul className="mt-3 divide-y divide-slate-100 text-xs">
                      {tplSummary.areas.map((area) => {
                        const areaFailed = (failedItemsByAreaKey.get(area.areaKey) ?? []).filter(
                          (fi) =>
                            fi.templateKey === null || fi.templateKey === tplSummary.templateKey,
                        );
                        return (
                          <li
                            key={area.areaKey}
                            data-testid={`summary-area-${area.areaKey}`}
                            className={
                              areaFailed.length > 0
                                ? 'my-1 space-y-1.5 rounded-lg border border-amber-300 bg-amber-50 px-3 py-2'
                                : 'flex items-center justify-between py-1.5'
                            }
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <span className="text-slate-800">
                                <strong>
                                  Area {area.number} ({area.areaKey}):
                                </strong>{' '}
                                {area.title}
                              </span>
                              <div className="flex flex-wrap items-center gap-2">
                                {areaFailed.length > 0 ? (
                                  <span
                                    data-testid={`summary-area-failed-badge-${area.areaKey}`}
                                    className="inline-flex items-center gap-1 rounded-full border border-rose-300 bg-rose-50 px-2 py-0.5 text-[11px] font-semibold text-rose-950"
                                  >
                                    <span aria-hidden="true">❌</span>
                                    <span>{areaFailed.length} failed in prior audit</span>
                                  </span>
                                ) : null}
                                {area.hasApplicableItems ? (
                                  <span className="font-semibold text-slate-900">
                                    {area.itemCount} {area.itemCount === 1 ? 'item' : 'items'}
                                  </span>
                                ) : (
                                  <span className="italic text-slate-500">
                                    {area.emptyStateLabel}
                                  </span>
                                )}
                              </div>
                            </div>

                            {areaFailed.length > 0 ? (
                              <ul className="space-y-1 pl-2">
                                {areaFailed.map((fi) => (
                                  <li
                                    key={fi.itemKey}
                                    data-testid={`summary-failed-item-${fi.itemKey}`}
                                    className="text-[11px] font-medium text-rose-950"
                                  >
                                    <span aria-hidden="true">❌ </span>
                                    <code className="font-mono font-bold">{fi.itemKey}</code>:{' '}
                                    {fi.title}
                                  </li>
                                ))}
                              </ul>
                            ) : null}
                          </li>
                        );
                      })}
                    </ul>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <div
              role="alert"
              className="rounded-lg border border-rose-300 bg-rose-50 px-4 py-3 text-sm text-rose-950"
            >
              {previewResult.error}
            </div>
          )}

          <div className="flex items-center justify-between border-t border-slate-200 pt-4">
            <button
              type="button"
              onClick={() => goToStep(5)}
              className="rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              ← Back
            </button>
            <button
              type="button"
              disabled={submitting || !previewResult.ok || Boolean(followUpSummary?.createdAudit)}
              onClick={handleCreateAudit}
              className="inline-flex items-center justify-center rounded-lg bg-brand px-5 py-2.5 text-sm font-semibold text-white hover:bg-brand-hover disabled:opacity-60 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              {submitting ? 'Creating audit…' : 'Create audit'}
            </button>
          </div>
        </section>
      ) : null}
    </div>
  );
}
