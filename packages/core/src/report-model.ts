import { z } from 'zod';

import {
  buildChecklistSections,
  progress,
  type ChecklistProgress,
  type NO_APPLICABLE_ITEMS_LABEL,
  type ProgressSummary,
} from './checklist.js';
import { cvss4Severity, type Cvss4Severity } from './cvss.js';
import {
  ActionStatusSchema,
  APP_NAME,
  AuditObjectiveSchema,
  AuditObjectiveValues,
  AuditOpinionSchema,
  AuditPartySchema,
  CapDecision,
  CapDecisionSchema,
  ControlStatus,
  ControlStatusSchema,
  EventTriggerSchema,
  EvidenceRequestStatus,
  EvidenceRequestStatusSchema,
  FindingClassificationSchema,
  FindingStatus,
  FindingStatusSchema,
  HttpMethodSchema,
  ItemResult,
  ItemResultSchema,
  RetestOutcomeSchema,
  RiskStatusSchema,
  RiskTreatmentSchema,
  ScheduledAuditKindSchema,
  SeCampaignTypeSchema,
  SummaryPosition,
  TargetTypeSchema,
  type ActionStatus,
  type AuditObjective,
  type AuditOpinion,
  type AuditParty,
  type CapDecision as CapDecisionType,
  type ControlStatus as ControlStatusType,
  type DeadlineStatus,
  type EventTrigger,
  type EvidenceRequestStatus as EvidenceRequestStatusType,
  type FindingClassification,
  type FindingScheme,
  type FindingStatus as FindingStatusType,
  type HttpMethod,
  type ItemResult as ItemResultType,
  type ReportSectionKey,
  type RetestOutcome as RetestOutcomeType,
  type RiskLevel as RiskLevelType,
  type RiskStatus,
  type RiskTreatment,
  type ScanDay,
  type ScanKind,
  type ScheduledAuditKind,
  type SeCampaignType,
  type SummaryPosition as SummaryPositionType,
  type TargetType,
} from './enums.js';
import {
  aboveAppetite,
  buildRiskMatrices,
  campaignRates,
  coverage,
  deadlineStatus,
  riskEntryLevels,
  type ControlCoverageSummary,
  type SeCampaignMetrics,
  type SeCampaignRates,
} from './modules.js';
import { redactHttpProof } from './pentest.js';
import {
  formatReportTitle,
  REPORT_SECTION_ORDER,
  type ProfileResolutionContext,
  type ResolvedProfile,
} from './profile.js';
import {
  buildRiskMatrix,
  isOpenFindingStatus,
  riskLevel,
  riskScore,
  type RiskMatrix,
} from './risk.js';
import { AutomatedScanningSchema, orderScanDays, orderScanKinds } from './scan.js';
import { MAX_LONG_TEXT_LENGTH, type TemplateContent } from './schemas.js';

export const REPORT_TITLE_ICON = '🔒' as const;

export const SE_RATES_FOOTNOTE =
  'Open, click, submit, and report rates use delivered messages as the denominator; delivery rate uses sent messages. Only aggregate counts are reported.' as const;

export type ChecklistItemIcon = '✅' | '❌' | '⚠️' | '➖' | '⬜';

export const ITEM_RESULT_ICONS: Readonly<Record<ItemResultType, ChecklistItemIcon>> = Object.freeze(
  {
    PASS: '✅',
    FAIL: '❌',
    PARTIAL: '⚠️',
    NA: '➖',
    NOT_STARTED: '⬜',
    NEEDS_REVIEW: '⬜',
  },
);

/** Maps an `ItemResult` to its SPEC FR-61 report checkbox icon (`✅ ❌ ⚠️ ➖ ⬜`). */
export function itemResultIcon(result: ItemResultType): ChecklistItemIcon {
  const parsed = ItemResultSchema.safeParse(result);
  if (!parsed.success) {
    throw new RangeError(`Invalid checklist item result: ${String(result)}`);
  }
  return ITEM_RESULT_ICONS[parsed.data];
}

// ---- Input types ----

export interface ReportOrgInput {
  readonly id?: string | null;
  readonly name: string;
}

export interface ReportAuditeeInput {
  readonly id?: string | null;
  readonly name: string;
  readonly isSelf?: boolean;
}

export interface ReportTargetInput {
  readonly id?: string | null;
  readonly name: string;
  readonly type: TargetType;
  readonly environment?: string | null;
}

export interface ReportAuditInput {
  readonly id: string;
  readonly title?: string | null;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly auditee: ReportAuditeeInput;
  readonly targets: readonly ReportTargetInput[];
  readonly templates: readonly TemplateContent[];
  readonly scope?: {
    readonly inScope?: readonly string[];
    readonly outOfScope?: readonly string[];
    readonly windowStart?: Date | string | null;
    readonly windowEnd?: Date | string | null;
  } | null;
  readonly authorization?: {
    readonly name: string;
    readonly role: string;
    readonly date: Date | string;
    readonly documentEvidenceId?: string | null;
  } | null;
  readonly opinion?: {
    readonly value: AuditOpinion;
    readonly statement: string;
    readonly decidedByName?: string | null;
    readonly decidedById?: string | null;
    readonly decidedAt?: Date | string | null;
  } | null;
  readonly methodology?: string | null;
  /** Reviewed narrative paragraph for the Audit Summary (FR-82). */
  readonly summaryOverview?: string | null;
  readonly toolsUsed?: readonly string[];
  readonly leadName?: string | null;
  readonly auditorNames?: readonly string[];
  readonly publishedAt?: Date | string | null;
}

export interface ReportAuditItemInput {
  readonly id?: string | null;
  readonly templateKey?: string | null;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly title: string;
  readonly isCustom?: boolean;
  readonly result: ItemResultType;
  readonly notes?: string | null;
  readonly sortOrder?: number;
}

export interface ReportFindingLocationInput {
  readonly url: string;
  readonly method?: HttpMethod | null;
  readonly parameter?: string | null;
}

export interface ReportFindingLocationRow {
  readonly url: string;
  readonly method: HttpMethod | null;
  readonly parameter: string | null;
}

export interface ReportFindingInput {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly affectedAsset?: string | null;
  readonly affectedLocations?: readonly ReportFindingLocationInput[];
  readonly areaKey: string;
  readonly linkedItemIds?: readonly string[];
  readonly linkedItemKeys?: readonly string[];
  readonly likelihood: number;
  readonly impact: number;
  readonly cvssVector?: string | null;
  readonly cvssScore?: number | null;
  readonly cweId?: string | null;
  readonly classification?: FindingClassification | null;
  readonly stepsToReproduce?: string | null;
  readonly proofRequest?: string | null;
  readonly proofResponse?: string | null;
  readonly remediation?: string | null;
  readonly references?: readonly string[];
  readonly status: FindingStatusType;
  readonly manuallyVerified?: boolean;
  readonly internalOnly?: boolean;
}

export interface ReportActionInput {
  readonly id?: string | null;
  readonly title: string;
  readonly description?: string | null;
  readonly linkedFindingIds?: readonly string[];
  readonly ownerName?: string | null;
  readonly ownerUserId?: string | null;
  readonly ownerExternal?: {
    readonly name: string;
    readonly email?: string | null;
  } | null;
  readonly dueDate: Date | string;
  readonly resources?: string | null;
  readonly status: ActionStatus;
}

export interface ReportFollowUpInput {
  readonly kind: ScheduledAuditKind;
  readonly dueDate: Date | string;
  readonly targetId?: string | null;
  readonly targetIds?: readonly string[];
  readonly targetNames?: readonly string[];
}

export interface ReportEvidenceInput {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly auditItemId?: string | null;
  readonly findingId?: string | null;
  readonly internalOnly?: boolean;
  readonly createdAt?: Date | string | null;
}

export interface ReportComplianceControlInput {
  readonly controlId: string;
  readonly title: string;
  readonly derivedStatus: ControlStatusType;
  readonly overrideStatus?: ControlStatusType | null;
  readonly overrideJustification?: string | null;
  readonly mappedItemKeys?: readonly string[];
}

export interface ReportComplianceFrameworkInput {
  readonly key: string;
  readonly name: string;
  readonly controls: readonly ReportComplianceControlInput[];
}

export interface ReportEvidenceRequestInput {
  readonly id?: string | null;
  readonly title: string;
  readonly controlRefs?: readonly string[];
  readonly requestedFromName?: string | null;
  readonly dueDate?: Date | string | null;
  readonly status: EvidenceRequestStatusType;
}

export interface ReportCapInput {
  readonly findingId: string;
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: Date | string;
  readonly comment?: string | null;
  readonly decision?: CapDecisionType;
  readonly decisionComment?: string | null;
}

export interface ReportContractRequirementStatusInput {
  readonly requirement: string;
  readonly status: 'MET' | 'PARTIALLY_MET' | 'NOT_MET' | 'NOT_ASSESSED';
  readonly note?: string | null;
}

export interface ReportAttackStepInput {
  readonly order: number;
  readonly at?: Date | string | null;
  readonly description: string;
  readonly findingIds?: readonly string[];
  readonly evidenceIds?: readonly string[];
}

export interface ReportSeCampaignInput {
  readonly type: SeCampaignType;
  readonly startAt?: Date | string | null;
  readonly endAt?: Date | string | null;
  readonly populationSize: number;
  readonly metrics: SeCampaignMetrics;
  readonly notes?: string | null;
}

export interface ReportAssetInput {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly owner?: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}

export interface ReportRiskEntryInput {
  readonly id?: string | null;
  readonly code: string;
  readonly title: string;
  readonly assetIds?: readonly string[];
  readonly threat: string;
  readonly vulnerability: string;
  readonly existingControls?: string | null;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly treatment?: RiskTreatment | null;
  readonly treatmentDetails?: string | null;
  readonly ownerName?: string | null;
  readonly dueDate?: Date | string | null;
  readonly acceptedByName?: string | null;
  readonly acceptedByExternal?: string | null;
  readonly acceptedAt?: Date | string | null;
  readonly status: RiskStatus;
  readonly findingIds?: readonly string[];
}

export interface ReportTimelineEntryInput {
  readonly at: Date | string;
  readonly description: string;
  readonly source?: string | null;
  readonly evidenceIds?: readonly string[];
}

export interface ReportRetestItemInput {
  readonly code: string;
  readonly title: string;
  readonly likelihood: number;
  readonly impact: number;
  readonly outcome: RetestOutcomeType;
  readonly notes?: string | null;
  readonly testedAt?: Date | string | null;
  readonly sourceAuditTitle?: string | null;
}

export interface ReportModuleDataInput {
  readonly referenceNow?: Date | string;
  readonly evidence?: readonly ReportEvidenceInput[];
  readonly retestItems?: readonly ReportRetestItemInput[];
  readonly compliance?: {
    readonly frameworks?: readonly ReportComplianceFrameworkInput[];
    readonly evidenceRequests?: readonly ReportEvidenceRequestInput[];
  };
  readonly secondParty?: {
    readonly requirementResults?: readonly ReportContractRequirementStatusInput[];
    readonly correctiveActionPlans?: readonly ReportCapInput[];
  };
  readonly pentest?: {
    readonly attackSteps?: readonly ReportAttackStepInput[];
    readonly seCampaigns?: readonly ReportSeCampaignInput[];
  };
  readonly riskAssessment?: {
    readonly assets?: readonly ReportAssetInput[];
    readonly riskEntries?: readonly ReportRiskEntryInput[];
  };
  readonly eventDriven?: {
    readonly description?: string | null;
    readonly timeline?: readonly ReportTimelineEntryInput[];
  };
  readonly vulnerability?: {
    readonly scanCoverageNotes?: string | null;
  };
}

// ---- Output JSON types (snapshotted in `ReportSnapshot.data`) ----

export interface ReportCoverBlock {
  readonly organizationName: string;
  readonly auditId: string;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly primaryObjective: AuditObjective;
  readonly findingScheme: FindingScheme;
  readonly reportAudience: string;
  readonly auditee: {
    readonly id: string | null;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly targets: readonly {
    readonly id: string | null;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string | null;
  }[];
  readonly leadAuditor: string | null;
  readonly auditors: readonly string[];
  readonly assessor: {
    readonly firm: string;
    readonly accreditation: string | null;
    readonly engagementType: string | null;
  } | null;
  readonly periodUnderReview: {
    readonly start: string;
    readonly end: string;
  } | null;
  readonly contractReference: string | null;
  readonly publishedAt: string | null;
}

export interface ReportChecklistItemLine {
  readonly itemKey: string;
  readonly title: string;
  readonly result: ItemResultType;
  readonly icon: ChecklistItemIcon;
  readonly note: string | null;
  readonly isCustom: boolean;
}

export interface ReportChecklistArea {
  readonly areaKey: string;
  readonly number: number;
  readonly title: string;
  readonly objective: string;
  readonly hasApplicableItems: boolean;
  readonly emptyStateLabel: typeof NO_APPLICABLE_ITEMS_LABEL | null;
  readonly progress: ProgressSummary | null;
  readonly items: readonly ReportChecklistItemLine[];
  /** Number of `NOT_STARTED` checks omitted in a penetration re-test (`FR-114`). */
  readonly notRepeatedCount?: number;
}

export interface ReportChecklistTemplate {
  readonly templateKey: string;
  readonly templateName: string;
  readonly version: number;
  readonly progress: ProgressSummary;
  readonly areas: readonly ReportChecklistArea[];
}

export interface ReportChecklistsBlock {
  readonly overallProgress: ProgressSummary;
  readonly templates: readonly ReportChecklistTemplate[];
  readonly customItems: readonly ReportChecklistItemLine[];
}

export interface ReportFindingRow {
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly areaKey: string;
  readonly affectedAsset: string | null;
  readonly likelihood: number;
  readonly impact: number;
  readonly riskScore: number;
  readonly riskLevel: RiskLevelType;
  readonly cvssVector: string | null;
  readonly cvssScore: number | null;
  readonly classification: FindingClassification | null;
  readonly remediation: string | null;
  readonly references: readonly string[];
  readonly status: FindingStatusType;
  readonly manuallyVerified: boolean;
  readonly linkedItemKeys: readonly string[];
}

export interface ReportSummaryBlock {
  /** Reviewed narrative paragraph (FR-82); null when the audit has none. */
  readonly overview: string | null;
  readonly totalFindings: number;
  readonly openFindings: number;
  readonly countsByRiskLevel: Readonly<Record<RiskLevelType, number>>;
  readonly openCountsByRiskLevel: Readonly<Record<RiskLevelType, number>>;
  readonly topFindings: readonly ReportFindingRow[];
  readonly keyRecommendations: readonly string[];
  /**
   * Optional finding codes corresponding 1:1 with `keyRecommendations` (`Task 10.5b`).
   * Each entry lists all reportable findings sharing that remediation text in `sortedFindings` order.
   */
  readonly keyRecommendationFindingCodes?: readonly (readonly string[])[];
  readonly riskMatrix: RiskMatrix;
  readonly findings: readonly ReportFindingRow[];
}

export interface ReportActionRow {
  readonly title: string;
  readonly description: string | null;
  readonly dueDate: string;
  readonly owner: string | null;
  readonly resources: string | null;
  readonly status: ActionStatus;
  readonly linkedFindingCodes: readonly string[];
}

export interface ReportFollowUpRow {
  readonly kind: ScheduledAuditKind;
  readonly dueDate: string;
  readonly targetIds: readonly string[];
  readonly targetNames?: readonly string[];
}

export interface ReportNextStepsBlock {
  readonly actions: readonly ReportActionRow[];
  readonly followUps: readonly ReportFollowUpRow[];
}

export interface ReportEvidenceIndexRow {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly linkedItemKey: string | null;
  readonly linkedFindingCode: string | null;
  readonly uploadedAt: string | null;
}

export interface ReportAppendixBlock {
  readonly scope: {
    readonly inScope: readonly string[];
    readonly outOfScope: readonly string[];
    readonly windowStart: string | null;
    readonly windowEnd: string | null;
  };
  readonly authorization: {
    readonly name: string;
    readonly role: string;
    readonly date: string;
    readonly hasSignedDocument: boolean;
    readonly documentEvidenceId: string | null;
  } | null;
  readonly methodology: string | null;
  readonly toolsUsed: readonly string[];
  readonly templatesUsed: readonly {
    readonly key: string;
    readonly name: string;
    readonly version: number;
  }[];
  readonly evidenceIndex: readonly ReportEvidenceIndexRow[];
}

// ---- All 18 profile `ReportSection` variants (discriminated by `key`) ----

export interface AssessorStatementReportSection {
  readonly key: 'assessor_statement';
  readonly assessorFirm: string | null;
  readonly accreditation: string | null;
  readonly engagementType: string | null;
  readonly independenceDeclaration: string | null;
  readonly samplingMethod: string | null;
  readonly periodUnderReview: { readonly start: string; readonly end: string } | null;
}

export interface OpinionReportSection {
  readonly key: 'opinion';
  readonly opinion: {
    readonly value: AuditOpinion;
    readonly statement: string;
    readonly decidedBy: string | null;
    readonly decidedAt: string | null;
  } | null;
  readonly classificationCounts: Readonly<Record<FindingClassification, number>>;
}

export interface TriggerSummaryReportSection {
  readonly key: 'trigger_summary';
  readonly trigger: EventTrigger | null;
  readonly triggerDate: string | null;
  readonly deadline: string | null;
  readonly deadlineStatus: DeadlineStatus | null;
  readonly triggerReference: string | null;
  readonly description: string | null;
}

export interface TimelineReportSection {
  readonly key: 'timeline';
  readonly entries: readonly {
    readonly at: string;
    readonly description: string;
    readonly source: string | null;
    readonly evidenceIds: readonly string[];
  }[];
}

export interface RootCauseAndLessonsReportSection {
  readonly key: 'root_cause_and_lessons';
  readonly rootCause: string | null;
  readonly lessonsLearned: string | null;
}

export interface ContractRequirementsReportSection {
  readonly key: 'contract_requirements';
  readonly contractReference: string | null;
  readonly dataShared: readonly string[];
  readonly contractualRequirements: readonly {
    readonly requirement: string;
    readonly status: 'MET' | 'PARTIALLY_MET' | 'NOT_MET' | 'NOT_ASSESSED';
    readonly note: string | null;
  }[];
}

export interface ControlConformityReportSection {
  readonly key: 'control_conformity';
  readonly frameworks: readonly {
    readonly frameworkKey: string;
    readonly frameworkName: string;
    readonly controls: readonly {
      readonly controlId: string;
      readonly title: string;
      readonly derivedStatus: ControlStatusType;
      readonly overrideStatus: ControlStatusType | null;
      readonly effectiveStatus: ControlStatusType;
      readonly overrideJustification: string | null;
      readonly mappedItemKeys: readonly string[];
    }[];
  }[];
}

export interface FrameworkCoverageReportSection {
  readonly key: 'framework_coverage';
  readonly frameworks: readonly {
    readonly frameworkKey: string;
    readonly frameworkName: string;
    readonly coverage: ControlCoverageSummary;
  }[];
}

export interface InternalReadinessReportSection {
  readonly key: 'internal_readiness';
  readonly purpose: string | null;
  readonly independenceNote: string | null;
  readonly upcomingExternalAudit: string | null;
  readonly isReadinessAudit: boolean;
  readonly nonConformingControls: readonly {
    readonly frameworkKey: string;
    readonly controlId: string;
    readonly title: string;
    readonly effectiveStatus: ControlStatusType;
  }[];
}

export interface ReportAssetRow {
  readonly id: string;
  readonly name: string;
  readonly type: string;
  readonly owner: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}

export interface ReportRiskRegisterRow {
  readonly code: string;
  readonly title: string;
  readonly assetNames: readonly string[];
  readonly threat: string;
  readonly vulnerability: string;
  readonly existingControls: string | null;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly inherentScore: number;
  readonly inherentLevel: RiskLevelType;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly residualScore: number;
  readonly residualLevel: RiskLevelType;
  readonly aboveAppetite: boolean;
  readonly treatment: RiskTreatment | null;
  readonly ownerName: string | null;
  readonly dueDate: string | null;
  readonly status: RiskStatus;
  readonly linkedFindingCodes: readonly string[];
}

export interface RiskRegisterReportSection {
  readonly key: 'risk_register';
  readonly methodology: string | null;
  readonly riskAppetite: number | null;
  readonly assets: readonly ReportAssetRow[];
  readonly entries: readonly ReportRiskRegisterRow[];
}

export interface InherentVsResidualMatrixReportSection {
  readonly key: 'inherent_vs_residual_matrix';
  readonly inherent: RiskMatrix;
  readonly residual: RiskMatrix;
}

export interface TreatmentPlanReportSection {
  readonly key: 'treatment_plan';
  readonly riskAppetite: number | null;
  readonly entries: readonly {
    readonly code: string;
    readonly title: string;
    readonly residualScore: number;
    readonly residualLevel: RiskLevelType;
    readonly aboveAppetite: boolean;
    readonly treatment: RiskTreatment | null;
    readonly treatmentDetails: string | null;
    readonly ownerName: string | null;
    readonly dueDate: string | null;
    readonly acceptedBy: string | null;
    readonly acceptedAt: string | null;
    readonly status: RiskStatus;
  }[];
}

export interface ReportRetestResultRow {
  readonly code: string;
  readonly title: string;
  readonly originalLikelihood: number;
  readonly originalImpact: number;
  readonly originalRiskScore: number;
  readonly originalRiskLevel: RiskLevelType;
  readonly outcome: RetestOutcomeType;
  readonly notes: string | null;
  readonly testedAt: string | null;
}

export interface RetestResultsReportSection {
  readonly key: 'retest_results';
  readonly sourceAuditTitle: string | null;
  readonly totals: {
    readonly total: number;
    readonly FIXED: number;
    readonly PARTIALLY_FIXED: number;
    readonly NOT_FIXED: number;
    readonly NOT_TESTED: number;
    readonly PENDING: number;
  };
  readonly items: readonly ReportRetestResultRow[];
}

export interface ReportAutomatedScanningHours {
  readonly timeZone: string;
  readonly days: readonly ScanDay[];
  readonly from: string;
  readonly to: string;
}

export interface ReportAutomatedScanning {
  readonly kinds: readonly ScanKind[];
  readonly maxRequestsPerSecond: number;
  readonly hours: ReportAutomatedScanningHours | null;
}

/**
 * Scope, testing dates, approach, rules of engagement, and signer sign-off (`FR-114`, `FR-120`).
 * Security & privacy rule: `emergencyStopContact` is intentionally excluded and never printed.
 */
export interface EngagementOverviewReportSection {
  readonly key: 'engagement_overview';
  readonly inScope: readonly string[];
  readonly outOfScope: readonly string[];
  readonly windowStart: string | null;
  readonly windowEnd: string | null;
  readonly testApproach: string | null;
  readonly allowedTechniques: readonly string[];
  readonly forbiddenTechniques: readonly string[];
  readonly testingWindows: string | null;
  readonly sourceIps: readonly string[];
  readonly dataHandling: string | null;
  readonly thirdPartyPermission: string | null;
  readonly stopConditions: string | null;
  readonly automatedScanning?: ReportAutomatedScanning | undefined;
  readonly signedBy: string | null;
  readonly signedDate: string | null;
}

export interface ReportFindingDetailRow {
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly areaKey: string;
  readonly affectedAsset: string | null;
  readonly affectedLocations: readonly ReportFindingLocationRow[];
  readonly likelihood: number;
  readonly impact: number;
  readonly riskScore: number;
  readonly riskLevel: RiskLevelType;
  readonly cvssVector: string | null;
  readonly cvssScore: number | null;
  readonly cvssSeverity: Cvss4Severity | null;
  readonly cweId: string | null;
  readonly classification: FindingClassification | null;
  readonly stepsToReproduce: string | null;
  readonly proofRequest: string | null;
  readonly proofResponse: string | null;
  readonly evidenceFileNames: readonly string[];
  readonly remediation: string | null;
  readonly references: readonly string[];
  readonly status: FindingStatusType;
  readonly manuallyVerified: boolean;
  readonly linkedItemKeys: readonly string[];
}

export interface FindingDetailsReportSection {
  readonly key: 'finding_details';
  readonly findings: readonly ReportFindingDetailRow[];
}

export interface AttackNarrativeReportSection {
  readonly key: 'attack_narrative';
  readonly testApproach: string | null;
  readonly steps: readonly {
    readonly order: number;
    readonly at: string | null;
    readonly description: string;
    readonly findingCodes: readonly string[];
    readonly evidenceIds: readonly string[];
    readonly evidenceFileNames?: readonly string[];
  }[];
}

export interface SocialEngineeringResultsReportSection {
  readonly key: 'social_engineering_results';
  readonly footnote: typeof SE_RATES_FOOTNOTE;
  readonly campaigns: readonly {
    readonly type: SeCampaignType;
    readonly startAt: string | null;
    readonly endAt: string | null;
    readonly populationSize: number;
    readonly metrics: {
      readonly sent: number;
      readonly delivered: number;
      readonly opened: number;
      readonly clicked: number;
      readonly submitted: number;
      readonly reported: number;
      readonly minutesToFirstReport: number | null;
    };
    readonly rates: SeCampaignRates;
    readonly notes: string | null;
  }[];
}

export interface AreaChecklistsReportSection {
  readonly key: 'area_checklists';
  readonly overallProgress: ProgressSummary;
  readonly templates: readonly ReportChecklistTemplate[];
  readonly customItems: readonly ReportChecklistItemLine[];
}

export interface ScanCoverageReportSection {
  readonly key: 'scan_coverage';
  readonly baselines: readonly string[];
  readonly toolsUsed: readonly string[];
  readonly notes: string | null;
}

export interface CorrectiveActionPlanReportSection {
  readonly key: 'corrective_action_plan';
  readonly deadlineDays: number | null;
  readonly plans: readonly {
    readonly findingCode: string;
    readonly findingTitle: string;
    readonly plannedAction: string;
    readonly ownerName: string;
    readonly targetDate: string;
    readonly comment: string | null;
    readonly decision: CapDecisionType;
    readonly decisionComment: string | null;
  }[];
}

export interface EvidenceRequestStatusReportSection {
  readonly key: 'evidence_request_status';
  readonly summary: {
    readonly total: number;
    readonly requested: number;
    readonly provided: number;
    readonly accepted: number;
    readonly rejected: number;
  };
  readonly requests: readonly {
    readonly title: string;
    readonly controlRefs: readonly string[];
    readonly requestedFrom: string | null;
    readonly dueDate: string | null;
    readonly status: EvidenceRequestStatusType;
  }[];
}

export type ReportSection =
  | AssessorStatementReportSection
  | OpinionReportSection
  | TriggerSummaryReportSection
  | TimelineReportSection
  | RootCauseAndLessonsReportSection
  | ContractRequirementsReportSection
  | ControlConformityReportSection
  | FrameworkCoverageReportSection
  | InternalReadinessReportSection
  | RiskRegisterReportSection
  | InherentVsResidualMatrixReportSection
  | TreatmentPlanReportSection
  | RetestResultsReportSection
  | EngagementOverviewReportSection
  | AttackNarrativeReportSection
  | FindingDetailsReportSection
  | SocialEngineeringResultsReportSection
  | AreaChecklistsReportSection
  | ScanCoverageReportSection
  | CorrectiveActionPlanReportSection
  | EvidenceRequestStatusReportSection;

export interface ReportModel {
  readonly schemaVersion: 1;
  readonly icon: typeof REPORT_TITLE_ICON;
  readonly title: string;
  readonly heading: string;
  /** Optional summary position (`FIRST` for pen-test Executive Summary; omitted/defaults to `AFTER_SECTIONS` on other profiles and older stored snapshots). */
  readonly summaryPosition?: SummaryPositionType;
  readonly cover: ReportCoverBlock;
  readonly sections: readonly ReportSection[];
  readonly checklists: ReportChecklistsBlock;
  readonly summary: ReportSummaryBlock;
  readonly nextSteps: ReportNextStepsBlock;
  readonly appendix: ReportAppendixBlock;
}

// ---- Pure helpers ----

const TOP_FINDINGS_LIMIT = 5;
const KEY_RECOMMENDATIONS_LIMIT = 5;
const MAX_ONE_LINE_NOTE_LENGTH = 500;
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);
const contractRequirementStatusSchema = z.enum(['MET', 'PARTIALLY_MET', 'NOT_MET', 'NOT_ASSESSED']);
const ciaRatingSchema = z.number().int().min(1).max(5);

function parseEnum<T>(schema: z.ZodType<T>, value: unknown, label: string): T {
  const parsed = schema.safeParse(value);
  if (!parsed.success) {
    throw new RangeError(`Invalid "${label}": ${String(value)}`);
  }
  return parsed.data;
}

function requireNonEmptyString(value: unknown, label: string): string {
  if (typeof value !== 'string') {
    throw new RangeError(`"${label}" must be a non-empty string`);
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    throw new RangeError(`"${label}" must be a non-empty string`);
  }
  return trimmed;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

function getOwnProp(record: unknown, key: string): unknown {
  if (!isPlainRecord(record)) {
    return undefined;
  }
  return Object.hasOwn(record, key) ? record[key] : undefined;
}

function getObjectiveField(
  objectiveDetails: unknown,
  objective: AuditObjective,
  fieldKey: string,
): unknown {
  if (!isPlainRecord(objectiveDetails)) {
    return undefined;
  }
  if (Object.hasOwn(objectiveDetails, objective)) {
    return getOwnProp(objectiveDetails[objective], fieldKey);
  }
  const hasNested = AuditObjectiveValues.some((objKey) => Object.hasOwn(objectiveDetails, objKey));
  if (!hasNested && Object.hasOwn(objectiveDetails, fieldKey)) {
    return objectiveDetails[fieldKey];
  }
  return undefined;
}

function cleanStringOrNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : null;
}

function cleanStringArray(value: unknown): readonly string[] {
  if (!Array.isArray(value)) {
    return Object.freeze([]);
  }
  const cleaned = value
    .filter((entry): entry is string => typeof entry === 'string')
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  return Object.freeze(cleaned);
}

function dedupeStrings(values: readonly string[]): readonly string[] {
  return Object.freeze([...new Set(values)]);
}

function serializeDateOrString(
  value: Date | string | null | undefined,
  label: string,
): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RangeError(`Invalid "${label}" date`);
    }
    return value.toISOString();
  }
  if (typeof value === 'string') {
    const trimmed = value.trim();
    if (trimmed.length === 0) {
      return null;
    }
    if (!isoDateOrDateTime.safeParse(trimmed).success || Number.isNaN(Date.parse(trimmed))) {
      throw new RangeError(`Invalid "${label}" date string`);
    }
    return trimmed;
  }
  throw new RangeError(`Invalid "${label}" date`);
}

function extractOptionalDateField(value: unknown, label: string): string | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (value instanceof Date || typeof value === 'string') {
    return serializeDateOrString(value, label);
  }
  throw new RangeError(`Invalid "${label}" date`);
}

function parseReferenceNow(value: Date | string | null | undefined): Date | null {
  if (value === undefined || value === null) {
    return null;
  }
  if (value instanceof Date) {
    if (Number.isNaN(value.getTime())) {
      throw new RangeError('Invalid referenceNow date');
    }
    return value;
  }
  if (typeof value !== 'string') {
    throw new RangeError('Invalid referenceNow date');
  }
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return null;
  }
  if (!isoDateOrDateTime.safeParse(trimmed).success) {
    throw new RangeError('Invalid referenceNow date');
  }
  const ms = Date.parse(trimmed);
  if (Number.isNaN(ms)) {
    throw new RangeError('Invalid referenceNow date');
  }
  return new Date(ms);
}

/** Collapses multi-line item notes into a single line for report checkbox rows (SPEC FR-61). */
export function toOneLineNote(notes: string | null | undefined): string | null {
  if (typeof notes !== 'string') {
    return null;
  }
  const collapsed = notes.replace(/\s+/g, ' ').trim();
  if (collapsed.length === 0) {
    return null;
  }
  if (collapsed.length <= MAX_ONE_LINE_NOTE_LENGTH) {
    return collapsed;
  }
  return `${collapsed.slice(0, MAX_ONE_LINE_NOTE_LENGTH - 1).trimEnd()}…`;
}

function stripLeadingLockIcon(title: string): string {
  return title.replace(/^🔒\s*/, '').trim();
}

function extractDateRange(raw: unknown): { readonly start: string; readonly end: string } | null {
  if (raw === undefined || raw === null) {
    return null;
  }
  if (!isPlainRecord(raw)) {
    throw new RangeError('Invalid "periodUnderReview" date range');
  }
  const start = extractOptionalDateField(getOwnProp(raw, 'start'), 'periodUnderReview.start');
  const end = extractOptionalDateField(getOwnProp(raw, 'end'), 'periodUnderReview.end');
  if (!start || !end) {
    return null;
  }
  if (Date.parse(end) < Date.parse(start)) {
    throw new RangeError('periodUnderReview.end must not be earlier than start');
  }
  return Object.freeze({ start, end });
}

const sectionOrderRank = new Map<ReportSectionKey, number>(
  REPORT_SECTION_ORDER.map((key, idx) => [key, idx] as const),
);

function canonicalizeReportSectionKeys(
  keys: readonly ReportSectionKey[],
): readonly ReportSectionKey[] {
  const unique = [...new Set(keys)];
  unique.sort((a, b) => {
    const rankA = sectionOrderRank.get(a) ?? Number.MAX_SAFE_INTEGER;
    const rankB = sectionOrderRank.get(b) ?? Number.MAX_SAFE_INTEGER;
    return rankA - rankB;
  });
  return Object.freeze(unique);
}

function toChecklistItemLine(item: ReportAuditItemInput): ReportChecklistItemLine {
  return Object.freeze({
    itemKey: item.itemKey.trim(),
    title: item.title.trim(),
    result: item.result,
    icon: itemResultIcon(item.result),
    note: toOneLineNote(item.notes),
    isCustom: item.isCustom === true,
  });
}

function cleanHttpProofOrNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const normalized = value.replace(/\r\n/g, '\n');
  if (normalized.trim().length === 0) {
    return null;
  }
  const redacted = redactHttpProof(normalized).replace(/\s+$/, '');
  return redacted.trim().length > 0 ? redacted : null;
}

function cleanMultilineTextOrNull(value: unknown): string | null {
  if (typeof value !== 'string') {
    return null;
  }
  const normalized = value.replace(/\r\n/g, '\n').trim();
  return normalized.length > 0 ? normalized : null;
}

function buildChecklistsBlock(
  templates: readonly TemplateContent[],
  items: readonly ReportAuditItemInput[],
  collapseNotStartedForRetest = false,
): {
  readonly block: ReportChecklistsBlock;
  readonly progressResult: ChecklistProgress;
} {
  const progressResult = progress(items);
  const grouped = buildChecklistSections(templates, items);

  const reportTemplates: ReportChecklistTemplate[] = grouped.templates.map((tplSection) => {
    const tplProgress =
      (Object.hasOwn(progressResult.byTemplate, tplSection.templateKey)
        ? progressResult.byTemplate[tplSection.templateKey]
        : undefined) ?? Object.freeze({ completed: 0, total: 0, percent: 0 });

    const tplAreaProgressMap = Object.hasOwn(progressResult.byTemplateArea, tplSection.templateKey)
      ? progressResult.byTemplateArea[tplSection.templateKey]
      : undefined;

    const areas: ReportChecklistArea[] = tplSection.areas.map((areaSection) => {
      const areaProgress =
        areaSection.hasApplicableItems &&
        tplAreaProgressMap !== undefined &&
        Object.hasOwn(tplAreaProgressMap, areaSection.areaKey)
          ? (tplAreaProgressMap[areaSection.areaKey] ?? null)
          : null;

      const notRepeatedCount =
        collapseNotStartedForRetest && areaSection.hasApplicableItems
          ? areaSection.items.filter((item) => item.result === ItemResult.NOT_STARTED).length
          : 0;
      const visibleItems =
        collapseNotStartedForRetest && areaSection.hasApplicableItems
          ? areaSection.items.filter((item) => item.result !== ItemResult.NOT_STARTED)
          : areaSection.items;

      return Object.freeze({
        areaKey: areaSection.areaKey,
        number: areaSection.number,
        title: areaSection.title,
        objective: areaSection.objective,
        hasApplicableItems: areaSection.hasApplicableItems,
        emptyStateLabel: areaSection.emptyStateLabel,
        progress: areaProgress,
        items: Object.freeze(visibleItems.map(toChecklistItemLine)),
        ...(notRepeatedCount > 0 ? { notRepeatedCount } : {}),
      });
    });

    return Object.freeze({
      templateKey: tplSection.templateKey,
      templateName: tplSection.templateName,
      version: tplSection.version,
      progress: tplProgress,
      areas: Object.freeze(areas),
    });
  });

  const customItems = Object.freeze(grouped.unassignedItems.map(toChecklistItemLine));

  return {
    block: Object.freeze({
      overallProgress: progressResult.overall,
      templates: Object.freeze(reportTemplates),
      customItems,
    }),
    progressResult,
  };
}

function resolveActionOwnerLabel(action: ReportActionInput): string | null {
  const directName = cleanStringOrNull(action.ownerName);
  if (directName !== null) {
    return directName;
  }
  if (action.ownerExternal) {
    return cleanStringOrNull(action.ownerExternal.name);
  }
  return null;
}

/**
 * Builds an immutable, JSON-serializable `ReportModel` ready to freeze in `ReportSnapshot.data`
 * and render to HTML, PDF, or Markdown (SPEC FR-60, FR-61, FR-102 & PLAN 1.7).
 *
 * Security & privacy guarantees:
 * - Excludes `internalOnly` and `FALSE_POSITIVE` findings from the report, risk matrix, top findings,
 *   actions, attack steps, risk links, and CAPs.
 * - Excludes `internalOnly` evidence (and evidence linked to excluded findings) from the appendix
 *   evidence index, authorization references, attack steps, and timeline entries.
 * - Emits only aggregate social-engineering campaign numbers and computed rates.
 */
export function buildReportModel(
  audit: ReportAuditInput,
  profile: ResolvedProfile,
  items: readonly ReportAuditItemInput[],
  findings: readonly ReportFindingInput[],
  actions: readonly ReportActionInput[],
  followUps: readonly ReportFollowUpInput[],
  moduleData: ReportModuleDataInput = {},
  org: ReportOrgInput = { name: APP_NAME },
): ReportModel {
  if (!Array.isArray(audit.objectives) || audit.objectives.length === 0) {
    throw new RangeError('Audit must have at least one objective to build a report model');
  }

  const organizationName = requireNonEmptyString(org.name, 'org.name');
  const auditId = requireNonEmptyString(audit.id, 'audit.id');
  const auditeeName = requireNonEmptyString(audit.auditee?.name, 'audit.auditee.name');
  const validatedParty = parseEnum(AuditPartySchema, audit.party, 'audit.party');
  const validatedObjectives = audit.objectives.map((objective, idx) =>
    parseEnum(AuditObjectiveSchema, objective, `audit.objectives[${idx}]`),
  );

  const primaryObjective = validatedObjectives[0]!;
  const publishedAt = serializeDateOrString(audit.publishedAt, 'audit.publishedAt');
  const referenceNow =
    parseReferenceNow(moduleData.referenceNow) ?? parseReferenceNow(audit.publishedAt);

  // Build item ID -> itemKey lookup for linking findings and evidence
  const itemKeyById = new Map<string, string>();
  for (const item of items) {
    if (typeof item.id === 'string' && item.id.trim().length > 0) {
      itemKeyById.set(item.id.trim(), item.itemKey.trim());
    }
  }

  // Filter reportable findings (strip internalOnly and FALSE_POSITIVE) & recompute risk scores/levels
  const reportableFindingCodeById = new Map<string, string>();
  const reportableFindingById = new Map<string, ReportFindingRow>();
  const reportableFindingsUnsorted: ReportFindingRow[] = [];
  const findingDetailExtrasByCode = new Map<
    string,
    {
      readonly affectedLocations: readonly ReportFindingLocationRow[];
      readonly cvssSeverity: Cvss4Severity | null;
      readonly cweId: string | null;
      readonly stepsToReproduce: string | null;
      readonly proofRequest: string | null;
      readonly proofResponse: string | null;
    }
  >();

  for (const finding of findings) {
    const cleanId = requireNonEmptyString(finding.id, 'finding.id');
    const validatedStatus = parseEnum(FindingStatusSchema, finding.status, 'finding.status');
    if (finding.internalOnly === true || validatedStatus === FindingStatus.FALSE_POSITIVE) {
      continue;
    }

    const score = riskScore(finding.likelihood, finding.impact);
    const level = riskLevel(score);
    const validatedClassification =
      finding.classification !== undefined && finding.classification !== null
        ? parseEnum(FindingClassificationSchema, finding.classification, 'finding.classification')
        : null;

    const resolvedItemKeys: string[] = [];
    for (const key of finding.linkedItemKeys ?? []) {
      if (typeof key === 'string' && key.trim().length > 0) {
        resolvedItemKeys.push(key.trim());
      }
    }
    for (const itemId of finding.linkedItemIds ?? []) {
      const mappedKey = itemKeyById.get(itemId.trim());
      if (mappedKey !== undefined) {
        resolvedItemKeys.push(mappedKey);
      }
    }

    const remediation = cleanStringOrNull(finding.remediation);
    if (remediation !== null && remediation.length > MAX_LONG_TEXT_LENGTH) {
      throw new RangeError(`Finding "${finding.code}" remediation exceeds ${MAX_LONG_TEXT_LENGTH}`);
    }

    const cvssScoreValue = typeof finding.cvssScore === 'number' ? finding.cvssScore : null;
    const affectedLocations: ReportFindingLocationRow[] = (finding.affectedLocations ?? []).map(
      (loc, locIdx) =>
        Object.freeze({
          url: requireNonEmptyString(loc.url, `finding.affectedLocations[${locIdx}].url`),
          method:
            loc.method !== undefined && loc.method !== null
              ? parseEnum(
                  HttpMethodSchema,
                  loc.method,
                  `finding.affectedLocations[${locIdx}].method`,
                )
              : null,
          parameter: cleanStringOrNull(loc.parameter),
        }),
    );

    const row: ReportFindingRow = Object.freeze({
      code: requireNonEmptyString(finding.code, 'finding.code'),
      title: requireNonEmptyString(finding.title, 'finding.title'),
      description: finding.description.trim(),
      areaKey: requireNonEmptyString(finding.areaKey, 'finding.areaKey'),
      affectedAsset: cleanStringOrNull(finding.affectedAsset),
      likelihood: finding.likelihood,
      impact: finding.impact,
      riskScore: score,
      riskLevel: level,
      cvssVector: cleanStringOrNull(finding.cvssVector),
      cvssScore: cvssScoreValue,
      classification: validatedClassification,
      remediation,
      references: cleanStringArray(finding.references),
      status: validatedStatus,
      manuallyVerified: finding.manuallyVerified === true,
      linkedItemKeys: dedupeStrings(resolvedItemKeys),
    });

    reportableFindingCodeById.set(cleanId, row.code);
    reportableFindingById.set(cleanId, row);
    reportableFindingsUnsorted.push(row);
    findingDetailExtrasByCode.set(
      row.code,
      Object.freeze({
        affectedLocations: Object.freeze(affectedLocations),
        cvssSeverity: cvssScoreValue !== null ? cvss4Severity(cvssScoreValue) : null,
        cweId: cleanStringOrNull(finding.cweId),
        stepsToReproduce: cleanMultilineTextOrNull(finding.stepsToReproduce),
        proofRequest: cleanHttpProofOrNull(finding.proofRequest),
        proofResponse: cleanHttpProofOrNull(finding.proofResponse),
      }),
    );
  }

  // Sort findings: riskScore desc -> open status first -> impact desc -> likelihood desc -> code asc
  const sortedFindings = Object.freeze(
    [...reportableFindingsUnsorted].sort((a, b) => {
      if (b.riskScore !== a.riskScore) {
        return b.riskScore - a.riskScore;
      }
      const openDiff =
        Number(isOpenFindingStatus(b.status)) - Number(isOpenFindingStatus(a.status));
      if (openDiff !== 0) {
        return openDiff;
      }
      if (b.impact !== a.impact) {
        return b.impact - a.impact;
      }
      if (b.likelihood !== a.likelihood) {
        return b.likelihood - a.likelihood;
      }
      return a.code.localeCompare(b.code);
    }),
  );

  // Filter public evidence (strip internalOnly evidence AND evidence linked to excluded findings)
  const publicEvidenceIds = new Set<string>();
  const evidenceIndex: ReportEvidenceIndexRow[] = [];

  for (const ev of moduleData.evidence ?? []) {
    const cleanEvId = ev.id.trim();
    const linkedFindingId = cleanStringOrNull(ev.findingId);
    if (ev.internalOnly === true) {
      continue;
    }
    if (linkedFindingId !== null && !reportableFindingCodeById.has(linkedFindingId)) {
      continue;
    }

    publicEvidenceIds.add(cleanEvId);

    const linkedItemId = cleanStringOrNull(ev.auditItemId);
    const linkedItemKey = linkedItemId !== null ? (itemKeyById.get(linkedItemId) ?? null) : null;
    const linkedFindingCode =
      linkedFindingId !== null ? (reportableFindingCodeById.get(linkedFindingId) ?? null) : null;

    evidenceIndex.push(
      Object.freeze({
        id: cleanEvId,
        fileName: ev.fileName.trim(),
        contentType: ev.contentType.trim(),
        size: ev.size,
        sha256: ev.sha256.trim(),
        linkedItemKey,
        linkedFindingCode,
        uploadedAt: serializeDateOrString(ev.createdAt, 'evidence.createdAt'),
      }),
    );
  }

  const filterPublicEvidenceRefs = (ids: readonly string[] | undefined): readonly string[] => {
    if (!ids || ids.length === 0) {
      return Object.freeze([]);
    }
    if ((moduleData.evidence ?? []).length === 0) {
      // No evidence catalog provided to filter against; fail closed by stripping raw IDs unless known public
      return Object.freeze([]);
    }
    return Object.freeze(
      ids.map((id) => id.trim()).filter((id) => id.length > 0 && publicEvidenceIds.has(id)),
    );
  };

  // Title formatting (primary objective pattern -> Website vs App, frameworks, auditee, trigger)
  const complianceFrameworksInput = moduleData.compliance?.frameworks ?? [];
  const frameworkTitleLabels =
    complianceFrameworksInput.length > 0
      ? complianceFrameworksInput.map((fw) => fw.name.trim())
      : [
          ...cleanStringArray(
            getObjectiveField(audit.objectiveDetails, 'COMPLIANCE', 'frameworks'),
          ),
        ];

  const rawEventTrigger = cleanStringOrNull(
    getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'trigger'),
  );
  const eventTrigger: EventTrigger | null =
    rawEventTrigger !== null
      ? parseEnum(EventTriggerSchema, rawEventTrigger, 'objectiveDetails.trigger')
      : null;

  const validatedTargets = audit.targets.map((t, idx) =>
    Object.freeze({
      id: cleanStringOrNull(t.id),
      name: requireNonEmptyString(t.name, `audit.targets[${idx}].name`),
      type: parseEnum(TargetTypeSchema, t.type, `audit.targets[${idx}].type`),
      environment: cleanStringOrNull(t.environment),
    }),
  );

  const titleContext: ProfileResolutionContext = {
    targets: validatedTargets.map((t) => t.name),
    targetTypes: validatedTargets.map((t) => t.type),
    auditee: auditeeName,
    ...(frameworkTitleLabels.length > 0 ? { frameworks: frameworkTitleLabels } : {}),
    ...(eventTrigger !== null ? { trigger: eventTrigger } : {}),
  };

  const rawRetestItems = moduleData.retestItems ?? [];
  const hasRetestItems = rawRetestItems.length > 0;
  const isRetestWithCustomTitle =
    hasRetestItems && profile.retestReportTitle !== null && profile.retestReportTitle !== undefined;
  const activeTitlePattern = isRetestWithCustomTitle
    ? profile.retestReportTitle!
    : profile.reportTitle;

  const formattedTitle = stripLeadingLockIcon(formatReportTitle(activeTitlePattern, titleContext));
  const heading = `${REPORT_TITLE_ICON} ${formattedTitle}`;

  // Cover block
  const assessorFirm = cleanStringOrNull(getOwnProp(audit.partyDetails, 'assessorFirm'));
  const accreditation = cleanStringOrNull(getOwnProp(audit.partyDetails, 'accreditation'));
  const engagementType = cleanStringOrNull(getOwnProp(audit.partyDetails, 'engagementType'));
  const periodUnderReview = extractDateRange(getOwnProp(audit.partyDetails, 'periodUnderReview'));
  const contractReference = cleanStringOrNull(getOwnProp(audit.partyDetails, 'contractReference'));

  const cover: ReportCoverBlock = Object.freeze({
    organizationName,
    auditId,
    party: validatedParty,
    objectives: Object.freeze(validatedObjectives),
    primaryObjective,
    findingScheme: profile.findingScheme,
    reportAudience: profile.reportAudience,
    auditee: Object.freeze({
      id: cleanStringOrNull(audit.auditee.id),
      name: auditeeName,
      isSelf: audit.auditee.isSelf ?? profile.auditeeIsSelf,
    }),
    targets: Object.freeze(validatedTargets),
    leadAuditor: cleanStringOrNull(audit.leadName),
    auditors: cleanStringArray(audit.auditorNames),
    assessor:
      assessorFirm !== null
        ? Object.freeze({
            firm: assessorFirm,
            accreditation,
            engagementType,
          })
        : null,
    periodUnderReview,
    contractReference,
    publishedAt,
  });

  // Checklists block (per-template, per-area items with icons; collapses NOT_STARTED on pen-test re-tests)
  const { block: checklists } = buildChecklistsBlock(
    audit.templates,
    items,
    isRetestWithCustomTitle,
  );

  // Summary block (counts, top 5 findings, key recommendations, 5x5 open-findings risk matrix)
  const countsByRiskLevel: Record<RiskLevelType, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  const openCountsByRiskLevel: Record<RiskLevelType, number> = {
    CRITICAL: 0,
    HIGH: 0,
    MEDIUM: 0,
    LOW: 0,
  };
  let openFindingsCount = 0;

  for (const f of sortedFindings) {
    countsByRiskLevel[f.riskLevel] += 1;
    if (isOpenFindingStatus(f.status)) {
      openFindingsCount += 1;
      openCountsByRiskLevel[f.riskLevel] += 1;
    }
  }

  const topFindings = Object.freeze(sortedFindings.slice(0, TOP_FINDINGS_LIMIT));
  const recommendationIndexByText = new Map<string, number>();
  const keyRecommendations: string[] = [];
  const keyRecommendationCodesMutable: string[][] = [];
  for (const f of sortedFindings) {
    if (f.remediation === null) {
      continue;
    }
    const existingIdx = recommendationIndexByText.get(f.remediation);
    if (existingIdx !== undefined) {
      const codes = keyRecommendationCodesMutable[existingIdx]!;
      if (!codes.includes(f.code)) {
        codes.push(f.code);
      }
    } else if (keyRecommendations.length < KEY_RECOMMENDATIONS_LIMIT) {
      recommendationIndexByText.set(f.remediation, keyRecommendations.length);
      keyRecommendations.push(f.remediation);
      keyRecommendationCodesMutable.push([f.code]);
    }
  }
  const keyRecommendationFindingCodes = Object.freeze(
    keyRecommendationCodesMutable.map((codes) => Object.freeze(codes)),
  );

  const summary: ReportSummaryBlock = Object.freeze({
    overview: cleanStringOrNull(audit.summaryOverview),
    totalFindings: sortedFindings.length,
    openFindings: openFindingsCount,
    countsByRiskLevel: Object.freeze({ ...countsByRiskLevel }),
    openCountsByRiskLevel: Object.freeze({ ...openCountsByRiskLevel }),
    topFindings,
    keyRecommendations: Object.freeze(keyRecommendations),
    keyRecommendationFindingCodes,
    riskMatrix: buildRiskMatrix(
      sortedFindings.map((f) => ({
        likelihood: f.likelihood,
        impact: f.impact,
        status: f.status,
      })),
    ),
    findings: sortedFindings,
  });

  // Pre-compute compliance control rows & coverage so control_conformity, framework_coverage, and internal_readiness share them
  const builtComplianceFrameworks = complianceFrameworksInput.map((fw) => {
    const controls = fw.controls.map((ctrl) => {
      const derivedStatus = parseEnum(
        ControlStatusSchema,
        ctrl.derivedStatus,
        'control.derivedStatus',
      );
      const overrideStatus =
        ctrl.overrideStatus !== undefined && ctrl.overrideStatus !== null
          ? parseEnum(ControlStatusSchema, ctrl.overrideStatus, 'control.overrideStatus')
          : null;
      const overrideJustification =
        overrideStatus !== null ? cleanStringOrNull(ctrl.overrideJustification) : null;
      if (overrideStatus !== null && overrideJustification === null) {
        throw new RangeError(
          `Control "${ctrl.controlId}" overrideStatus requires a non-empty overrideJustification`,
        );
      }
      const effectiveStatus = overrideStatus ?? derivedStatus;
      return Object.freeze({
        controlId: requireNonEmptyString(ctrl.controlId, 'control.controlId'),
        title: requireNonEmptyString(ctrl.title, 'control.title'),
        derivedStatus,
        overrideStatus,
        effectiveStatus,
        overrideJustification,
        mappedItemKeys: cleanStringArray(ctrl.mappedItemKeys),
      });
    });

    return Object.freeze({
      frameworkKey: requireNonEmptyString(fw.key, 'framework.key'),
      frameworkName: requireNonEmptyString(fw.name, 'framework.name'),
      controls: Object.freeze(controls),
      coverage: coverage(fw.controls),
    });
  });

  // Pre-compute risk register rows & matrices
  const rawRiskAppetite = getObjectiveField(
    audit.objectiveDetails,
    'RISK_ASSESSMENT',
    'riskAppetite',
  );
  const riskAppetite =
    typeof rawRiskAppetite === 'number' &&
    Number.isInteger(rawRiskAppetite) &&
    rawRiskAppetite >= 1 &&
    rawRiskAppetite <= 25
      ? rawRiskAppetite
      : null;

  const reportAssets: ReportAssetRow[] = (moduleData.riskAssessment?.assets ?? []).map((asset) =>
    Object.freeze({
      id: requireNonEmptyString(asset.id, 'asset.id'),
      name: requireNonEmptyString(asset.name, 'asset.name'),
      type: requireNonEmptyString(asset.type, 'asset.type'),
      owner: cleanStringOrNull(asset.owner),
      confidentiality: parseEnum(ciaRatingSchema, asset.confidentiality, 'asset.confidentiality'),
      integrity: parseEnum(ciaRatingSchema, asset.integrity, 'asset.integrity'),
      availability: parseEnum(ciaRatingSchema, asset.availability, 'asset.availability'),
    }),
  );
  const assetNameById = new Map(reportAssets.map((a) => [a.id, a.name] as const));

  const rawRiskEntries = moduleData.riskAssessment?.riskEntries ?? [];
  const builtRiskEntries = rawRiskEntries.map((entry) => {
    const validatedRiskStatus = parseEnum(RiskStatusSchema, entry.status, 'riskEntry.status');
    const validatedTreatment =
      entry.treatment !== undefined && entry.treatment !== null
        ? parseEnum(RiskTreatmentSchema, entry.treatment, 'riskEntry.treatment')
        : null;
    const levels = riskEntryLevels(entry);
    const isAbove = riskAppetite !== null ? aboveAppetite(entry, riskAppetite) : false;
    const assetNames = (entry.assetIds ?? []).map(
      (id) => assetNameById.get(id.trim()) ?? id.trim(),
    );
    const linkedCodes = (entry.findingIds ?? [])
      .map((fid) => reportableFindingCodeById.get(fid.trim()))
      .filter((code): code is string => code !== undefined);

    return {
      row: Object.freeze<ReportRiskRegisterRow>({
        code: requireNonEmptyString(entry.code, 'riskEntry.code'),
        title: requireNonEmptyString(entry.title, 'riskEntry.title'),
        assetNames: Object.freeze(assetNames),
        threat: requireNonEmptyString(entry.threat, 'riskEntry.threat'),
        vulnerability: requireNonEmptyString(entry.vulnerability, 'riskEntry.vulnerability'),
        existingControls: cleanStringOrNull(entry.existingControls),
        inherentLikelihood: entry.inherentLikelihood,
        inherentImpact: entry.inherentImpact,
        inherentScore: levels.inherentScore,
        inherentLevel: levels.inherentLevel,
        residualLikelihood: entry.residualLikelihood,
        residualImpact: entry.residualImpact,
        residualScore: levels.residualScore,
        residualLevel: levels.residualLevel,
        aboveAppetite: isAbove,
        treatment: validatedTreatment,
        ownerName: cleanStringOrNull(entry.ownerName),
        dueDate: serializeDateOrString(entry.dueDate, 'riskEntry.dueDate'),
        status: validatedRiskStatus,
        linkedFindingCodes: dedupeStrings(linkedCodes),
      }),
      treatmentRow: Object.freeze({
        code: requireNonEmptyString(entry.code, 'riskEntry.code'),
        title: requireNonEmptyString(entry.title, 'riskEntry.title'),
        residualScore: levels.residualScore,
        residualLevel: levels.residualLevel,
        aboveAppetite: isAbove,
        treatment: validatedTreatment,
        treatmentDetails: cleanStringOrNull(entry.treatmentDetails),
        ownerName: cleanStringOrNull(entry.ownerName),
        dueDate: serializeDateOrString(entry.dueDate, 'riskEntry.dueDate'),
        acceptedBy:
          cleanStringOrNull(entry.acceptedByName) ?? cleanStringOrNull(entry.acceptedByExternal),
        acceptedAt: serializeDateOrString(entry.acceptedAt, 'riskEntry.acceptedAt'),
        status: validatedRiskStatus,
      }),
    };
  });

  // Scope block (shared by `engagement_overview` and `appendix`)
  const scopeBlock = Object.freeze({
    inScope: cleanStringArray(audit.scope?.inScope),
    outOfScope: cleanStringArray(audit.scope?.outOfScope),
    windowStart: serializeDateOrString(audit.scope?.windowStart, 'scope.windowStart'),
    windowEnd: serializeDateOrString(audit.scope?.windowEnd, 'scope.windowEnd'),
  });

  // Public evidence file names grouped by reportable finding code (`finding_details`) and ID (`attack_narrative`)
  const evidenceFileNamesByFindingCode = new Map<string, string[]>();
  const publicEvidenceFileNameById = new Map<string, string>();
  for (const ev of evidenceIndex) {
    publicEvidenceFileNameById.set(ev.id, ev.fileName);
    if (ev.linkedFindingCode !== null) {
      let bucket = evidenceFileNamesByFindingCode.get(ev.linkedFindingCode);
      if (!bucket) {
        bucket = [];
        evidenceFileNamesByFindingCode.set(ev.linkedFindingCode, bucket);
      }
      bucket.push(ev.fileName);
    }
  }

  // Build profile sections in canonical FR-102 order (`retest_results` is shown whenever retestItems exist, for any profile)
  const baseSectionKeys = profile.reportSections.filter(
    (key) => key !== 'retest_results' || hasRetestItems,
  );
  const orderedSectionKeys = canonicalizeReportSectionKeys(
    hasRetestItems ? [...baseSectionKeys, 'retest_results'] : baseSectionKeys,
  );
  const toolsUsed = dedupeStrings(cleanStringArray(audit.toolsUsed));

  const sections: ReportSection[] = orderedSectionKeys.map((sectionKey): ReportSection => {
    switch (sectionKey) {
      case 'assessor_statement':
        return Object.freeze({
          key: 'assessor_statement',
          assessorFirm,
          accreditation,
          engagementType,
          independenceDeclaration: cleanStringOrNull(
            getOwnProp(audit.partyDetails, 'independenceDeclaration'),
          ),
          samplingMethod: cleanStringOrNull(getOwnProp(audit.partyDetails, 'samplingMethod')),
          periodUnderReview,
        });

      case 'opinion': {
        const classCounts: Record<FindingClassification, number> = {
          MAJOR_NONCONFORMITY: 0,
          MINOR_NONCONFORMITY: 0,
          OBSERVATION: 0,
          OPPORTUNITY_FOR_IMPROVEMENT: 0,
        };
        for (const f of sortedFindings) {
          if (f.classification !== null && Object.hasOwn(classCounts, f.classification)) {
            classCounts[f.classification] += 1;
          }
        }

        const opinionObj = audit.opinion
          ? Object.freeze({
              value: parseEnum(AuditOpinionSchema, audit.opinion.value, 'opinion.value'),
              statement: requireNonEmptyString(audit.opinion.statement, 'opinion.statement'),
              decidedBy: cleanStringOrNull(audit.opinion.decidedByName),
              decidedAt: serializeDateOrString(audit.opinion.decidedAt, 'opinion.decidedAt'),
            })
          : null;

        return Object.freeze({
          key: 'opinion',
          opinion: opinionObj,
          classificationCounts: Object.freeze(classCounts),
        });
      }

      case 'trigger_summary': {
        const triggerDate = extractOptionalDateField(
          getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'triggerDate'),
          'objectiveDetails.triggerDate',
        );
        const deadline = extractOptionalDateField(
          getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'deadline'),
          'objectiveDetails.deadline',
        );
        const triggerReference = cleanStringOrNull(
          getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'triggerReference'),
        );

        return Object.freeze({
          key: 'trigger_summary',
          trigger: eventTrigger,
          triggerDate,
          deadline,
          deadlineStatus:
            deadline !== null && referenceNow !== null
              ? deadlineStatus(deadline, referenceNow)
              : null,
          triggerReference,
          description: cleanStringOrNull(moduleData.eventDriven?.description),
        });
      }

      case 'timeline': {
        const entries = [...(moduleData.eventDriven?.timeline ?? [])]
          .map((entry) => {
            const iso = serializeDateOrString(entry.at, 'timeline.at');
            if (iso === null) {
              throw new RangeError('Timeline entry requires a valid "at" timestamp');
            }
            return {
              ms: Date.parse(iso),
              row: Object.freeze({
                at: iso,
                description: entry.description.trim(),
                source: cleanStringOrNull(entry.source),
                evidenceIds: filterPublicEvidenceRefs(entry.evidenceIds),
              }),
            };
          })
          .sort((a, b) => a.ms - b.ms)
          .map((entry) => entry.row);

        return Object.freeze({
          key: 'timeline',
          entries: Object.freeze(entries),
        });
      }

      case 'root_cause_and_lessons':
        return Object.freeze({
          key: 'root_cause_and_lessons',
          rootCause: cleanStringOrNull(
            getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'rootCause'),
          ),
          lessonsLearned: cleanStringOrNull(
            getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'lessonsLearned'),
          ),
        });

      case 'contract_requirements': {
        const dataShared = cleanStringArray(getOwnProp(audit.partyDetails, 'dataShared'));
        const explicitResults = moduleData.secondParty?.requirementResults;
        const rawReqs = cleanStringArray(getOwnProp(audit.partyDetails, 'contractualRequirements'));

        const contractualRequirements =
          explicitResults !== undefined
            ? explicitResults.map((r) =>
                Object.freeze({
                  requirement: requireNonEmptyString(r.requirement, 'requirement.requirement'),
                  status: parseEnum(
                    contractRequirementStatusSchema,
                    r.status,
                    'requirement.status',
                  ),
                  note: cleanStringOrNull(r.note),
                }),
              )
            : rawReqs.map((req) =>
                Object.freeze({
                  requirement: req,
                  status: 'NOT_ASSESSED' as const,
                  note: null,
                }),
              );

        return Object.freeze({
          key: 'contract_requirements',
          contractReference,
          dataShared,
          contractualRequirements: Object.freeze(contractualRequirements),
        });
      }

      case 'control_conformity':
        return Object.freeze({
          key: 'control_conformity',
          frameworks: Object.freeze(
            builtComplianceFrameworks.map((fw) =>
              Object.freeze({
                frameworkKey: fw.frameworkKey,
                frameworkName: fw.frameworkName,
                controls: fw.controls,
              }),
            ),
          ),
        });

      case 'framework_coverage':
        return Object.freeze({
          key: 'framework_coverage',
          frameworks: Object.freeze(
            builtComplianceFrameworks.map((fw) =>
              Object.freeze({
                frameworkKey: fw.frameworkKey,
                frameworkName: fw.frameworkName,
                coverage: fw.coverage,
              }),
            ),
          ),
        });

      case 'internal_readiness': {
        const purpose = cleanStringOrNull(getOwnProp(audit.partyDetails, 'purpose'));
        const isReadinessAudit = purpose === 'READINESS_FOR_EXTERNAL_AUDIT';
        const nonConforming: Array<{
          readonly frameworkKey: string;
          readonly controlId: string;
          readonly title: string;
          readonly effectiveStatus: ControlStatusType;
        }> = [];

        if (isReadinessAudit) {
          for (const fw of builtComplianceFrameworks) {
            for (const ctrl of fw.controls) {
              if (
                ctrl.effectiveStatus === ControlStatus.NOT_MET ||
                ctrl.effectiveStatus === ControlStatus.PARTIALLY_MET
              ) {
                nonConforming.push(
                  Object.freeze({
                    frameworkKey: fw.frameworkKey,
                    controlId: ctrl.controlId,
                    title: ctrl.title,
                    effectiveStatus: ctrl.effectiveStatus,
                  }),
                );
              }
            }
          }
        }

        return Object.freeze({
          key: 'internal_readiness',
          purpose,
          independenceNote: cleanStringOrNull(getOwnProp(audit.partyDetails, 'independenceNote')),
          upcomingExternalAudit: cleanStringOrNull(
            getOwnProp(audit.partyDetails, 'upcomingExternalAudit'),
          ),
          isReadinessAudit,
          nonConformingControls: Object.freeze(nonConforming),
        });
      }

      case 'risk_register':
        return Object.freeze({
          key: 'risk_register',
          methodology: cleanStringOrNull(
            getObjectiveField(audit.objectiveDetails, 'RISK_ASSESSMENT', 'methodology'),
          ),
          riskAppetite,
          assets: Object.freeze(reportAssets),
          entries: Object.freeze(builtRiskEntries.map((e) => e.row)),
        });

      case 'inherent_vs_residual_matrix': {
        const matrices = buildRiskMatrices(rawRiskEntries);
        return Object.freeze({
          key: 'inherent_vs_residual_matrix',
          inherent: matrices.inherent,
          residual: matrices.residual,
        });
      }

      case 'treatment_plan':
        return Object.freeze({
          key: 'treatment_plan',
          riskAppetite,
          entries: Object.freeze(builtRiskEntries.map((e) => e.treatmentRow)),
        });

      case 'retest_results': {
        const totals: {
          FIXED: number;
          PARTIALLY_FIXED: number;
          NOT_FIXED: number;
          NOT_TESTED: number;
          PENDING: number;
        } = {
          FIXED: 0,
          PARTIALLY_FIXED: 0,
          NOT_FIXED: 0,
          NOT_TESTED: 0,
          PENDING: 0,
        };
        let sourceAuditTitle: string | null = null;

        const retestRows = [...rawRetestItems]
          .map((item) => {
            const code = requireNonEmptyString(item.code, 'retestItem.code');
            const title = requireNonEmptyString(item.title, 'retestItem.title');
            const originalRiskScore = riskScore(item.likelihood, item.impact);
            const originalRiskLevel = riskLevel(originalRiskScore);
            const outcome = parseEnum(RetestOutcomeSchema, item.outcome, 'retestItem.outcome');
            totals[outcome] += 1;
            if (sourceAuditTitle === null) {
              sourceAuditTitle = cleanStringOrNull(item.sourceAuditTitle);
            }

            return Object.freeze<ReportRetestResultRow>({
              code,
              title,
              originalLikelihood: item.likelihood,
              originalImpact: item.impact,
              originalRiskScore,
              originalRiskLevel,
              outcome,
              notes: cleanStringOrNull(item.notes),
              testedAt: serializeDateOrString(item.testedAt, 'retestItem.testedAt'),
            });
          })
          .sort((a, b) => a.code.localeCompare(b.code));

        return Object.freeze({
          key: 'retest_results',
          sourceAuditTitle,
          totals: Object.freeze({
            total: retestRows.length,
            ...totals,
          }),
          items: Object.freeze(retestRows),
        });
      }

      case 'engagement_overview': {
        const rawRoe = getObjectiveField(
          audit.objectiveDetails,
          'PENETRATION_SOCIAL_ENGINEERING',
          'rulesOfEngagement',
        );
        const rawAutomatedScanning = getOwnProp(rawRoe, 'automatedScanning');
        const parsedAutomatedScanning =
          rawAutomatedScanning !== undefined && rawAutomatedScanning !== null
            ? AutomatedScanningSchema.safeParse(rawAutomatedScanning)
            : null;
        const automatedScanning: ReportAutomatedScanning | undefined =
          parsedAutomatedScanning && parsedAutomatedScanning.success
            ? Object.freeze({
                kinds: Object.freeze(orderScanKinds(parsedAutomatedScanning.data.kinds)),
                maxRequestsPerSecond: parsedAutomatedScanning.data.maxRequestsPerSecond,
                hours: parsedAutomatedScanning.data.hours
                  ? Object.freeze({
                      timeZone: parsedAutomatedScanning.data.hours.timeZone,
                      days: Object.freeze(orderScanDays(parsedAutomatedScanning.data.hours.days)),
                      from: parsedAutomatedScanning.data.hours.from,
                      to: parsedAutomatedScanning.data.hours.to,
                    })
                  : null,
              })
            : undefined;
        // Privacy & security rule (`FR-114`): `emergencyStopContact` is intentionally excluded.
        return Object.freeze({
          key: 'engagement_overview',
          inScope: scopeBlock.inScope,
          outOfScope: scopeBlock.outOfScope,
          windowStart: scopeBlock.windowStart,
          windowEnd: scopeBlock.windowEnd,
          testApproach: cleanStringOrNull(
            getObjectiveField(
              audit.objectiveDetails,
              'PENETRATION_SOCIAL_ENGINEERING',
              'testApproach',
            ),
          ),
          allowedTechniques: cleanStringArray(getOwnProp(rawRoe, 'allowedTechniques')),
          forbiddenTechniques: cleanStringArray(getOwnProp(rawRoe, 'forbiddenTechniques')),
          testingWindows: cleanStringOrNull(getOwnProp(rawRoe, 'testingWindows')),
          sourceIps: cleanStringArray(getOwnProp(rawRoe, 'sourceIps')),
          dataHandling: cleanStringOrNull(getOwnProp(rawRoe, 'dataHandling')),
          thirdPartyPermission: cleanStringOrNull(getOwnProp(rawRoe, 'thirdPartyPermission')),
          stopConditions: cleanStringOrNull(getOwnProp(rawRoe, 'stopConditions')),
          ...(automatedScanning ? { automatedScanning } : {}),
          signedBy: cleanStringOrNull(getOwnProp(rawRoe, 'signedBy')),
          signedDate: extractOptionalDateField(
            getOwnProp(rawRoe, 'signedDate'),
            'rulesOfEngagement.signedDate',
          ),
        });
      }

      case 'attack_narrative': {
        const steps = [...(moduleData.pentest?.attackSteps ?? [])]
          .sort((a, b) => a.order - b.order)
          .map((step) => {
            const findingCodes = (step.findingIds ?? [])
              .map((fid) => reportableFindingCodeById.get(fid.trim()))
              .filter((code): code is string => code !== undefined);

            const publicStepEvidenceIds = filterPublicEvidenceRefs(step.evidenceIds);
            const stepEvidenceFileNames = publicStepEvidenceIds
              .map((id) => publicEvidenceFileNameById.get(id))
              .filter((name): name is string => name !== undefined);

            return Object.freeze({
              order: step.order,
              at: serializeDateOrString(step.at, 'attackStep.at'),
              description: step.description.trim(),
              findingCodes: dedupeStrings(findingCodes),
              evidenceIds: publicStepEvidenceIds,
              evidenceFileNames: Object.freeze(stepEvidenceFileNames),
            });
          });

        return Object.freeze({
          key: 'attack_narrative',
          testApproach: cleanStringOrNull(
            getObjectiveField(
              audit.objectiveDetails,
              'PENETRATION_SOCIAL_ENGINEERING',
              'testApproach',
            ),
          ),
          steps: Object.freeze(steps),
        });
      }

      case 'finding_details': {
        const detailRows: ReportFindingDetailRow[] = sortedFindings.map((f) => {
          const extras = findingDetailExtrasByCode.get(f.code);
          const evidenceNames = evidenceFileNamesByFindingCode.get(f.code) ?? [];
          return Object.freeze<ReportFindingDetailRow>({
            code: f.code,
            title: f.title,
            description: f.description,
            areaKey: f.areaKey,
            affectedAsset: f.affectedAsset,
            affectedLocations: extras?.affectedLocations ?? Object.freeze([]),
            likelihood: f.likelihood,
            impact: f.impact,
            riskScore: f.riskScore,
            riskLevel: f.riskLevel,
            cvssVector: f.cvssVector,
            cvssScore: f.cvssScore,
            cvssSeverity:
              extras?.cvssSeverity ?? (f.cvssScore !== null ? cvss4Severity(f.cvssScore) : null),
            cweId: extras?.cweId ?? null,
            classification: f.classification,
            stepsToReproduce: extras?.stepsToReproduce ?? null,
            proofRequest: extras?.proofRequest ?? null,
            proofResponse: extras?.proofResponse ?? null,
            evidenceFileNames: Object.freeze([...evidenceNames]),
            remediation: f.remediation,
            references: f.references,
            status: f.status,
            manuallyVerified: f.manuallyVerified,
            linkedItemKeys: f.linkedItemKeys,
          });
        });

        return Object.freeze({
          key: 'finding_details',
          findings: Object.freeze(detailRows),
        });
      }

      case 'social_engineering_results': {
        const campaigns = (moduleData.pentest?.seCampaigns ?? []).map((campaign) => {
          const validatedType = parseEnum(SeCampaignTypeSchema, campaign.type, 'seCampaign.type');
          const rates = campaignRates({
            ...campaign.metrics,
            populationSize: campaign.metrics.populationSize ?? campaign.populationSize,
          });
          return Object.freeze({
            type: validatedType,
            startAt: serializeDateOrString(campaign.startAt, 'seCampaign.startAt'),
            endAt: serializeDateOrString(campaign.endAt, 'seCampaign.endAt'),
            populationSize: campaign.populationSize,
            metrics: Object.freeze({
              sent: campaign.metrics.sent,
              delivered: campaign.metrics.delivered,
              opened: campaign.metrics.opened,
              clicked: campaign.metrics.clicked,
              submitted: campaign.metrics.submitted,
              reported: campaign.metrics.reported,
              minutesToFirstReport: campaign.metrics.minutesToFirstReport ?? null,
            }),
            rates,
            notes: cleanStringOrNull(campaign.notes),
          });
        });

        return Object.freeze({
          key: 'social_engineering_results',
          footnote: SE_RATES_FOOTNOTE,
          campaigns: Object.freeze(campaigns),
        });
      }

      case 'area_checklists':
        return Object.freeze({
          key: 'area_checklists',
          overallProgress: checklists.overallProgress,
          templates: checklists.templates,
          customItems: checklists.customItems,
        });

      case 'scan_coverage':
        return Object.freeze({
          key: 'scan_coverage',
          baselines: cleanStringArray(
            getObjectiveField(audit.objectiveDetails, 'VULNERABILITY_CONFIGURATION', 'baselines'),
          ),
          toolsUsed,
          notes: cleanStringOrNull(moduleData.vulnerability?.scanCoverageNotes),
        });

      case 'corrective_action_plan': {
        const rawDeadlineDays = getOwnProp(audit.partyDetails, 'correctiveActionDeadlineDays');
        const deadlineDays =
          typeof rawDeadlineDays === 'number' && Number.isInteger(rawDeadlineDays)
            ? rawDeadlineDays
            : null;

        const plans = (moduleData.secondParty?.correctiveActionPlans ?? [])
          .map((cap) => {
            const linkedFinding = reportableFindingById.get(cap.findingId.trim());
            if (!linkedFinding) {
              return null;
            }
            const targetDate = serializeDateOrString(cap.targetDate, 'cap.targetDate');
            if (targetDate === null) {
              throw new RangeError('Corrective action plan requires a valid targetDate');
            }
            const validatedDecision =
              cap.decision !== undefined
                ? parseEnum(CapDecisionSchema, cap.decision, 'cap.decision')
                : CapDecision.PENDING;
            return Object.freeze({
              findingCode: linkedFinding.code,
              findingTitle: linkedFinding.title,
              plannedAction: requireNonEmptyString(cap.plannedAction, 'cap.plannedAction'),
              ownerName: requireNonEmptyString(cap.ownerName, 'cap.ownerName'),
              targetDate,
              comment: cleanStringOrNull(cap.comment),
              decision: validatedDecision,
              decisionComment: cleanStringOrNull(cap.decisionComment),
            });
          })
          .filter((entry): entry is NonNullable<typeof entry> => entry !== null);

        return Object.freeze({
          key: 'corrective_action_plan',
          deadlineDays,
          plans: Object.freeze(plans),
        });
      }

      case 'evidence_request_status': {
        const requestsInput = moduleData.compliance?.evidenceRequests ?? [];
        let requested = 0;
        let provided = 0;
        let accepted = 0;
        let rejected = 0;

        const requests = requestsInput.map((req) => {
          const validatedReqStatus = parseEnum(
            EvidenceRequestStatusSchema,
            req.status,
            'evidenceRequest.status',
          );
          switch (validatedReqStatus) {
            case EvidenceRequestStatus.REQUESTED:
              requested += 1;
              break;
            case EvidenceRequestStatus.PROVIDED:
              provided += 1;
              break;
            case EvidenceRequestStatus.ACCEPTED:
              accepted += 1;
              break;
            case EvidenceRequestStatus.REJECTED:
              rejected += 1;
              break;
          }
          return Object.freeze({
            title: requireNonEmptyString(req.title, 'evidenceRequest.title'),
            controlRefs: cleanStringArray(req.controlRefs),
            requestedFrom: cleanStringOrNull(req.requestedFromName),
            dueDate: serializeDateOrString(req.dueDate, 'evidenceRequest.dueDate'),
            status: validatedReqStatus,
          });
        });

        return Object.freeze({
          key: 'evidence_request_status',
          summary: Object.freeze({
            total: requests.length,
            requested,
            provided,
            accepted,
            rejected,
          }),
          requests: Object.freeze(requests),
        });
      }

      default: {
        const exhaustive: never = sectionKey;
        throw new RangeError(`Unhandled ReportSectionKey: ${String(exhaustive)}`);
      }
    }
  });

  // Next Steps block (actions + follow-up schedule)
  const actionRows = actions
    .map((action) => {
      const validatedActionStatus = parseEnum(ActionStatusSchema, action.status, 'action.status');
      const dueDate = serializeDateOrString(action.dueDate, 'action.dueDate');
      if (dueDate === null) {
        throw new RangeError(`Action "${action.title}" requires a valid dueDate`);
      }

      const rawFindingIds = action.linkedFindingIds ?? [];
      const linkedCodes = rawFindingIds
        .map((fid) => reportableFindingCodeById.get(fid.trim()))
        .filter((code): code is string => code !== undefined);

      // If an action was linked exclusively to internalOnly / FALSE_POSITIVE findings, exclude it from external report
      if (rawFindingIds.length > 0 && linkedCodes.length === 0) {
        return null;
      }

      return {
        dueMs: Date.parse(dueDate),
        row: Object.freeze<ReportActionRow>({
          title: requireNonEmptyString(action.title, 'action.title'),
          description: cleanMultilineTextOrNull(action.description),
          dueDate,
          owner: resolveActionOwnerLabel(action),
          resources: cleanStringOrNull(action.resources),
          status: validatedActionStatus,
          linkedFindingCodes: dedupeStrings(linkedCodes),
        }),
      };
    })
    .filter((entry): entry is NonNullable<typeof entry> => entry !== null)
    .sort((a, b) =>
      a.dueMs !== b.dueMs ? a.dueMs - b.dueMs : a.row.title.localeCompare(b.row.title),
    )
    .map((entry) => entry.row);

  const auditTargetNameById = new Map<string, string>();
  for (const target of validatedTargets) {
    if (target.id !== null) {
      auditTargetNameById.set(target.id, target.name);
    }
  }

  const followUpRows = followUps
    .map((fu) => {
      const validatedKind = parseEnum(ScheduledAuditKindSchema, fu.kind, 'followUp.kind');
      const dueDate = serializeDateOrString(fu.dueDate, 'followUp.dueDate');
      if (dueDate === null) {
        throw new RangeError('Follow-up requires a valid dueDate');
      }
      const targetIds: string[] = [];
      if (typeof fu.targetId === 'string' && fu.targetId.trim().length > 0) {
        targetIds.push(fu.targetId.trim());
      }
      for (const id of fu.targetIds ?? []) {
        if (typeof id === 'string' && id.trim().length > 0) {
          targetIds.push(id.trim());
        }
      }
      const dedupedTargetIds = dedupeStrings(targetIds);
      const explicitTargetNames = cleanStringArray(fu.targetNames);
      const resolvedTargetNames =
        explicitTargetNames.length > 0
          ? dedupeStrings(explicitTargetNames)
          : dedupeStrings(dedupedTargetIds.map((id) => auditTargetNameById.get(id) ?? id));

      return {
        dueMs: Date.parse(dueDate),
        row: Object.freeze<ReportFollowUpRow>({
          kind: validatedKind,
          dueDate,
          targetIds: dedupedTargetIds,
          targetNames: resolvedTargetNames,
        }),
      };
    })
    .sort((a, b) => a.dueMs - b.dueMs)
    .map((entry) => entry.row);

  const nextSteps: ReportNextStepsBlock = Object.freeze({
    actions: Object.freeze(actionRows),
    followUps: Object.freeze(followUpRows),
  });

  // Appendix block
  let authorizationBlock: ReportAppendixBlock['authorization'] = null;
  if (audit.authorization) {
    const authDate = serializeDateOrString(audit.authorization.date, 'authorization.date');
    if (authDate === null) {
      throw new RangeError('authorization.date must be valid');
    }
    const rawDocId = cleanStringOrNull(audit.authorization.documentEvidenceId);
    const publicDocId = rawDocId !== null && publicEvidenceIds.has(rawDocId) ? rawDocId : null;

    authorizationBlock = Object.freeze({
      name: requireNonEmptyString(audit.authorization.name, 'authorization.name'),
      role: requireNonEmptyString(audit.authorization.role, 'authorization.role'),
      date: authDate,
      hasSignedDocument: rawDocId !== null,
      documentEvidenceId: publicDocId,
    });
  }

  const methodology =
    cleanStringOrNull(audit.methodology) ??
    cleanStringOrNull(getObjectiveField(audit.objectiveDetails, 'RISK_ASSESSMENT', 'methodology'));

  const appendix: ReportAppendixBlock = Object.freeze({
    scope: scopeBlock,
    authorization: authorizationBlock,
    methodology,
    toolsUsed,
    templatesUsed: Object.freeze(
      audit.templates.map((tpl) =>
        Object.freeze({
          key: tpl.key,
          name: tpl.name,
          version: tpl.version,
        }),
      ),
    ),
    evidenceIndex: Object.freeze(evidenceIndex),
  });

  return Object.freeze({
    schemaVersion: 1,
    icon: REPORT_TITLE_ICON,
    title: formattedTitle,
    heading,
    ...(profile.summaryPosition === SummaryPosition.FIRST
      ? { summaryPosition: SummaryPosition.FIRST }
      : {}),
    cover,
    sections: Object.freeze(sections),
    checklists,
    summary,
    nextSteps,
    appendix,
  });
}
