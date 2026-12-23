import { z } from 'zod';

import { parseCvss4Vector } from './cvss.js';
import {
  AuditObjectiveValues,
  AuditOpinionSchema,
  AuditStatus,
  ControlStatus,
  ControlStatusSchema,
  EventTrigger,
  EventTriggerSchema,
  FindingClassificationSchema,
  FindingStatus,
  GateKey,
  ItemResult,
  RetestOutcome,
  RetestOutcomeSchema,
  RiskLevel,
  RiskTreatment,
  RiskTreatmentSchema,
  Role,
  SummaryPosition,
  type AuditObjective,
  type AuditStatus as AuditStatusType,
  type ControlStatus as ControlStatusType,
  type FindingClassification,
  type FindingStatus as FindingStatusType,
  type GateKey as GateKeyType,
  type ItemResult as ItemResultType,
  type RetestOutcome as RetestOutcomeType,
  type RiskLevel as RiskLevelType,
  type RiskStatus,
  type RiskTreatment as RiskTreatmentType,
  type Role as RoleType,
  type SeCampaignType,
  type SummaryPosition as SummaryPositionType,
} from './enums.js';
import { aboveAppetite } from './modules.js';
import { AUDITOR_EXECUTION_ROLES, LEAD_ONLY_ROLES } from './permissions.js';
import { RulesOfEngagementSchema, validateAuditDetails, type ResolvedProfile } from './profile.js';
import { riskLevel, riskScore } from './risk.js';
import {
  AuthorizationInputSchema,
  MAX_LONG_TEXT_LENGTH,
  MAX_SHORT_TEXT_LENGTH,
  ScopeInputSchema,
} from './schemas.js';

const shortString = z.string().trim().min(1).max(MAX_SHORT_TEXT_LENGTH);
const isoDateOrDateTime = z.union([z.iso.datetime(), z.iso.date()]);

export const SeCampaignApprovalBaseSchema = z.strictObject({
  name: shortString,
  role: shortString,
  date: isoDateOrDateTime,
  evidenceId: shortString.optional(),
  documentEvidenceId: shortString.optional(),
});

export function refineSeCampaignApproval(
  approval: {
    readonly evidenceId?: string | undefined;
    readonly documentEvidenceId?: string | undefined;
  },
  ctx: z.RefinementCtx,
): void {
  if (approval.evidenceId === undefined && approval.documentEvidenceId === undefined) {
    ctx.addIssue({
      code: 'custom',
      path: ['evidenceId'],
      message: 'Approval evidenceId is required',
    });
  }
}

export const SeCampaignApprovalSchema =
  SeCampaignApprovalBaseSchema.superRefine(refineSeCampaignApproval);
export const SeCampaignApproval = SeCampaignApprovalSchema;
export type SeCampaignApproval = z.infer<typeof SeCampaignApprovalSchema>;

export const AuditOpinionRecordSchema = z.strictObject({
  value: AuditOpinionSchema,
  statement: z.string().trim().min(1).max(MAX_LONG_TEXT_LENGTH),
  decidedById: shortString.optional(),
  decidedAt: isoDateOrDateTime.optional(),
});
export const AuditOpinionRecord = AuditOpinionRecordSchema;
export type AuditOpinionRecord = z.infer<typeof AuditOpinionRecordSchema>;

export interface AuditForStatusCheck {
  readonly status?: AuditStatusType;
  readonly partyDetails?: unknown;
  readonly objectiveDetails?: unknown;
  readonly authorization?: unknown;
  readonly scope?: unknown;
  readonly opinion?: unknown;
}

export interface GateAuditItemInput {
  readonly itemKey?: string;
  readonly result: ItemResultType;
}

export interface GateFindingInput {
  readonly id?: string;
  readonly code?: string;
  readonly title?: string;
  readonly likelihood?: number;
  readonly impact?: number;
  readonly riskLevel?: RiskLevelType;
  readonly status?: FindingStatusType;
  readonly manuallyVerified?: boolean;
  readonly cvssVector?: string | null;
  readonly classification?: FindingClassification | null;
  readonly remediation?: string | null;
  /** True while `remediation` is an unreviewed AI draft (FR-82). */
  readonly remediationIsAiDraft?: boolean;
  /** True when non-empty `stepsToReproduce` is recorded (`FR-112`; boolean only in `gateSnapshot`). */
  readonly hasReproSteps?: boolean;
  /** True when `proofRequest`, `proofResponse`, or linked evidence exists (`FR-112`; boolean only). */
  readonly hasProof?: boolean;
}

export interface GateControlStatusInput {
  readonly frameworkControlId?: string;
  readonly controlRef?: string;
  readonly derivedStatus: ControlStatusType;
  readonly overrideStatus?: ControlStatusType | null;
  readonly overrideJustification?: string | null;
}

export interface GateRiskEntryInput {
  readonly id?: string;
  readonly code?: string;
  readonly title?: string;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly treatment?: RiskTreatmentType | null;
  readonly acceptedById?: string | null;
  readonly acceptedByRole?: RoleType | null;
  readonly acceptedByExternal?: string | null;
  readonly acceptedAt?: string | Date | null;
  readonly status?: RiskStatus;
}

export interface GateSeCampaignInput {
  readonly id?: string;
  readonly type?: SeCampaignType;
  readonly approval?: unknown;
}

export interface GateRetestItemInput {
  readonly id?: string;
  readonly code?: string;
  readonly outcome: RetestOutcomeType;
}

export interface PublishGateData {
  readonly items?: readonly GateAuditItemInput[];
  readonly findings?: readonly GateFindingInput[];
  readonly controlStatuses?: readonly GateControlStatusInput[];
  readonly riskEntries?: readonly GateRiskEntryInput[];
  readonly seCampaigns?: readonly GateSeCampaignInput[];
  readonly retestItems?: readonly GateRetestItemInput[];
  /** True while the audit's summary overview is an unreviewed AI draft (FR-82). */
  readonly summaryOverviewIsAiDraft?: boolean;
  /** True when the audit has a non-empty, human-reviewed `summaryOverview` (`FR-114`; boolean only). */
  readonly hasReviewedSummaryOverview?: boolean;
}

export type PublishBlockerCode =
  | 'missing_authorization'
  | 'invalid_scope'
  | 'invalid_audit_details'
  | 'unreviewed_ai_draft'
  | 'retest_outcomes_missing'
  | GateKeyType;

export interface PublishBlocker {
  readonly code: PublishBlockerCode;
  readonly severity: 'blocker';
  readonly message: string;
  readonly gate?: GateKeyType;
  readonly field?: string;
}

export type PublishWarningCode =
  | 'items_not_started'
  | 'findings_without_remediation'
  | 'high_findings_without_proof'
  | 'missing_executive_summary';

export interface PublishWarning {
  readonly code: PublishWarningCode;
  readonly severity: 'warning';
  readonly message: string;
  readonly count: number;
}

export interface PublishReadiness {
  readonly canPublish: boolean;
  readonly blockers: readonly PublishBlocker[];
  readonly warnings: readonly PublishWarning[];
}

export interface GateEvaluationContext {
  readonly audit: AuditForStatusCheck;
  readonly profile: Pick<
    ResolvedProfile,
    'requiredFields' | 'optionalFields' | 'publishGates' | 'findingScheme'
  >;
  readonly data: PublishGateData;
}

export type GateEvaluator = (ctx: GateEvaluationContext) => readonly PublishBlocker[];

export type TransitionDenialCode = 'INVALID_TRANSITION' | 'FORBIDDEN_ROLE' | 'PRECONDITION_FAILED';

export interface TransitionCheckResult {
  readonly allowed: boolean;
  readonly reasonCode?: TransitionDenialCode;
  readonly reasons: readonly string[];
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
  const hasNestedObjectiveKeys = AuditObjectiveValues.some((objKey) =>
    Object.hasOwn(objectiveDetails, objKey),
  );
  if (!hasNestedObjectiveKeys && Object.hasOwn(objectiveDetails, fieldKey)) {
    return objectiveDetails[fieldKey];
  }
  return undefined;
}

function isNonEmptyText(value: unknown, maxLength = MAX_LONG_TEXT_LENGTH): value is string {
  return typeof value === 'string' && value.trim().length > 0 && value.length <= maxLength;
}

function normalizeDateField(value: unknown): unknown {
  if (value instanceof Date) {
    return Number.isNaN(value.getTime()) ? 'invalid-date' : value.toISOString();
  }
  return value;
}

function isValidDateOrIso(value: unknown): boolean {
  if (value instanceof Date) {
    return !Number.isNaN(value.getTime());
  }
  return typeof value === 'string' && isoDateOrDateTime.safeParse(value).success;
}

/** Labels named in one blocker message; large audits can have hundreds. */
const MAX_BLOCKER_LABELS = 10;

function joinLabels(labels: readonly string[]): string {
  const hidden = labels.length - MAX_BLOCKER_LABELS;
  const shown = labels.slice(0, MAX_BLOCKER_LABELS).join(', ');
  return hidden > 0 ? `${shown} and ${hidden} more` : shown;
}

function makeGateBlocker(gate: GateKeyType, message: string): PublishBlocker {
  return Object.freeze({
    code: gate,
    gate,
    severity: 'blocker',
    message,
  });
}

function findingLabel(finding: GateFindingInput, index: number): string {
  if (finding.code && finding.code.trim().length > 0) {
    return finding.code.trim();
  }
  if (finding.title && finding.title.trim().length > 0) {
    return `"${finding.title.trim()}"`;
  }
  if (finding.id && finding.id.trim().length > 0) {
    return finding.id.trim();
  }
  return `#${index + 1}`;
}

function riskEntryLabel(entry: GateRiskEntryInput, index: number): string {
  if (entry.code && entry.code.trim().length > 0) {
    return entry.code.trim();
  }
  if (entry.title && entry.title.trim().length > 0) {
    return `"${entry.title.trim()}"`;
  }
  if (entry.id && entry.id.trim().length > 0) {
    return entry.id.trim();
  }
  return `#${index + 1}`;
}

function isActiveReportableFinding(finding: GateFindingInput): boolean {
  return finding.status !== FindingStatus.FALSE_POSITIVE;
}

/**
 * Resolves a finding's risk level from `(likelihood, impact)` when coordinates are supplied
 * (so a mismatched/stale `riskLevel` can never bypass High/Critical gates), falling back to
 * `finding.riskLevel` for minimal fixtures. Returns `'INVALID'` if coordinates are out of `1..5`
 * or neither coordinates nor a valid `RiskLevel` are present.
 */
function resolveFindingRiskLevel(finding: GateFindingInput): RiskLevelType | 'INVALID' {
  if (finding.likelihood !== undefined || finding.impact !== undefined) {
    if (finding.likelihood === undefined || finding.impact === undefined) {
      return 'INVALID';
    }
    try {
      return riskLevel(riskScore(finding.likelihood, finding.impact));
    } catch {
      return 'INVALID';
    }
  }

  switch (finding.riskLevel) {
    case RiskLevel.LOW:
    case RiskLevel.MEDIUM:
    case RiskLevel.HIGH:
    case RiskLevel.CRITICAL:
      return finding.riskLevel;
    default:
      return 'INVALID';
  }
}

function isHighOrCriticalOrInvalid(finding: GateFindingInput): boolean {
  const level = resolveFindingRiskLevel(finding);
  return level === 'INVALID' || level === RiskLevel.HIGH || level === RiskLevel.CRITICAL;
}

function validateAuthorizationRecord(authorization: unknown): PublishBlocker | null {
  if (!isPlainRecord(authorization)) {
    return Object.freeze({
      code: 'missing_authorization',
      severity: 'blocker',
      field: 'authorization',
      message: 'Engagement authorization record (authorizer name, role, and date) is required.',
    });
  }

  const normalized = {
    ...authorization,
    ...(Object.hasOwn(authorization, 'date')
      ? { date: normalizeDateField(authorization['date']) }
      : {}),
  };

  if (!AuthorizationInputSchema.safeParse(normalized).success) {
    return Object.freeze({
      code: 'missing_authorization',
      severity: 'blocker',
      field: 'authorization',
      message: 'Engagement authorization record is incomplete or invalid.',
    });
  }

  return null;
}

function validateScopeRecordIfPresent(scope: unknown): PublishBlocker | null {
  if (scope === undefined) {
    return null;
  }
  if (!isPlainRecord(scope)) {
    return Object.freeze({
      code: 'invalid_scope',
      severity: 'blocker',
      field: 'scope',
      message: 'Engagement scope must be a valid object with at least one in-scope item.',
    });
  }

  const normalized = {
    ...scope,
    ...(Object.hasOwn(scope, 'windowStart') && scope['windowStart'] !== undefined
      ? { windowStart: normalizeDateField(scope['windowStart']) }
      : {}),
    ...(Object.hasOwn(scope, 'windowEnd') && scope['windowEnd'] !== undefined
      ? { windowEnd: normalizeDateField(scope['windowEnd']) }
      : {}),
  };

  const parsed = ScopeInputSchema.safeParse(normalized);
  if (!parsed.success) {
    const firstIssue = parsed.error.issues[0];
    return Object.freeze({
      code: 'invalid_scope',
      severity: 'blocker',
      field: 'scope',
      message: `Engagement scope is invalid: ${firstIssue?.message ?? 'check inScope and window dates'}.`,
    });
  }

  return null;
}

/**
 * Pure gate evaluators keyed exhaustively by `GateKey` (SPEC §8.2 & PLAN 1.4).
 * Adding a new `GateKey` to `enums.ts` without implementing it here fails `tsc`.
 */
export const gates: Readonly<Record<GateKeyType, GateEvaluator>> = Object.freeze({
  independence_note_present: ({ audit }) => {
    const note = getOwnProp(audit.partyDetails, 'independenceNote');
    if (!isNonEmptyText(note)) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.independence_note_present,
          'Auditor independence note is required.',
        ),
      ]);
    }
    return Object.freeze([]);
  },

  contract_reference_present: ({ audit }) => {
    const ref = getOwnProp(audit.partyDetails, 'contractReference');
    if (!isNonEmptyText(ref)) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.contract_reference_present,
          'Contract, DPA, or vendor program reference is required.',
        ),
      ]);
    }
    return Object.freeze([]);
  },

  independence_declaration_present: ({ audit }) => {
    const decl = getOwnProp(audit.partyDetails, 'independenceDeclaration');
    if (!isNonEmptyText(decl)) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.independence_declaration_present,
          'Independence and conflict-of-interest declaration is required.',
        ),
      ]);
    }
    return Object.freeze([]);
  },

  opinion_recorded: ({ audit }) => {
    if (!isPlainRecord(audit.opinion)) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.opinion_recorded,
          'External audit opinion and statement must be recorded before publishing.',
        ),
      ]);
    }
    const normalized = {
      ...audit.opinion,
      ...(Object.hasOwn(audit.opinion, 'decidedAt') && audit.opinion['decidedAt'] !== undefined
        ? { decidedAt: normalizeDateField(audit.opinion['decidedAt']) }
        : {}),
    };
    if (!AuditOpinionRecordSchema.safeParse(normalized).success) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.opinion_recorded,
          'External audit opinion must include a valid opinion value and non-empty statement.',
        ),
      ]);
    }
    return Object.freeze([]);
  },

  all_findings_classified: ({ data }) => {
    const findings = data.findings ?? [];
    const unclassified: string[] = [];
    for (const [idx, finding] of findings.entries()) {
      if (!isActiveReportableFinding(finding)) {
        continue;
      }
      if (!FindingClassificationSchema.safeParse(finding.classification).success) {
        unclassified.push(findingLabel(finding, idx));
      }
    }
    if (unclassified.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.all_findings_classified,
          `All findings must have a conformity classification before publishing (missing on: ${joinLabels(unclassified)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  every_in_scope_control_has_status: ({ data }) => {
    const controls = data.controlStatuses;
    if (!controls || controls.length === 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.every_in_scope_control_has_status,
          'In-scope framework controls have not been evaluated yet.',
        ),
      ]);
    }

    const unassessed: string[] = [];
    const missingJustification: string[] = [];

    for (const [idx, ctrl] of controls.entries()) {
      const label = ctrl.controlRef ?? ctrl.frameworkControlId ?? `#${idx + 1}`;
      const hasOverride = ctrl.overrideStatus !== undefined && ctrl.overrideStatus !== null;
      if (hasOverride && !isNonEmptyText(ctrl.overrideJustification)) {
        missingJustification.push(label);
      }
      const effectiveStatus = hasOverride ? ctrl.overrideStatus! : ctrl.derivedStatus;
      if (
        !ControlStatusSchema.safeParse(effectiveStatus).success ||
        effectiveStatus === ControlStatus.NOT_ASSESSED
      ) {
        unassessed.push(label);
      }
    }

    const blockers: PublishBlocker[] = [];
    if (unassessed.length > 0) {
      blockers.push(
        makeGateBlocker(
          GateKey.every_in_scope_control_has_status,
          `Every in-scope mapped control must be assessed before publishing (${unassessed.length} unassessed: ${joinLabels(unassessed)}).`,
        ),
      );
    }
    if (missingJustification.length > 0) {
      blockers.push(
        makeGateBlocker(
          GateKey.every_in_scope_control_has_status,
          `Control status overrides require a justification (missing on: ${joinLabels(missingJustification)}).`,
        ),
      );
    }
    return Object.freeze(blockers);
  },

  high_findings_manually_verified: ({ data }) => {
    const findings = data.findings ?? [];
    const unverified: string[] = [];
    for (const [idx, finding] of findings.entries()) {
      if (!isActiveReportableFinding(finding)) {
        continue;
      }
      if (isHighOrCriticalOrInvalid(finding) && finding.manuallyVerified !== true) {
        unverified.push(findingLabel(finding, idx));
      }
    }
    if (unverified.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.high_findings_manually_verified,
          `High and Critical findings must be manually verified before publishing (unverified: ${joinLabels(unverified)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  rules_of_engagement_signed: ({ audit }) => {
    const roe = getObjectiveField(
      audit.objectiveDetails,
      'PENETRATION_SOCIAL_ENGINEERING',
      'rulesOfEngagement',
    );
    const parsed = RulesOfEngagementSchema.safeParse(roe);
    if (
      !parsed.success ||
      parsed.data.signedBy === undefined ||
      parsed.data.signedDate === undefined ||
      parsed.data.documentEvidenceId === undefined
    ) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.rules_of_engagement_signed,
          'Rules of engagement must be completed and signed (with signedBy, signedDate, and documentEvidenceId).',
        ),
      ]);
    }
    return Object.freeze([]);
  },

  high_findings_have_cvss: ({ data }) => {
    const findings = data.findings ?? [];
    const missingCvss: string[] = [];
    for (const [idx, finding] of findings.entries()) {
      if (!isActiveReportableFinding(finding)) {
        continue;
      }
      if (isHighOrCriticalOrInvalid(finding)) {
        const vector = typeof finding.cvssVector === 'string' ? finding.cvssVector.trim() : '';
        if (
          vector.length === 0 ||
          vector.length > MAX_SHORT_TEXT_LENGTH ||
          !parseCvss4Vector(vector).ok
        ) {
          missingCvss.push(findingLabel(finding, idx));
        }
      }
    }
    if (missingCvss.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.high_findings_have_cvss,
          `High and Critical findings require a valid CVSS 4.0 vector (missing or invalid on: ${joinLabels(missingCvss)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  high_findings_have_repro_steps: ({ data }) => {
    const findings = data.findings ?? [];
    const missingSteps: string[] = [];
    for (const [idx, finding] of findings.entries()) {
      if (!isActiveReportableFinding(finding)) {
        continue;
      }
      if (isHighOrCriticalOrInvalid(finding) && finding.hasReproSteps !== true) {
        missingSteps.push(findingLabel(finding, idx));
      }
    }
    if (missingSteps.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.high_findings_have_repro_steps,
          `High and Critical findings require steps to reproduce before publishing (missing on: ${joinLabels(missingSteps)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  social_engineering_approved: ({ data }) => {
    const campaigns = data.seCampaigns ?? [];
    const unapproved: string[] = [];

    for (const [idx, campaign] of campaigns.entries()) {
      const label = campaign.id ?? campaign.type ?? `#${idx + 1}`;
      if (!isPlainRecord(campaign.approval)) {
        unapproved.push(label);
        continue;
      }
      const normalized = {
        ...campaign.approval,
        ...(Object.hasOwn(campaign.approval, 'date')
          ? { date: normalizeDateField(campaign.approval['date']) }
          : {}),
      };
      if (!SeCampaignApprovalSchema.safeParse(normalized).success) {
        unapproved.push(label);
      }
    }

    if (unapproved.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.social_engineering_approved,
          `Every social engineering campaign must have recorded approval and evidence (unapproved: ${joinLabels(unapproved)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  risks_above_appetite_have_treatment: ({ audit, data }) => {
    const appetite = getObjectiveField(audit.objectiveDetails, 'RISK_ASSESSMENT', 'riskAppetite');
    if (
      typeof appetite !== 'number' ||
      !Number.isInteger(appetite) ||
      appetite < 1 ||
      appetite > 25
    ) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.risks_above_appetite_have_treatment,
          'Valid risk appetite (integer 1–25) is required to evaluate residual risks.',
        ),
      ]);
    }

    const untreatableOrUntreated: string[] = [];
    for (const [idx, entry] of (data.riskEntries ?? []).entries()) {
      let exceedsAppetite: boolean;
      try {
        exceedsAppetite = aboveAppetite(entry, appetite);
      } catch {
        untreatableOrUntreated.push(riskEntryLabel(entry, idx));
        continue;
      }
      if (exceedsAppetite && !RiskTreatmentSchema.safeParse(entry.treatment).success) {
        untreatableOrUntreated.push(riskEntryLabel(entry, idx));
      }
    }

    if (untreatableOrUntreated.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.risks_above_appetite_have_treatment,
          `Risks with residual score above appetite (${appetite}) must have a treatment (missing on: ${joinLabels(untreatableOrUntreated)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  accepted_risks_have_approver: ({ data }) => {
    const invalidAccepted: string[] = [];

    for (const [idx, entry] of (data.riskEntries ?? []).entries()) {
      if (entry.treatment !== RiskTreatment.ACCEPT) {
        continue;
      }

      const hasInternal = isNonEmptyText(entry.acceptedById, MAX_SHORT_TEXT_LENGTH);
      const hasExternal = isNonEmptyText(entry.acceptedByExternal, MAX_SHORT_TEXT_LENGTH);
      const validInternalRole =
        entry.acceptedByRole === undefined ||
        entry.acceptedByRole === null ||
        entry.acceptedByRole === Role.OWNER ||
        entry.acceptedByRole === Role.LEAD_AUDITOR;
      const validDate = isValidDateOrIso(entry.acceptedAt);

      if ((!hasInternal && !hasExternal) || (hasInternal && !validInternalRole) || !validDate) {
        invalidAccepted.push(riskEntryLabel(entry, idx));
      }
    }

    if (invalidAccepted.length > 0) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.accepted_risks_have_approver,
          `Accepted risks require an Owner, Lead Auditor, or named external approver and an approval date (invalid on: ${joinLabels(invalidAccepted)}).`,
        ),
      ]);
    }
    return Object.freeze([]);
  },

  root_cause_recorded_for_incidents: ({ audit }) => {
    const trigger = getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'trigger');
    if (!EventTriggerSchema.safeParse(trigger).success) {
      return Object.freeze([
        makeGateBlocker(
          GateKey.root_cause_recorded_for_incidents,
          'Event-driven trigger must be recorded before publishing.',
        ),
      ]);
    }

    if (trigger === EventTrigger.SECURITY_INCIDENT || trigger === EventTrigger.DATA_BREACH) {
      const rootCause = getObjectiveField(audit.objectiveDetails, 'EVENT_DRIVEN', 'rootCause');
      if (!isNonEmptyText(rootCause)) {
        return Object.freeze([
          makeGateBlocker(
            GateKey.root_cause_recorded_for_incidents,
            `Root cause must be recorded before publishing ${trigger} audits.`,
          ),
        ]);
      }
    }
    return Object.freeze([]);
  },
});

const GATE_COVERED_FIELDS: Readonly<Partial<Record<GateKeyType, string>>> = Object.freeze({
  independence_note_present: 'independenceNote',
  contract_reference_present: 'contractReference',
  independence_declaration_present: 'independenceDeclaration',
  rules_of_engagement_signed: 'rulesOfEngagement',
  risks_above_appetite_have_treatment: 'riskAppetite',
  root_cause_recorded_for_incidents: 'trigger',
});

/**
 * Evaluates all hard publish blockers for an audit (SPEC FR-11, FR-43, FR-91, FR-95..FR-101 & PLAN 1.4):
 * - Always: valid authorization record, valid scope (when provided), valid profile details, and
 *   manual verification of High/Critical findings (FR-43).
 * - Plus every `GateKey` in `profile.publishGates` (evaluated once, de-duplicated).
 */
export function publishBlockers(
  audit: AuditForStatusCheck,
  profile: Pick<
    ResolvedProfile,
    'requiredFields' | 'optionalFields' | 'publishGates' | 'findingScheme'
  >,
  data: PublishGateData = {},
): readonly PublishBlocker[] {
  const blockers: PublishBlocker[] = [];

  const authBlocker = validateAuthorizationRecord(audit.authorization);
  if (authBlocker !== null) {
    blockers.push(authBlocker);
  }

  const scopeBlocker = validateScopeRecordIfPresent(audit.scope);
  if (scopeBlocker !== null) {
    blockers.push(scopeBlocker);
  }

  // Always enforce FR-43 High/Critical manual verification, plus all profile publishGates (de-duplicated).
  const activeGates = new Set<GateKeyType>([
    GateKey.high_findings_manually_verified,
    ...profile.publishGates,
  ]);

  const ctx: GateEvaluationContext = { audit, profile, data };
  const fieldsAlreadyFlaggedByGate = new Set<string>();

  for (const gateKey of activeGates) {
    const evaluator = gates[gateKey];
    const gateBlockers = evaluator(ctx);
    if (gateBlockers.length > 0) {
      blockers.push(...gateBlockers);
      const coveredField = GATE_COVERED_FIELDS[gateKey];
      if (coveredField !== undefined) {
        fieldsAlreadyFlaggedByGate.add(coveredField);
      }
    }
  }

  const detailValidation = validateAuditDetails(
    profile,
    audit.partyDetails,
    audit.objectiveDetails,
  );
  if (!detailValidation.valid) {
    for (const err of detailValidation.errors) {
      if (fieldsAlreadyFlaggedByGate.has(err.field)) {
        continue;
      }
      blockers.push(
        Object.freeze({
          code: 'invalid_audit_details',
          severity: 'blocker',
          field: err.field,
          message: err.message,
        }),
      );
    }
  }

  blockers.push(...unreviewedAiDraftBlockers(data));
  blockers.push(...retestOutcomesMissingBlockers(data));

  return Object.freeze(blockers);
}

function retestItemLabel(item: GateRetestItemInput, index: number): string {
  if (item.code && item.code.trim().length > 0) {
    return item.code.trim();
  }
  if (item.id && item.id.trim().length > 0) {
    return item.id.trim();
  }
  return `#${index + 1}`;
}

/**
 * FR-113: Every re-test item on a re-test audit must have a recorded outcome before publishing.
 * Data-driven rather than profile-driven so re-test audits of any profile cannot publish while
 * items remain pending. Names at most 10 pending codes via `joinLabels`.
 */
function retestOutcomesMissingBlockers(data: PublishGateData): PublishBlocker[] {
  const pendingLabels: string[] = [];
  for (const [idx, item] of (data.retestItems ?? []).entries()) {
    if (
      !RetestOutcomeSchema.safeParse(item.outcome).success ||
      item.outcome === RetestOutcome.PENDING
    ) {
      pendingLabels.push(retestItemLabel(item, idx));
    }
  }
  if (pendingLabels.length === 0) {
    return [];
  }
  return [
    Object.freeze({
      code: 'retest_outcomes_missing',
      severity: 'blocker',
      field: 'retestItems',
      message: `All re-test items must have a recorded outcome before publishing (pending: ${joinLabels(pendingLabels)}).`,
    }),
  ];
}

/**
 * FR-82: AI-drafted text stays marked until a person edits or approves it, and a report is never
 * published with text nobody has reviewed.
 */
function unreviewedAiDraftBlockers(data: PublishGateData): PublishBlocker[] {
  const blockers: PublishBlocker[] = [];
  if (data.summaryOverviewIsAiDraft === true) {
    blockers.push(
      Object.freeze({
        code: 'unreviewed_ai_draft',
        severity: 'blocker',
        field: 'summaryOverview',
        message: 'The audit summary overview is an AI draft. Edit or approve it before publishing.',
      }),
    );
  }
  const draftedFindings = (data.findings ?? []).filter(
    (finding) =>
      finding.remediationIsAiDraft === true && finding.status !== FindingStatus.FALSE_POSITIVE,
  );
  if (draftedFindings.length > 0) {
    const codes = draftedFindings
      .map((finding) => finding.code ?? finding.id ?? '')
      .filter((code) => code.length > 0);
    blockers.push(
      Object.freeze({
        code: 'unreviewed_ai_draft',
        severity: 'blocker',
        field: 'remediation',
        message: `Remediation text is still an AI draft for ${codes.length > 0 ? codes.join(', ') : `${draftedFindings.length} findings`}. Edit or approve it before publishing.`,
      }),
    );
  }
  return blockers;
}

/**
 * Computes non-blocking publish warnings (PLAN 1.4 & PENTEST-SPEC 10.3 / 10.5):
 * - Checklist items still `NOT_STARTED`
 * - Reportable (non-`FALSE_POSITIVE`) findings without remediation text
 * - High or Critical findings without HTTP request/response proof or linked evidence, evaluated
 *   only when `profile` includes `high_findings_have_repro_steps` (`FR-112`)
 * - Missing reviewed executive summary when `profile.summaryPosition === 'FIRST'` (`FR-114`)
 */
export function publishWarnings(
  data: PublishGateData = {},
  profile?: Pick<ResolvedProfile, 'publishGates'> & {
    readonly summaryPosition?: SummaryPositionType;
  },
): readonly PublishWarning[] {
  const warnings: PublishWarning[] = [];

  if (
    profile?.summaryPosition === SummaryPosition.FIRST &&
    (data.hasReviewedSummaryOverview !== true || data.summaryOverviewIsAiDraft === true)
  ) {
    warnings.push(
      Object.freeze({
        code: 'missing_executive_summary',
        severity: 'warning',
        count: 1,
        message: 'No reviewed executive summary has been written for this report.',
      }),
    );
  }

  const notStartedCount = (data.items ?? []).filter(
    (item) => item.result === ItemResult.NOT_STARTED,
  ).length;
  if (notStartedCount > 0) {
    warnings.push(
      Object.freeze({
        code: 'items_not_started',
        severity: 'warning',
        count: notStartedCount,
        message: `${notStartedCount} checklist ${notStartedCount === 1 ? 'item is' : 'items are'} still NOT_STARTED.`,
      }),
    );
  }

  const missingRemediationCount = (data.findings ?? []).filter(
    (finding) => isActiveReportableFinding(finding) && !isNonEmptyText(finding.remediation),
  ).length;
  if (missingRemediationCount > 0) {
    warnings.push(
      Object.freeze({
        code: 'findings_without_remediation',
        severity: 'warning',
        count: missingRemediationCount,
        message: `${missingRemediationCount} ${missingRemediationCount === 1 ? 'finding has' : 'findings have'} no remediation guidance.`,
      }),
    );
  }

  if (profile?.publishGates.includes(GateKey.high_findings_have_repro_steps) === true) {
    const missingProofLabels: string[] = [];
    for (const [idx, finding] of (data.findings ?? []).entries()) {
      if (!isActiveReportableFinding(finding)) {
        continue;
      }
      if (isHighOrCriticalOrInvalid(finding) && finding.hasProof !== true) {
        missingProofLabels.push(findingLabel(finding, idx));
      }
    }
    if (missingProofLabels.length > 0) {
      const count = missingProofLabels.length;
      warnings.push(
        Object.freeze({
          code: 'high_findings_without_proof',
          severity: 'warning',
          count,
          message: `${count} High or Critical ${count === 1 ? 'finding has' : 'findings have'} no HTTP request/response proof or linked evidence (${joinLabels(missingProofLabels)}).`,
        }),
      );
    }
  }

  return Object.freeze(warnings);
}

/**
 * Evaluates full publish readiness (`canPublish`, hard `blockers`, and non-blocking `warnings`).
 */
export function evaluatePublishGate(
  audit: AuditForStatusCheck,
  profile: Pick<
    ResolvedProfile,
    'requiredFields' | 'optionalFields' | 'publishGates' | 'findingScheme'
  > & { readonly summaryPosition?: SummaryPositionType },
  data: PublishGateData = {},
): PublishReadiness {
  const blockers = publishBlockers(audit, profile, data);
  const warnings = publishWarnings(data, profile);
  return Object.freeze({
    canPublish: blockers.length === 0,
    blockers,
    warnings,
  });
}

/**
 * Allowed `AuditStatus` transitions (SPEC FR-31):
 * `DRAFT -> IN_PROGRESS <-> IN_REVIEW -> PUBLISHED -> CLOSED -> ARCHIVED`.
 */
export const ALLOWED_AUDIT_TRANSITIONS: Readonly<
  Record<AuditStatusType, readonly AuditStatusType[]>
> = Object.freeze({
  DRAFT: Object.freeze([AuditStatus.IN_PROGRESS]),
  IN_PROGRESS: Object.freeze([AuditStatus.IN_REVIEW]),
  IN_REVIEW: Object.freeze([AuditStatus.IN_PROGRESS, AuditStatus.PUBLISHED]),
  PUBLISHED: Object.freeze([AuditStatus.CLOSED]),
  CLOSED: Object.freeze([AuditStatus.ARCHIVED]),
  ARCHIVED: Object.freeze([]),
});

const DRAFT_EXIT_GATES: readonly GateKeyType[] = Object.freeze([
  GateKey.independence_note_present,
  GateKey.contract_reference_present,
  GateKey.independence_declaration_present,
  GateKey.rules_of_engagement_signed,
]);

const AUDIT_RESIDENT_PUBLISH_GATES: readonly GateKeyType[] = Object.freeze([
  GateKey.independence_note_present,
  GateKey.contract_reference_present,
  GateKey.independence_declaration_present,
  GateKey.opinion_recorded,
  GateKey.rules_of_engagement_signed,
  GateKey.root_cause_recorded_for_incidents,
]);

const PUBLISH_DATA_REQUIRED_REASON =
  'Publish gate data (findings, checklist items, control statuses, risk entries, SE campaigns) must be supplied to evaluate publishing.';

function allowedRolesForAuditTransition(
  from: AuditStatusType,
  to: AuditStatusType,
): readonly RoleType[] {
  if (
    (from === AuditStatus.DRAFT && to === AuditStatus.IN_PROGRESS) ||
    (from === AuditStatus.IN_PROGRESS && to === AuditStatus.IN_REVIEW) ||
    (from === AuditStatus.IN_REVIEW && to === AuditStatus.IN_PROGRESS)
  ) {
    return AUDITOR_EXECUTION_ROLES;
  }
  if (
    (from === AuditStatus.IN_REVIEW && to === AuditStatus.PUBLISHED) ||
    (from === AuditStatus.PUBLISHED && to === AuditStatus.CLOSED) ||
    (from === AuditStatus.CLOSED && to === AuditStatus.ARCHIVED)
  ) {
    return LEAD_ONLY_ROLES;
  }
  return Object.freeze([]);
}

function hasValidScopeTestingDates(scope: unknown): boolean {
  if (!isPlainRecord(scope)) {
    return false;
  }
  const rawStart = Object.hasOwn(scope, 'windowStart') ? scope['windowStart'] : undefined;
  const rawEnd = Object.hasOwn(scope, 'windowEnd') ? scope['windowEnd'] : undefined;
  return isValidDateOrIso(rawStart) && isValidDateOrIso(rawEnd);
}

function collectDraftExitReasons(
  audit: AuditForStatusCheck,
  profile: Pick<
    ResolvedProfile,
    'requiredFields' | 'optionalFields' | 'publishGates' | 'findingScheme'
  >,
): readonly string[] {
  const reasons: string[] = [];

  const authBlocker = validateAuthorizationRecord(audit.authorization);
  if (authBlocker !== null) {
    reasons.push(authBlocker.message);
  }

  const scopeBlocker = validateScopeRecordIfPresent(audit.scope);
  if (scopeBlocker !== null) {
    reasons.push(scopeBlocker.message);
  }

  if (
    profile.publishGates.includes(GateKey.rules_of_engagement_signed) &&
    !hasValidScopeTestingDates(audit.scope)
  ) {
    reasons.push(
      'Testing start and end dates must be set in the audit scope before starting the audit.',
    );
  }

  const ctx: GateEvaluationContext = { audit, profile, data: {} };
  const fieldsAlreadyFlagged = new Set<string>();

  for (const gateKey of DRAFT_EXIT_GATES) {
    if (!profile.publishGates.includes(gateKey)) {
      continue;
    }
    const gateBlockers = gates[gateKey](ctx);
    if (gateBlockers.length > 0) {
      for (const b of gateBlockers) {
        reasons.push(b.message);
      }
      const coveredField = GATE_COVERED_FIELDS[gateKey];
      if (coveredField !== undefined) {
        fieldsAlreadyFlagged.add(coveredField);
      }
    }
  }

  const details = validateAuditDetails(profile, audit.partyDetails, audit.objectiveDetails);
  if (!details.valid) {
    for (const err of details.errors) {
      if (fieldsAlreadyFlagged.has(err.field)) {
        continue;
      }
      reasons.push(err.message);
    }
  }

  return Object.freeze(reasons);
}

/**
 * Checks whether `role` may transition an audit from `from` to `to` under `profile`
 * (SPEC FR-11, FR-31, FR-95, FR-96, FR-99 & PLAN 1.4).
 *
 * Evaluation order:
 * 1. `INVALID_TRANSITION` (disallowed state graph edge)
 * 2. `FORBIDDEN_ROLE` (role lacks permission — checked before preconditions so 403 never leaks 422 state)
 * 3. `PRECONDITION_FAILED` (leaving `DRAFT` requires authorization, required profile details, and signed RoE;
 *    entering `PUBLISHED` requires `data` and empty publish blockers; without `data` it always fails closed)
 */
export function canTransition(
  from: AuditStatusType,
  to: AuditStatusType,
  role: RoleType,
  profile: Pick<
    ResolvedProfile,
    'requiredFields' | 'optionalFields' | 'publishGates' | 'findingScheme'
  >,
  audit: AuditForStatusCheck,
  data?: PublishGateData,
): TransitionCheckResult {
  const allowedTargets = Object.hasOwn(ALLOWED_AUDIT_TRANSITIONS, from)
    ? ALLOWED_AUDIT_TRANSITIONS[from]
    : undefined;
  if (!allowedTargets || !allowedTargets.includes(to)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'INVALID_TRANSITION',
      reasons: Object.freeze([`Cannot transition audit status from ${from} to ${to}.`]),
    });
  }

  const permittedRoles = allowedRolesForAuditTransition(from, to);
  if (!permittedRoles.includes(role)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'FORBIDDEN_ROLE',
      reasons: Object.freeze([
        `Role ${role} is not permitted to transition an audit from ${from} to ${to}.`,
      ]),
    });
  }

  if (from === AuditStatus.DRAFT && to === AuditStatus.IN_PROGRESS) {
    const reasons = collectDraftExitReasons(audit, profile);
    if (reasons.length > 0) {
      return Object.freeze({
        allowed: false,
        reasonCode: 'PRECONDITION_FAILED',
        reasons,
      });
    }
  }

  if (from === AuditStatus.IN_REVIEW && to === AuditStatus.PUBLISHED) {
    if (data !== undefined) {
      const blockers = publishBlockers(audit, profile, data);
      if (blockers.length > 0) {
        return Object.freeze({
          allowed: false,
          reasonCode: 'PRECONDITION_FAILED',
          reasons: Object.freeze(blockers.map((b) => b.message)),
        });
      }
    } else {
      // Fail closed: without child data (findings, items, controls, risk entries, SE campaigns)
      // FR-43 and the data-backed gates cannot be evaluated, so publishing is never allowed.
      // Audit-resident blockers are still reported so the caller sees everything it can fix.
      const auditOnlyProfile = {
        ...profile,
        publishGates: profile.publishGates.filter((g) => AUDIT_RESIDENT_PUBLISH_GATES.includes(g)),
      };
      const blockers = publishBlockers(audit, auditOnlyProfile, {});
      return Object.freeze({
        allowed: false,
        reasonCode: 'PRECONDITION_FAILED',
        reasons: Object.freeze([...blockers.map((b) => b.message), PUBLISH_DATA_REQUIRED_REASON]),
      });
    }
  }

  return Object.freeze({
    allowed: true,
    reasons: Object.freeze([]),
  });
}

/**
 * Allowed `FindingStatus` transitions (SPEC FR-40 & PLAN 1.4).
 * Notably, `VERIFIED` can only be reached from `FIXED`.
 */
export const ALLOWED_FINDING_TRANSITIONS: Readonly<
  Record<FindingStatusType, readonly FindingStatusType[]>
> = Object.freeze({
  OPEN: Object.freeze([
    FindingStatus.IN_REMEDIATION,
    FindingStatus.FIXED,
    FindingStatus.ACCEPTED_RISK,
    FindingStatus.FALSE_POSITIVE,
  ]),
  IN_REMEDIATION: Object.freeze([
    FindingStatus.OPEN,
    FindingStatus.FIXED,
    FindingStatus.ACCEPTED_RISK,
    FindingStatus.FALSE_POSITIVE,
  ]),
  FIXED: Object.freeze([FindingStatus.VERIFIED, FindingStatus.IN_REMEDIATION, FindingStatus.OPEN]),
  VERIFIED: Object.freeze([FindingStatus.OPEN]),
  ACCEPTED_RISK: Object.freeze([FindingStatus.OPEN]),
  FALSE_POSITIVE: Object.freeze([FindingStatus.OPEN]),
});

/**
 * Checks whether a finding may transition from `from` to `to` (PLAN 1.4).
 * - `VERIFIED` is strictly reachable only from `FIXED`.
 * - When `role` is provided: `VIEWER` and `AUDITEE_RESPONDER` cannot change finding status, and
 *   entering or revoking `ACCEPTED_RISK` requires `OWNER` or `LEAD_AUDITOR`.
 */
export function canTransitionFinding(
  from: FindingStatusType,
  to: FindingStatusType,
  role?: RoleType,
): TransitionCheckResult {
  const allowedTargets = Object.hasOwn(ALLOWED_FINDING_TRANSITIONS, from)
    ? ALLOWED_FINDING_TRANSITIONS[from]
    : undefined;
  if (!allowedTargets || !allowedTargets.includes(to)) {
    return Object.freeze({
      allowed: false,
      reasonCode: 'INVALID_TRANSITION',
      reasons: Object.freeze([`Cannot transition finding status from ${from} to ${to}.`]),
    });
  }

  if (role !== undefined) {
    const requiresLead = to === FindingStatus.ACCEPTED_RISK || from === FindingStatus.ACCEPTED_RISK;
    const permittedRoles = requiresLead ? LEAD_ONLY_ROLES : AUDITOR_EXECUTION_ROLES;
    if (!permittedRoles.includes(role)) {
      return Object.freeze({
        allowed: false,
        reasonCode: 'FORBIDDEN_ROLE',
        reasons: Object.freeze([
          `Role ${role} is not permitted to transition a finding from ${from} to ${to}.`,
        ]),
      });
    }
  }

  return Object.freeze({
    allowed: true,
    reasons: Object.freeze([]),
  });
}
