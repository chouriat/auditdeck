import { z } from 'zod';

export const APP_NAME = 'AuditDeck';

export const TargetTypeValues = [
  'WEBSITE',
  'WEB_API',
  'MOBILE_IOS',
  'MOBILE_ANDROID',
  'INFRASTRUCTURE',
  'ORGANIZATION',
  'OTHER',
] as const;
export const TargetTypeSchema = z.enum(TargetTypeValues);
export type TargetType = z.infer<typeof TargetTypeSchema>;
export const TargetType = TargetTypeSchema.enum;

export const RoleValues = [
  'OWNER',
  'LEAD_AUDITOR',
  'AUDITOR',
  'VIEWER',
  'AUDITEE_RESPONDER',
] as const;
export const RoleSchema = z.enum(RoleValues);
export type Role = z.infer<typeof RoleSchema>;
export const Role = RoleSchema.enum;

export const AuditStatusValues = [
  'DRAFT',
  'IN_PROGRESS',
  'IN_REVIEW',
  'PUBLISHED',
  'CLOSED',
  'ARCHIVED',
] as const;
export const AuditStatusSchema = z.enum(AuditStatusValues);
export type AuditStatus = z.infer<typeof AuditStatusSchema>;
export const AuditStatus = AuditStatusSchema.enum;

export const ItemResultValues = [
  'NOT_STARTED',
  'PASS',
  'FAIL',
  'PARTIAL',
  'NA',
  'NEEDS_REVIEW',
] as const;
export const ItemResultSchema = z.enum(ItemResultValues);
export type ItemResult = z.infer<typeof ItemResultSchema>;
export const ItemResult = ItemResultSchema.enum;

export const RiskLevelValues = ['LOW', 'MEDIUM', 'HIGH', 'CRITICAL'] as const;
export const RiskLevelSchema = z.enum(RiskLevelValues);
export type RiskLevel = z.infer<typeof RiskLevelSchema>;
export const RiskLevel = RiskLevelSchema.enum;

export const FindingStatusValues = [
  'OPEN',
  'IN_REMEDIATION',
  'FIXED',
  'VERIFIED',
  'ACCEPTED_RISK',
  'FALSE_POSITIVE',
] as const;
export const FindingStatusSchema = z.enum(FindingStatusValues);
export type FindingStatus = z.infer<typeof FindingStatusSchema>;
export const FindingStatus = FindingStatusSchema.enum;

export const ActionStatusValues = ['TODO', 'IN_PROGRESS', 'DONE', 'BLOCKED'] as const;
export const ActionStatusSchema = z.enum(ActionStatusValues);
export type ActionStatus = z.infer<typeof ActionStatusSchema>;
export const ActionStatus = ActionStatusSchema.enum;

export const AuditPartyValues = ['INTERNAL', 'SECOND_PARTY', 'EXTERNAL'] as const;
export const AuditPartySchema = z.enum(AuditPartyValues);
export type AuditParty = z.infer<typeof AuditPartySchema>;
export const AuditParty = AuditPartySchema.enum;

export const AuditObjectiveValues = [
  'COMPLIANCE',
  'VULNERABILITY_CONFIGURATION',
  'PENETRATION_SOCIAL_ENGINEERING',
  'RISK_ASSESSMENT',
  'EVENT_DRIVEN',
] as const;
export const AuditObjectiveSchema = z.enum(AuditObjectiveValues);
export type AuditObjective = z.infer<typeof AuditObjectiveSchema>;
export const AuditObjective = AuditObjectiveSchema.enum;

export const FindingClassificationValues = [
  'MAJOR_NONCONFORMITY',
  'MINOR_NONCONFORMITY',
  'OBSERVATION',
  'OPPORTUNITY_FOR_IMPROVEMENT',
] as const;
export const FindingClassificationSchema = z.enum(FindingClassificationValues);
export type FindingClassification = z.infer<typeof FindingClassificationSchema>;
export const FindingClassification = FindingClassificationSchema.enum;

export const AuditOpinionValues = [
  'CONFORMS',
  'CONFORMS_WITH_EXCEPTIONS',
  'DOES_NOT_CONFORM',
  'NO_OPINION',
] as const;
export const AuditOpinionSchema = z.enum(AuditOpinionValues);
export type AuditOpinion = z.infer<typeof AuditOpinionSchema>;
export const AuditOpinion = AuditOpinionSchema.enum;

export const ControlStatusValues = [
  'MET',
  'PARTIALLY_MET',
  'NOT_MET',
  'NOT_ASSESSED',
  'NOT_COVERED',
] as const;
export const ControlStatusSchema = z.enum(ControlStatusValues);
export type ControlStatus = z.infer<typeof ControlStatusSchema>;
export const ControlStatus = ControlStatusSchema.enum;

export const EvidenceRequestStatusValues = [
  'REQUESTED',
  'PROVIDED',
  'ACCEPTED',
  'REJECTED',
] as const;
export const EvidenceRequestStatusSchema = z.enum(EvidenceRequestStatusValues);
export type EvidenceRequestStatus = z.infer<typeof EvidenceRequestStatusSchema>;
export const EvidenceRequestStatus = EvidenceRequestStatusSchema.enum;

export const CapDecisionValues = ['PENDING', 'ACCEPTED', 'REJECTED'] as const;
export const CapDecisionSchema = z.enum(CapDecisionValues);
export type CapDecision = z.infer<typeof CapDecisionSchema>;
export const CapDecision = CapDecisionSchema.enum;

export const RiskTreatmentValues = ['MITIGATE', 'TRANSFER', 'AVOID', 'ACCEPT'] as const;
export const RiskTreatmentSchema = z.enum(RiskTreatmentValues);
export type RiskTreatment = z.infer<typeof RiskTreatmentSchema>;
export const RiskTreatment = RiskTreatmentSchema.enum;

export const RiskStatusValues = ['OPEN', 'TREATING', 'CLOSED'] as const;
export const RiskStatusSchema = z.enum(RiskStatusValues);
export type RiskStatus = z.infer<typeof RiskStatusSchema>;
export const RiskStatus = RiskStatusSchema.enum;

export const SeCampaignTypeValues = [
  'PHISHING',
  'VISHING',
  'SMISHING',
  'PHYSICAL',
  'PRETEXTING',
] as const;
export const SeCampaignTypeSchema = z.enum(SeCampaignTypeValues);
export type SeCampaignType = z.infer<typeof SeCampaignTypeSchema>;
export const SeCampaignType = SeCampaignTypeSchema.enum;

export const EventTriggerValues = [
  'SECURITY_INCIDENT',
  'DATA_BREACH',
  'MAJOR_CHANGE_OR_RELEASE',
  'MERGER_OR_ACQUISITION',
  'NEW_REGULATION',
  'NEW_CRITICAL_VENDOR',
  'REGULATOR_OR_CUSTOMER_REQUEST',
  'OTHER',
] as const;
export const EventTriggerSchema = z.enum(EventTriggerValues);
export type EventTrigger = z.infer<typeof EventTriggerSchema>;
export const EventTrigger = EventTriggerSchema.enum;

export const ModuleKeyValues = [
  'auditee_responses',
  'control_mapping',
  'evidence_requests',
  'scanner_import',
  'configuration_baselines',
  'rules_of_engagement',
  'attack_narrative',
  'social_engineering_campaigns',
  'asset_register',
  'risk_register',
  'trigger_event',
  'timeline',
] as const;
export const ModuleKeySchema = z.enum(ModuleKeyValues);
export type ModuleKey = z.infer<typeof ModuleKeySchema>;
export const ModuleKey = ModuleKeySchema.enum;

export const GateKeyValues = [
  'independence_note_present',
  'contract_reference_present',
  'independence_declaration_present',
  'opinion_recorded',
  'all_findings_classified',
  'every_in_scope_control_has_status',
  'high_findings_manually_verified',
  'rules_of_engagement_signed',
  'high_findings_have_cvss',
  'high_findings_have_repro_steps',
  'social_engineering_approved',
  'risks_above_appetite_have_treatment',
  'accepted_risks_have_approver',
  'root_cause_recorded_for_incidents',
] as const;
export const GateKeySchema = z.enum(GateKeyValues);
export type GateKey = z.infer<typeof GateKeySchema>;
export const GateKey = GateKeySchema.enum;

export const HttpMethodValues = [
  'GET',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'HEAD',
  'OPTIONS',
] as const;
export const HttpMethodSchema = z.enum(HttpMethodValues);
export type HttpMethod = z.infer<typeof HttpMethodSchema>;
export const HttpMethod = HttpMethodSchema.enum;

export const ReportSectionKeyValues = [
  'internal_readiness',
  'contract_requirements',
  'corrective_action_plan',
  'assessor_statement',
  'opinion',
  'control_conformity',
  'framework_coverage',
  'evidence_request_status',
  'area_checklists',
  'scan_coverage',
  'retest_results',
  'engagement_overview',
  'attack_narrative',
  'finding_details',
  'social_engineering_results',
  'risk_register',
  'inherent_vs_residual_matrix',
  'treatment_plan',
  'trigger_summary',
  'timeline',
  'root_cause_and_lessons',
] as const;
export const ReportSectionKeySchema = z.enum(ReportSectionKeyValues);
export type ReportSectionKey = z.infer<typeof ReportSectionKeySchema>;
export const ReportSectionKey = ReportSectionKeySchema.enum;

export const SummaryPositionValues = ['FIRST', 'AFTER_SECTIONS'] as const;
export const SummaryPositionSchema = z.enum(SummaryPositionValues);
export type SummaryPosition = z.infer<typeof SummaryPositionSchema>;
export const SummaryPosition = SummaryPositionSchema.enum;

export const FindingSchemeValues = ['RISK_LEVEL', 'CONFORMITY'] as const;
export const FindingSchemeSchema = z.enum(FindingSchemeValues);
export type FindingScheme = z.infer<typeof FindingSchemeSchema>;
export const FindingScheme = FindingSchemeSchema.enum;

export const ProfileFieldTypeValues = [
  'text',
  'enum',
  'list',
  'number',
  'date',
  'dateRange',
  'auditee',
  'frameworkList',
  'rulesOfEngagement',
  'trigger',
] as const;
export const ProfileFieldTypeSchema = z.enum(ProfileFieldTypeValues);
export type ProfileFieldType = z.infer<typeof ProfileFieldTypeSchema>;
export const ProfileFieldType = ProfileFieldTypeSchema.enum;

export const FrameworkKindValues = [
  'STANDARD',
  'ATTESTATION',
  'REGULATION',
  'CONTRACT',
  'CUSTOM',
] as const;
export const FrameworkKindSchema = z.enum(FrameworkKindValues);
export type FrameworkKind = z.infer<typeof FrameworkKindSchema>;
export const FrameworkKind = FrameworkKindSchema.enum;

export const ScheduledAuditKindValues = ['RETEST', 'PERIODIC'] as const;
export const ScheduledAuditKindSchema = z.enum(ScheduledAuditKindValues);
export type ScheduledAuditKind = z.infer<typeof ScheduledAuditKindSchema>;
export const ScheduledAuditKind = ScheduledAuditKindSchema.enum;

export const RetestOutcomeValues = [
  'PENDING',
  'FIXED',
  'PARTIALLY_FIXED',
  'NOT_FIXED',
  'NOT_TESTED',
] as const;
export const RetestOutcomeSchema = z.enum(RetestOutcomeValues);
export type RetestOutcome = z.infer<typeof RetestOutcomeSchema>;
export const RetestOutcome = RetestOutcomeSchema.enum;

export const DeadlineStatusValues = ['ON_TRACK', 'DUE_SOON', 'OVERDUE'] as const;
export const DeadlineStatusSchema = z.enum(DeadlineStatusValues);
export type DeadlineStatus = z.infer<typeof DeadlineStatusSchema>;
export const DeadlineStatus = DeadlineStatusSchema.enum;

export const ScanKindValues = [
  'KNOWN_VULNERABILITIES',
  'WEBSITE_PASSIVE',
  'WEBSITE_ACTIVE',
  'OPEN_PORTS',
  'SIGNED_IN',
] as const;
export const ScanKindSchema = z.enum(ScanKindValues);
export type ScanKind = z.infer<typeof ScanKindSchema>;
export const ScanKind = ScanKindSchema.enum;

export const ScanDayValues = ['MON', 'TUE', 'WED', 'THU', 'FRI', 'SAT', 'SUN'] as const;
export const ScanDaySchema = z.enum(ScanDayValues);
export type ScanDay = z.infer<typeof ScanDaySchema>;
export const ScanDay = ScanDaySchema.enum;
