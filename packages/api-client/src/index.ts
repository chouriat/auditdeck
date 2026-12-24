import {
  type AcceptInvitationInput,
  type ActionStatus,
  type AssignAuditInput,
  type AuditActivityListQuery,
  type AuditCommentListQuery,
  type AuditEvidenceListQuery,
  type AuditeeInput,
  type AuditeeUpdateInput,
  type AuditFindingListQuery,
  type AuditItemGuidance,
  type AuditListQuery,
  type AuditObjective,
  type AuditOpinionRecord,
  type AuditParty,
  type AuditProfilesConfig,
  type AuditRiskMatrixQuery,
  type AuditStatus,
  type AuthorizationInput,
  type CapDeadlineInfo,
  type CapDecision,
  type CloneTemplateInput,
  type ConfirmEvidenceInput,
  type ContactPerson,
  type ControlCoverageSummary,
  type ControlStatus,
  type CorrectiveActionPlanSummary,
  type CreateActionRequestInput,
  type CreateAssetRequestInput,
  type CreateAttackStepRequestInput,
  type CreateAuditCommentInput,
  type CreateAuditInput,
  type CreateCorrectiveActionPlanRequestInput,
  type CreateEvidenceRequestRequestInput,
  type CreateRiskEntryRequestInput,
  type CreateSeCampaignRequestInput,
  type CreateShareLinkRequestInput,
  type CreateTimelineEntryRequestInput,
  type CustomAuditItemCreateInput,
  type Cvss4Metrics,
  type Cvss4Severity,
  type DashboardQuery,
  type DashboardSummary,
  type DecideCorrectiveActionPlanRequestInput,
  type EvidenceRequestStatus,
  type EvidenceRequestSummary,
  type ExternalOwner,
  type FindingClassification,
  type FindingCreateRequestInput,
  type FindingLocation,
  type FindingStatus,
  type FollowUpListQuery,
  type FollowUpWizardPrefill,
  type FrameworkKind,
  type GateControlStatusInput,
  type GateFindingInput,
  type GateRetestItemInput,
  type GateRiskEntryInput,
  type GateSeCampaignInput,
  type HttpMethod,
  type ImportFrameworkInput,
  type ImportTemplateInput,
  type InviteAuditResponderInput,
  type InviteMemberInput,
  type ItemResult,
  type OrgSettings,
  type OrgSettingsUpdateInput,
  type OverrideControlStatusInput,
  type PresignEvidenceRequestInput,
  type ProposedRulesOfEngagementHtmlRequestInput,
  type PublishBlocker,
  type PublishReadiness,
  type PublishWarning,
  type RecordAuditOpinionInput,
  type ReportModel,
  type ResolveAuditProfileInput,
  type ResolvedProfile,
  type RetestOutcome,
  type RetestSourceSnapshot,
  type RiskLevel,
  type RiskMatrix,
  type RiskStatus,
  type RiskTreatment,
  type Role,
  type ScheduledAuditKind,
  type ScopeInput,
  type SeCampaignApproval,
  type SeCampaignMetrics,
  type SeCampaignRates,
  type SeCampaignSummary,
  type SeCampaignType,
  type ShareLinkStatus,
  type TargetIdentifiers,
  type TargetInput,
  type TargetListQuery,
  type TargetTechStack,
  type TargetType,
  type TargetUpdateInput,
  type TemplateContent,
  type TemplateListQuery,
  type TemplateVersionInput,
  type TransitionAuditInput,
  type UpdateActionRequestInput,
  type UpdateAssetRequestInput,
  type UpdateAttackStepRequestInput,
  type UpdateAuditInput,
  type UpdateAuditItemInput,
  type UpdateAuditViewersInput,
  type UpdateEvidenceInput,
  type UpdateEvidenceRequestRequestInput,
  type UpdateFindingInput,
  type UpdateFollowUpInput,
  type UpdateMemberRoleInput,
  type UpdateRetestItemRequestInput,
  type UpdateRiskEntryRequestInput,
  type UpdateSeCampaignRequestInput,
  type UpdateTimelineEntryRequestInput,
  type VerifyFindingRequestInput,
  type PassiveCheckOutcome,
  type PassiveCheckResult,
  type PassiveHostRefusal,
  type RunPassiveChecksInput,
  type ScanBlockerCode,
  type ScanEndReason,
  type ScanHostRefusal,
  type ScannerFormat,
  type ScannerImportRequestInput,
  type AiDraftGenerateInput,
  type AiDraftReviewInput,
  type ScannerImportSkipReason,
  type ScannerName,
  type ScannerSeverity,
  type ScanPlanHost,
  type ScanResultCounts,
  type ScanRunKind,
  type ScanRunStatus,
  type StartScanInput,
} from '@auditdeck/core';

export const API_BASE_PATH = '/api/v1';

export interface ApiErrorPayload {
  readonly code: string;
  readonly message: string;
  readonly fields?: Readonly<Record<string, string>>;
}

export class ApiClientError extends Error {
  public readonly status: number;
  public readonly code: string;
  public readonly fields?: Readonly<Record<string, string>>;

  public constructor(
    status: number,
    code: string,
    message: string,
    fields?: Readonly<Record<string, string>>,
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.status = status;
    this.code = code;
    if (fields !== undefined) {
      this.fields = fields;
    }
  }
}

export interface OrganizationSummaryResponse {
  readonly id: string;
  readonly name: string;
  readonly slug: string;
  readonly createdAt: string;
}

export interface OrganizationSettingsResponse {
  readonly organization: OrganizationSummaryResponse;
  readonly settings: OrgSettings;
}

export interface OrganizationMemberResponse {
  readonly id: string;
  readonly orgId: string;
  readonly userId: string;
  readonly role: Role;
  readonly createdAt: string;
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
    readonly mfaEnabled: boolean;
    readonly createdAt: string;
  };
}

export interface OrganizationInvitationResponse {
  readonly id: string;
  readonly orgId: string;
  readonly email: string;
  readonly role: Role;
  readonly status: string;
  readonly expiresAt: string;
  readonly createdAt: string;
  readonly inviter: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
  };
}

export interface OrganizationMembersListResponse {
  readonly members: readonly OrganizationMemberResponse[];
  readonly invitations: readonly OrganizationInvitationResponse[];
}

export interface AcceptInvitationResponse {
  readonly member: OrganizationMemberResponse;
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
  };
  readonly mfaSetupRequired: boolean;
}

export interface AuditeeResponse {
  readonly id: string;
  readonly orgId: string;
  readonly name: string;
  readonly isSelf: boolean;
  readonly contacts: readonly ContactPerson[];
  readonly targetCount: number;
  readonly auditCount: number;
  readonly createdAt: string;
}

export interface TargetResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly name: string;
  readonly type: TargetType;
  readonly identifiers: TargetIdentifiers;
  readonly environment: string;
  readonly techStack: TargetTechStack | null;
  readonly ownerContact: ContactPerson | null;
  readonly createdAt: string;
}

export interface AuditeeAuditHistoryResponse {
  readonly id: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly createdAt: string;
}

export interface AuditeeDetailResponse {
  readonly auditee: AuditeeResponse;
  readonly targets: readonly TargetResponse[];
  readonly audits: readonly AuditeeAuditHistoryResponse[];
}

export interface TemplateVersionSummaryResponse {
  readonly id: string;
  readonly version: number;
  readonly locked: boolean;
  readonly createdAt: string;
}

export interface TemplateSummaryResponse {
  readonly id: string;
  readonly orgId: string | null;
  readonly isSystem: boolean;
  readonly key: string;
  readonly name: string;
  readonly description: string | null;
  readonly latestVersion: number;
  readonly objectives: readonly AuditObjective[];
  readonly recommendedParties: readonly AuditParty[];
  readonly areaCount: number;
  readonly itemCount: number;
  readonly versions: readonly TemplateVersionSummaryResponse[];
  readonly createdAt: string;
}

export interface TemplateVersionDetailResponse {
  readonly id: string;
  readonly templateId: string;
  readonly version: number;
  readonly locked: boolean;
  readonly content: TemplateContent;
  readonly createdAt: string;
}

export interface TemplateDetailResponse {
  readonly template: TemplateSummaryResponse;
  readonly activeVersion: TemplateVersionDetailResponse;
}

export interface TemplateVersionEnvelopeResponse {
  readonly template: TemplateSummaryResponse;
  readonly version: TemplateVersionDetailResponse;
}

export interface ExportedTemplateYamlResponse {
  readonly yaml: string;
  readonly fileName: string;
}

export interface FrameworkCatalogSummaryResponse {
  readonly id: string;
  readonly orgId: string | null;
  readonly isSystem: boolean;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly controlCount: number;
}

export interface FrameworkControlResponse {
  readonly id: string;
  readonly frameworkId: string;
  readonly controlId: string;
  readonly controlRef: string;
  readonly title: string;
}

export interface FrameworkCatalogDetailResponse {
  readonly framework: FrameworkCatalogSummaryResponse;
  readonly controls: readonly FrameworkControlResponse[];
}

export interface ImportedFrameworksResponse {
  readonly frameworks: readonly FrameworkCatalogDetailResponse[];
}

export interface AuditControlMappedItemResponse {
  readonly id: string;
  readonly itemKey: string;
  readonly areaKey: string;
  readonly templateKey: string | null;
  readonly title: string;
  readonly result: ItemResult;
}

export interface AuditControlStatusResponse {
  readonly id: string;
  readonly controlStatusId: string;
  readonly frameworkControlId: string;
  readonly frameworkId: string;
  readonly frameworkKey: string;
  readonly controlId: string;
  readonly controlRef: string;
  readonly title: string;
  readonly mappedItems: readonly AuditControlMappedItemResponse[];
  readonly derivedStatus: ControlStatus;
  readonly overrideStatus: ControlStatus | null;
  readonly overrideJustification: string | null;
  readonly overriddenBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly effectiveStatus: ControlStatus;
}

export interface AuditFrameworkControlsResponse {
  readonly id: string;
  readonly key: string;
  readonly name: string;
  readonly kind: FrameworkKind;
  readonly version: number;
  readonly coverage: ControlCoverageSummary;
  readonly controls: readonly AuditControlStatusResponse[];
}

export interface AuditControlsEnvelopeResponse {
  readonly auditId: string;
  readonly frameworks: readonly AuditFrameworkControlsResponse[];
  readonly overallCoverage: ControlCoverageSummary;
  readonly gateSnapshot: AuditGateSnapshotResponse;
  readonly readiness: PublishReadiness;
}

export interface OverrideAuditControlResponse extends AuditControlsEnvelopeResponse {
  readonly control: AuditControlStatusResponse;
}

export interface AuditSummaryResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  }>;
  readonly itemCount: number;
  readonly createdAt: string;
}

export interface AuditFollowUpOriginResponse {
  readonly followUpId: string;
  readonly kind: ScheduledAuditKind;
  readonly sourceAuditId: string | null;
  readonly sourceAuditTitle: string | null;
  readonly priorFailedItemKeys: readonly string[];
}

export interface AuditDetailResponse extends AuditSummaryResponse {
  readonly leadEmail: string;
  readonly partyDetails: Readonly<Record<string, unknown>>;
  readonly objectiveDetails: Readonly<Record<string, unknown>>;
  readonly opinion: AuditOpinionRecord | null;
  readonly opinionDecidedBy?: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly scope: ScopeInput;
  readonly authorization: AuthorizationInput | null;
  readonly methodology: string | null;
  readonly toolsUsed: readonly string[];
  readonly startedAt: string | null;
  readonly publishedAt: string | null;
  readonly closedAt: string | null;
  readonly templates: ReadonlyArray<{
    readonly templateVersionId: string;
    readonly templateId: string;
    readonly key: string;
    readonly name: string;
    readonly version: number;
    readonly sortOrder: number;
    readonly content: TemplateContent;
  }>;
  readonly frameworks: ReadonlyArray<{
    readonly id: string;
    readonly key: string;
    readonly name: string;
    readonly kind: FrameworkKind;
    readonly version: number;
  }>;
  readonly assignees: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly email: string;
  }>;
  readonly findingCount: number;
  readonly actionCount: number;
  readonly followUpOrigin?: AuditFollowUpOriginResponse | null;
}

export interface AuditGateSnapshotResponse {
  readonly findings: readonly GateFindingInput[];
  readonly controlStatuses: readonly GateControlStatusInput[];
  readonly riskEntries: readonly GateRiskEntryInput[];
  readonly seCampaigns: readonly GateSeCampaignInput[];
  readonly retestItems?: readonly GateRetestItemInput[];
  readonly summaryOverviewIsAiDraft?: boolean;
  readonly hasReviewedSummaryOverview?: boolean;
}

export interface AuditDetailEnvelopeResponse {
  readonly audit: AuditDetailResponse;
  readonly profile: ResolvedProfile;
  readonly readiness: PublishReadiness;
  readonly gateSnapshot: AuditGateSnapshotResponse;
}

export interface AssignableMemberResponse {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly role: Role;
}

export interface AuditItemResponse {
  readonly id: string;
  readonly auditId: string;
  readonly templateKey: string | null;
  readonly areaKey: string;
  readonly itemKey: string;
  readonly title: string;
  readonly guidance: AuditItemGuidance;
  readonly isCustom: boolean;
  readonly result: ItemResult;
  readonly notes: string | null;
  readonly testedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly testedAt: string | null;
  readonly sortOrder: number;
  readonly evidenceCount: number;
  readonly commentCount: number;
  readonly findingCount: number;
}

export interface AuditCommentResponse {
  readonly id: string;
  readonly auditId: string;
  readonly auditItemId: string | null;
  readonly auditItem: {
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
  } | null;
  readonly findingId: string | null;
  readonly finding: {
    readonly id: string;
    readonly code: string;
  } | null;
  readonly author: {
    readonly id: string;
    readonly name: string;
  };
  readonly body: string;
  readonly createdAt: string;
}

export interface AuditActivityEntryResponse {
  readonly id: string;
  readonly action: string;
  readonly entityType: string;
  readonly entityId: string;
  readonly actor: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly meta: Readonly<Record<string, unknown>>;
  readonly createdAt: string;
}

export interface AuditEvidenceResponse {
  readonly id: string;
  readonly auditId: string;
  readonly auditItemId: string | null;
  readonly auditItem: {
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
  } | null;
  readonly findingId: string | null;
  readonly finding: {
    readonly id: string;
    readonly code: string;
  } | null;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly uploadedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly createdAt: string;
}

export interface PresignEvidenceResponse {
  readonly uploadUrl: string;
  readonly uploadMethod: 'PUT';
  readonly uploadHeaders: Readonly<Record<string, string>>;
  readonly uploadToken: string;
  readonly canonicalContentType: string;
  readonly expiresInSeconds: number;
}

export interface EvidenceDownloadUrlResponse {
  readonly downloadUrl: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly expiresInSeconds: number;
}

export interface FindingLatestRetestResponse {
  readonly retestItemId: string;
  readonly retestAuditId: string;
  readonly retestAuditTitle: string;
  readonly retestAuditStatus: AuditStatus;
  readonly outcome: RetestOutcome;
  readonly testedAt: string | null;
  readonly appliedAt: string | null;
}

export interface AuditFindingResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly affectedAsset: string | null;
  readonly areaKey: string;
  readonly linkedItemIds: readonly string[];
  readonly linkedItems: ReadonlyArray<{
    readonly id: string;
    readonly itemKey: string;
    readonly areaKey: string;
    readonly title: string;
  }>;
  readonly likelihood: number;
  readonly impact: number;
  readonly riskScore: number;
  readonly riskLevel: RiskLevel;
  readonly cvssVector: string | null;
  readonly cvssScore: number | null;
  readonly cvssSeverity: Cvss4Severity | null;
  readonly cweId: string | null;
  readonly affectedLocations: readonly FindingLocation[];
  readonly proofRequest: string | null;
  readonly proofResponse: string | null;
  readonly classification: FindingClassification | null;
  readonly sharedWithAuditee: boolean;
  readonly stepsToReproduce: string | null;
  readonly remediation: string | null;
  /** FR-82: remediation is an unreviewed AI draft (absent from servers before 8.3). */
  readonly remediationIsAiDraft?: boolean;
  readonly references: readonly string[];
  readonly status: FindingStatus;
  readonly manuallyVerified: boolean;
  readonly verifiedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly internalOnly: boolean;
  /** The scanner that reported it (absent from servers before 11.4). */
  readonly scanner?: ScannerName | null;
  readonly evidenceCount: number;
  readonly commentCount: number;
  readonly latestRetest?: FindingLatestRetestResponse | null;
  readonly createdAt: string;
}

export interface RetestItemLinkedEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface RetestSourceSnapshotResponse extends RetestSourceSnapshot {
  readonly cvssSeverity: Cvss4Severity | null;
}

export interface RetestItemResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly sourceFindingId: string | null;
  readonly sourceSnapshot: RetestSourceSnapshotResponse;
  readonly outcome: RetestOutcome;
  readonly notes: string | null;
  readonly evidenceIds: readonly string[];
  readonly evidence: readonly RetestItemLinkedEvidenceResponse[];
  readonly testedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly testedAt: string | null;
  readonly appliedAt: string | null;
  readonly createdAt: string;
}

export interface AuditRetestItemsListResponse {
  readonly auditId: string;
  readonly items: readonly RetestItemResponse[];
}

export interface RetestItemMutationResponse {
  readonly item: RetestItemResponse;
}

export interface VerifyFindingResponse {
  readonly finding: AuditFindingResponse;
  readonly comment: AuditCommentResponse | null;
}

export interface AuditRiskMatrixResponse {
  readonly auditId: string;
  readonly matrix: RiskMatrix;
  readonly totalOpenFindings: number;
  readonly totalAllFindings: number;
  readonly openByLevel: Readonly<Record<RiskLevel, number>>;
}

export interface AuditRiskRegisterMatrixResponse {
  readonly auditId: string;
  readonly kind: 'inherent' | 'residual';
  readonly appetite: number;
  readonly matrix: RiskMatrix;
  readonly totalRisks: number;
  readonly aboveAppetiteCount: number;
  readonly byLevel: Readonly<Record<RiskLevel, number>>;
}

export interface AssetResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditeeId: string;
  readonly name: string;
  readonly type: string;
  readonly owner: string | null;
  readonly confidentiality: number;
  readonly integrity: number;
  readonly availability: number;
}

export interface RiskEntryFindingSummaryResponse {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly status: FindingStatus;
}

export interface RiskEntryResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly code: string;
  readonly title: string;
  readonly assetIds: readonly string[];
  readonly assets: readonly Omit<AssetResponse, 'orgId' | 'auditeeId'>[];
  readonly threat: string;
  readonly vulnerability: string;
  readonly existingControls: string | null;
  readonly inherentLikelihood: number;
  readonly inherentImpact: number;
  readonly inherentScore: number;
  readonly inherentLevel: RiskLevel;
  readonly residualLikelihood: number;
  readonly residualImpact: number;
  readonly residualScore: number;
  readonly residualLevel: RiskLevel;
  readonly aboveAppetite: boolean;
  readonly treatment: RiskTreatment | null;
  readonly treatmentDetails: string | null;
  readonly ownerName: string | null;
  readonly dueDate: string | null;
  readonly acceptedById: string | null;
  readonly acceptedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly acceptedByRole: Role | null;
  readonly acceptedByExternal: string | null;
  readonly acceptedAt: string | null;
  readonly status: RiskStatus;
  readonly findingIds: readonly string[];
  readonly findings: readonly RiskEntryFindingSummaryResponse[];
}

export interface AuditRisksListResponse {
  readonly auditId: string;
  readonly auditeeId: string;
  readonly riskAppetite: number;
  readonly risks: readonly RiskEntryResponse[];
}

export interface RiskEntryMutationResponse {
  readonly risk: RiskEntryResponse;
  readonly risks: readonly RiskEntryResponse[];
  readonly riskAppetite: number;
  readonly gateRiskEntries: readonly GateRiskEntryInput[];
}

export interface DeleteRiskEntryResponse {
  readonly deleted: true;
  readonly risks: readonly RiskEntryResponse[];
  readonly riskAppetite: number;
  readonly gateRiskEntries: readonly GateRiskEntryInput[];
}

export interface CreateActionsFromRisksResponse {
  readonly created: readonly AuditActionResponse[];
  readonly actions: readonly AuditActionResponse[];
  readonly createdCount: number;
  readonly skippedCoveredRiskCount: number;
}

export interface TimelineEntryEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly createdAt: string;
}

export interface TimelineEntryResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly at: string;
  readonly description: string;
  readonly source: string | null;
  readonly evidenceIds: readonly string[];
  readonly evidence: readonly TimelineEntryEvidenceResponse[];
}

export interface TimelineEntryMutationResponse {
  readonly entry: TimelineEntryResponse;
  readonly entries: readonly TimelineEntryResponse[];
}

export interface DeleteTimelineEntryResponse {
  readonly deleted: true;
  readonly entries: readonly TimelineEntryResponse[];
}

export interface AuditActionLinkedFindingResponse {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly status: FindingStatus;
}

export interface AuditActionResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly title: string;
  readonly description: string | null;
  readonly ownerUserId: string | null;
  readonly ownerUser: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly ownerExternal: ExternalOwner | null;
  readonly ownerName: string | null;
  readonly dueDate: string;
  readonly resources: string | null;
  readonly status: ActionStatus;
  readonly linkedFindingIds?: readonly string[];
  readonly linkedFindingCodes: readonly string[];
  readonly linkedFindings: readonly AuditActionLinkedFindingResponse[];
  readonly createdAt: string;
}

export interface GenerateAuditActionsResponse {
  readonly created: readonly AuditActionResponse[];
  readonly actions: readonly AuditActionResponse[];
  readonly createdCount: number;
  readonly skippedCoveredFindingCount: number;
}

export interface ActionOwnerMemberResponse {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly role: Role;
}

export interface ScheduledAuditResponse {
  readonly id: string;
  readonly orgId: string;
  readonly kind: ScheduledAuditKind;
  readonly dueDate: string;
  readonly targetId: string;
  readonly target: {
    readonly id: string;
    readonly auditeeId: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  };
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  }>;
  readonly sourceAuditId: string | null;
  readonly sourceAudit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
    readonly auditeeId: string;
  } | null;
  readonly createdAuditId: string | null;
  readonly createdAudit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
  } | null;
  readonly createdAt: string;
}

export interface FollowUpDetailResponse {
  readonly followUp: ScheduledAuditResponse;
  readonly prefill: FollowUpWizardPrefill;
}

export interface ReportSnapshotSummaryResponse {
  readonly id: string;
  readonly auditId: string;
  readonly version: number;
  readonly publishedAt: string;
  readonly publishedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly pdfReady: boolean;
  readonly markdownDownloadUrl: string;
  readonly pdfDownloadUrl: string;
}

export interface AuditReportPreviewResponse {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly publishedAt: string | null;
  readonly model: ReportModel;
  readonly markdown: string;
  readonly publishBlockers: readonly PublishBlocker[];
  readonly publishWarnings: readonly PublishWarning[];
  readonly canPublish: boolean;
  readonly snapshots: readonly ReportSnapshotSummaryResponse[];
  readonly followUps?: readonly ScheduledAuditResponse[];
}

export interface PublishAuditReportResponse {
  readonly snapshot: ReportSnapshotSummaryResponse;
  readonly auditStatus: AuditStatus;
  readonly previousStatus: AuditStatus;
  readonly publishedAt: string;
  readonly model: ReportModel;
  readonly markdown: string;
  readonly snapshots: readonly ReportSnapshotSummaryResponse[];
  readonly followUps?: readonly ScheduledAuditResponse[];
}

export interface ShareLinkSummaryResponse {
  readonly id: string;
  readonly reportId: string;
  readonly auditId: string;
  readonly reportVersion: number;
  readonly status: ShareLinkStatus;
  readonly expiresAt: string;
  readonly revokedAt: string | null;
  readonly createdAt: string;
}

export interface CreatedShareLinkResponse {
  readonly shareLink: ShareLinkSummaryResponse;
  readonly token: string;
  readonly shareUrl: string;
}

export interface PublicSharedReportResponse {
  readonly organizationName: string;
  readonly reportId: string;
  readonly version: number;
  readonly publishedAt: string;
  readonly expiresAt: string;
  readonly model: ReportModel;
  readonly markdown: string;
  readonly markdownDownloadUrl: string;
  readonly pdfDownloadUrl: string;
}

export interface AuditViewerMemberOptionResponse {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
  readonly shared: boolean;
}

export interface AuditViewersEnvelopeResponse {
  readonly auditId: string;
  readonly sharedViewerUserIds: readonly string[];
  readonly viewerMembers: readonly AuditViewerMemberOptionResponse[];
}

export interface ViewerPortalEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly createdAt: string;
  readonly findingCode: string | null;
  readonly itemKey: string | null;
}

export interface ViewerPortalActionResponse {
  readonly id: string;
  readonly auditId: string;
  readonly auditTitle: string;
  readonly title: string;
  readonly description: string | null;
  readonly ownerName: string | null;
  readonly dueDate: string;
  readonly resources: string | null;
  readonly status: ActionStatus;
  readonly linkedFindingCodes: readonly string[];
  readonly assignedToMe: boolean;
  readonly canUpdateStatus: boolean;
}

export interface ViewerPortalAuditSummaryResponse {
  readonly auditId: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly publishedAt: string | null;
  readonly auditee: {
    readonly id: string;
    readonly name: string;
    readonly isSelf: boolean;
  };
  readonly latestSnapshot: ReportSnapshotSummaryResponse | null;
  readonly actionCount: number;
  readonly openActionCount: number;
  readonly assignedToMeCount: number;
}

export interface ViewerPortalOverviewResponse {
  readonly sharedAudits: readonly ViewerPortalAuditSummaryResponse[];
  readonly actions: readonly ViewerPortalActionResponse[];
}

export interface ViewerPortalAuditDetailResponse {
  readonly audit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly publishedAt: string | null;
    readonly auditee: {
      readonly id: string;
      readonly name: string;
      readonly isSelf: boolean;
    };
  };
  readonly latestSnapshot: ReportSnapshotSummaryResponse;
  readonly snapshots: readonly ReportSnapshotSummaryResponse[];
  readonly model: ReportModel;
  readonly markdown: string;
  readonly actions: readonly ViewerPortalActionResponse[];
  readonly publicEvidence: readonly ViewerPortalEvidenceResponse[];
}

export interface AuditResponderResponse {
  readonly userId: string;
  readonly name: string;
  readonly email: string;
}

export interface AuditResponderInvitationResponse {
  readonly id: string;
  readonly email: string;
  readonly status: string;
  readonly expiresAt: string;
  readonly inviter: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
}

export interface AuditRespondersListResponse {
  readonly auditId: string;
  readonly responders: readonly AuditResponderResponse[];
  readonly pendingInvitations: readonly AuditResponderInvitationResponse[];
}

export interface InviteAuditResponderResponse {
  readonly kind: 'attached_existing_responder' | 'invited';
  readonly alreadyAttached?: boolean;
  readonly responder: AuditResponderResponse | null;
  readonly invitation: AuditResponderInvitationResponse | null;
}

export interface RemoveAuditResponderResponse {
  readonly deleted: true;
  readonly kind: 'removed_responder' | 'canceled_invitation';
}

export interface EvidenceRequestEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly sha256: string;
  readonly internalOnly: boolean;
  readonly uploadedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly createdAt: string;
}

export interface EvidenceRequestResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly title: string;
  readonly description: string | null;
  readonly controlRefs: readonly string[];
  readonly auditItemIds: readonly string[];
  readonly requestedFromUserId: string | null;
  readonly requestedFromUser: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  } | null;
  readonly requestedFromName: string | null;
  readonly dueDate: string | null;
  readonly status: EvidenceRequestStatus;
  readonly evidence: readonly EvidenceRequestEvidenceResponse[];
  readonly createdAt: string;
}

export interface AuditEvidenceRequestsListResponse {
  readonly auditId: string;
  readonly summary: EvidenceRequestSummary;
  readonly evidenceRequests: readonly EvidenceRequestResponse[];
}

export interface CorrectiveActionPlanResponse {
  readonly id: string;
  readonly orgId: string;
  readonly findingId: string;
  readonly auditId: string;
  readonly findingCode: string;
  readonly findingTitle: string;
  readonly findingRiskLevel: RiskLevel;
  readonly findingRiskScore: number;
  readonly findingClassification: FindingClassification | null;
  readonly findingStatus: FindingStatus;
  readonly submittedBy: {
    readonly id: string;
    readonly name: string;
  };
  readonly plannedAction: string;
  readonly ownerName: string;
  readonly targetDate: string;
  readonly comment: string | null;
  readonly decision: CapDecision;
  readonly decisionComment: string | null;
  readonly decidedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly createdAt: string;
}

export interface FindingCorrectiveActionPlansListResponse {
  readonly findingId: string;
  readonly correctiveActionPlans: readonly CorrectiveActionPlanResponse[];
}

export interface AuditCorrectiveActionPlansListResponse {
  readonly auditId: string;
  readonly deadline: CapDeadlineInfo;
  readonly summary: CorrectiveActionPlanSummary;
  readonly correctiveActionPlans: readonly CorrectiveActionPlanResponse[];
}

export interface DecideCorrectiveActionPlanResponse {
  readonly correctiveActionPlan: CorrectiveActionPlanResponse;
  readonly createdAction: AuditActionResponse | null;
}

export interface AttackStepLinkedFindingResponse {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
}

export interface AttackStepLinkedEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface AttackStepResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly order: number;
  readonly at: string | null;
  readonly description: string;
  readonly findingIds: readonly string[];
  readonly evidenceIds: readonly string[];
  readonly findings: readonly AttackStepLinkedFindingResponse[];
  readonly evidence: readonly AttackStepLinkedEvidenceResponse[];
}

export interface AuditAttackStepsListResponse {
  readonly auditId: string;
  readonly steps: readonly AttackStepResponse[];
}

export interface AttackStepMutationResponse {
  readonly step: AttackStepResponse;
  readonly steps: readonly AttackStepResponse[];
}

export interface DeleteAttackStepResponse {
  readonly deleted: true;
  readonly steps: readonly AttackStepResponse[];
}

export interface SeCampaignApprovalEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly internalOnly: boolean;
}

export interface SeCampaignResponse {
  readonly id: string;
  readonly orgId: string;
  readonly auditId: string;
  readonly type: SeCampaignType;
  readonly isApproved: boolean;
  readonly approval: SeCampaignApproval | null;
  readonly approvalEvidence: SeCampaignApprovalEvidenceResponse | null;
  readonly startAt: string | null;
  readonly endAt: string | null;
  readonly populationSize: number;
  readonly metrics: SeCampaignMetrics | null;
  readonly rates: SeCampaignRates | null;
  readonly notes: string | null;
}

export interface AuditSeCampaignsListResponse {
  readonly auditId: string;
  readonly summary: SeCampaignSummary;
  readonly campaigns: readonly SeCampaignResponse[];
  readonly gateSeCampaigns: readonly GateSeCampaignInput[];
}

export interface SeCampaignMutationResponse {
  readonly campaign: SeCampaignResponse;
  readonly summary: SeCampaignSummary;
  readonly campaigns: readonly SeCampaignResponse[];
  readonly gateSeCampaigns: readonly GateSeCampaignInput[];
}

export interface DeleteSeCampaignResponse {
  readonly deleted: true;
  readonly summary: SeCampaignSummary;
  readonly campaigns: readonly SeCampaignResponse[];
  readonly gateSeCampaigns: readonly GateSeCampaignInput[];
}

export interface ResponderPortalSharedFindingEvidenceResponse {
  readonly id: string;
  readonly fileName: string;
  readonly contentType: string;
  readonly size: number;
  readonly createdAt: string;
}

export interface ResponderPortalSharedFindingResponse {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly description: string;
  readonly affectedAsset: string | null;
  readonly areaKey: string;
  readonly riskLevel: RiskLevel;
  readonly riskScore: number;
  readonly cvssVector?: string | null;
  readonly cvssScore?: number | null;
  readonly cvssSeverity?: Cvss4Severity | null;
  readonly cweId?: string | null;
  readonly affectedLocations?: readonly FindingLocation[];
  readonly stepsToReproduce?: string | null;
  readonly proofRequest?: string | null;
  readonly proofResponse?: string | null;
  readonly classification: FindingClassification | null;
  readonly remediation: string | null;
  readonly status: FindingStatus;
  readonly evidence: readonly ResponderPortalSharedFindingEvidenceResponse[];
  readonly correctiveActionPlans?: readonly CorrectiveActionPlanResponse[];
  readonly createdAt: string;
}

export interface ResponderPortalAuditSummaryResponse {
  readonly auditId: string;
  readonly title: string;
  readonly status: AuditStatus;
  readonly party: AuditParty;
  readonly objectives: readonly AuditObjective[];
  readonly auditee: {
    readonly id: string;
    readonly name: string;
  };
  readonly lead: {
    readonly id: string;
    readonly name: string;
  };
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly type: TargetType;
    readonly environment: string;
  }>;
  readonly evidenceRequestSummary: EvidenceRequestSummary;
  readonly sharedFindingsCount: number;
  readonly createdAt: string;
}

export interface ResponderPortalOverviewResponse {
  readonly organizationName: string;
  readonly responder: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
  readonly audits: readonly ResponderPortalAuditSummaryResponse[];
}

export interface ResponderPortalAuditDetailResponse {
  readonly organizationName: string;
  readonly responder: {
    readonly id: string;
    readonly name: string;
    readonly email: string;
  };
  readonly audit: {
    readonly id: string;
    readonly title: string;
    readonly status: AuditStatus;
    readonly party: AuditParty;
    readonly objectives: readonly AuditObjective[];
    readonly auditee: {
      readonly id: string;
      readonly name: string;
    };
    readonly lead: {
      readonly id: string;
      readonly name: string;
    };
    readonly targets: ReadonlyArray<{
      readonly id: string;
      readonly name: string;
      readonly type: TargetType;
      readonly environment: string;
    }>;
    readonly canUploadResponses: boolean;
    readonly canSubmitCaps?: boolean;
    readonly capDeadline?: CapDeadlineInfo | null;
  };
  readonly summary: EvidenceRequestSummary;
  readonly evidenceRequests: readonly EvidenceRequestResponse[];
  readonly sharedFindings: readonly ResponderPortalSharedFindingResponse[];
}

export type DashboardSummaryResponse = DashboardSummary;

export interface ApiClientOptions {
  readonly baseUrl?: string;
  readonly fetchImpl?: typeof fetch;
  readonly getAuthToken?: () => string | null | Promise<string | null>;
  /**
   * Fetch credentials mode. The web app keeps the default `same-origin` (session cookie); the
   * mobile app passes `omit` so the native cookie jar is never used (PLAN 9.4).
   */
  readonly credentials?: RequestCredentials;
}

/** `GET /api/v1/me`: the signed-in user, active organization and membership. */
export interface MeResponse {
  readonly user: {
    readonly id: string;
    readonly email: string;
    readonly name: string;
    readonly mfaEnabled: boolean;
    readonly mfaRequired: boolean;
  };
  readonly organization: {
    readonly id: string;
    readonly name: string;
    readonly slug: string;
  };
  readonly membership: {
    readonly id: string;
    readonly role: Role;
  };
}

export interface ScannerImportEntryResponse {
  readonly fingerprint: string;
  readonly scanner: ScannerName;
  readonly ruleId: string;
  readonly title: string;
  readonly severity: ScannerSeverity;
  readonly instanceCount: number;
  readonly areaKey: string | null;
  readonly riskLevel: RiskLevel | null;
  readonly skip: ScannerImportSkipReason | 'not_selected' | null;
  readonly duplicateOf: string | null;
  readonly createdFindingCode: string | null;
}

export interface ScannerImportResponse {
  readonly format: ScannerFormat;
  readonly scanner: string;
  readonly dryRun: boolean;
  readonly entries: readonly ScannerImportEntryResponse[];
  readonly createdCount: number;
  readonly skippedCount: number;
  readonly evidenceId: string | null;
}

export interface AiDraftFindingResponse {
  readonly id: string;
  readonly code: string;
  readonly title: string;
  readonly riskLevel: RiskLevel;
  readonly status: string;
  readonly remediation: string | null;
  readonly remediationIsAiDraft: boolean;
}

/** FR-82: AI-drafted report text for one audit. */
export interface AiDraftStateResponse {
  readonly available: boolean;
  readonly unavailableReason: 'org_setting_off' | 'not_configured' | null;
  readonly editable: boolean;
  readonly canEditSummary: boolean;
  readonly canEditRemediation: boolean;
  readonly summaryOverview: string | null;
  readonly summaryOverviewIsAiDraft: boolean;
  readonly findings: readonly AiDraftFindingResponse[];
}

export interface PassiveCheckRunResponse {
  readonly ranAt: string;
  readonly hosts: readonly string[];
  readonly refusedHosts: readonly PassiveHostRefusal[];
  readonly results: readonly PassiveCheckResult[];
  readonly items: ReadonlyArray<{
    readonly itemId: string;
    readonly itemKey: string;
    readonly previousResult: ItemResult;
    readonly result: ItemResult;
    readonly evidenceId: string;
    readonly counts: Readonly<Record<PassiveCheckOutcome, number>>;
  }>;
  readonly unmatchedItemKeys: readonly string[];
}

export interface ScanOptionResponse {
  readonly kind: ScanRunKind;
  readonly ready: boolean;
  readonly blocker: ScanBlockerCode | null;
  readonly message: string | null;
  readonly hosts: readonly ScanPlanHost[];
  readonly refusedHosts: readonly ScanHostRefusal[];
  readonly requestsPerSecond: number | null;
  readonly deadline: string | null;
  readonly signedIn: { readonly ready: boolean; readonly message: string | null } | null;
}

export interface ScanRunResponse {
  readonly id: string;
  readonly kind: ScanRunKind;
  readonly status: ScanRunStatus;
  readonly endReason: ScanEndReason | null;
  readonly endMessage: string | null;
  readonly partial: boolean;
  readonly signedIn: boolean;
  readonly target: { readonly id: string; readonly name: string; readonly environment: string };
  readonly startedBy: { readonly id: string; readonly name: string } | null;
  readonly stopRequestedBy: { readonly id: string; readonly name: string } | null;
  readonly hosts: readonly ScanPlanHost[];
  readonly requestsPerSecond: number;
  readonly deadline: string;
  readonly requestCount: number | null;
  readonly toolVersions: Readonly<Record<string, string>>;
  readonly resolvedAddresses: Readonly<Record<string, readonly string[]>>;
  readonly evidenceId: string | null;
  readonly scanner: ScannerName;
  readonly counts: ScanResultCounts | null;
  readonly countsMessage: string | null;
  readonly queuedAt: string;
  readonly startedAt: string | null;
  readonly endedAt: string | null;
}

/** Built-in scanning on one audit: what can be started, and every run so far. */
export interface AuditScansResponse {
  readonly auditId: string;
  readonly enabled: boolean;
  readonly canStart: boolean;
  readonly canStop: boolean;
  readonly blocker: { readonly code: ScanBlockerCode; readonly message: string } | null;
  readonly terms: {
    readonly forbiddenTechniques: readonly string[];
    readonly testingWindows: string | null;
    readonly stopConditions: string | null;
    readonly thirdPartyPermission: string | null;
    readonly unreadableScopeLines: readonly string[];
    readonly signedBy: string | null;
    readonly signedDate: string | null;
    readonly documentEvidenceId: string | null;
  } | null;
  readonly targets: ReadonlyArray<{
    readonly id: string;
    readonly name: string;
    readonly environment: string;
    readonly options: readonly ScanOptionResponse[];
  }>;
  readonly runs: readonly ScanRunResponse[];
}

export function createApiClient(options?: ApiClientOptions) {
  const baseUrl = (options?.baseUrl ?? API_BASE_PATH).replace(/\/+$/, '');
  const fetchImpl = options?.fetchImpl ?? ((...args: Parameters<typeof fetch>) => fetch(...args));

  async function request<TResponse>(
    path: string,
    init?: {
      readonly method?: 'GET' | 'POST' | 'PATCH' | 'PUT' | 'DELETE';
      readonly body?: unknown;
    },
  ): Promise<TResponse> {
    const headers = new Headers({
      Accept: 'application/json',
    });

    if (init?.body !== undefined) {
      headers.set('Content-Type', 'application/json');
    }

    if (options?.getAuthToken) {
      const token = await options.getAuthToken();
      if (token && token.trim().length > 0) {
        headers.set('Authorization', `Bearer ${token.trim()}`);
      }
    }

    const response = await fetchImpl(`${baseUrl}${path}`, {
      method: init?.method ?? 'GET',
      headers,
      credentials: options?.credentials ?? 'same-origin',
      ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });

    let parsedBody: unknown = null;
    const rawText = await response.text();
    if (rawText.trim().length > 0) {
      try {
        parsedBody = JSON.parse(rawText) as unknown;
      } catch {
        parsedBody = null;
      }
    }

    if (!response.ok) {
      const errEnvelope =
        typeof parsedBody === 'object' && parsedBody !== null && 'error' in parsedBody
          ? (parsedBody as { error?: unknown }).error
          : null;
      const errObj =
        typeof errEnvelope === 'object' && errEnvelope !== null
          ? (errEnvelope as Partial<ApiErrorPayload>)
          : null;

      throw new ApiClientError(
        response.status,
        typeof errObj?.code === 'string' ? errObj.code : 'REQUEST_FAILED',
        typeof errObj?.message === 'string'
          ? errObj.message
          : `Request failed with status ${response.status}`,
        errObj?.fields,
      );
    }

    return parsedBody as TResponse;
  }

  async function requestText(
    path: string,
    init?: {
      readonly method?: 'GET' | 'POST';
      readonly body?: unknown;
      readonly accept?: string;
    },
  ): Promise<string> {
    const headers = new Headers({
      Accept: init?.accept ?? 'text/html, application/json',
    });

    if (init?.body !== undefined) {
      headers.set('Content-Type', 'application/json');
    }

    if (options?.getAuthToken) {
      const token = await options.getAuthToken();
      if (token && token.trim().length > 0) {
        headers.set('Authorization', `Bearer ${token.trim()}`);
      }
    }

    const response = await fetchImpl(`${baseUrl}${path}`, {
      method: init?.method ?? 'GET',
      headers,
      credentials: options?.credentials ?? 'same-origin',
      ...(init?.body !== undefined ? { body: JSON.stringify(init.body) } : {}),
    });

    const rawText = await response.text();
    if (!response.ok) {
      let parsedBody: unknown = null;
      if (rawText.trim().length > 0) {
        try {
          parsedBody = JSON.parse(rawText) as unknown;
        } catch {
          parsedBody = null;
        }
      }
      const errEnvelope =
        typeof parsedBody === 'object' && parsedBody !== null && 'error' in parsedBody
          ? (parsedBody as { error?: unknown }).error
          : null;
      const errObj =
        typeof errEnvelope === 'object' && errEnvelope !== null
          ? (errEnvelope as Partial<ApiErrorPayload>)
          : null;

      throw new ApiClientError(
        response.status,
        typeof errObj?.code === 'string' ? errObj.code : 'REQUEST_FAILED',
        typeof errObj?.message === 'string'
          ? errObj.message
          : `Request failed with status ${response.status}`,
        errObj?.fields,
      );
    }

    return rawText;
  }

  return {
    me: {
      get(): Promise<MeResponse> {
        return request<MeResponse>('/me');
      },
    },
    org: {
      getSettings(): Promise<OrganizationSettingsResponse> {
        return request<OrganizationSettingsResponse>('/org/settings');
      },
      updateSettings(input: OrgSettingsUpdateInput): Promise<OrganizationSettingsResponse> {
        return request<OrganizationSettingsResponse>('/org/settings', {
          method: 'PATCH',
          body: input,
        });
      },
      listMembers(): Promise<OrganizationMembersListResponse> {
        return request<OrganizationMembersListResponse>('/org/members');
      },
      inviteMember(
        input: InviteMemberInput,
      ): Promise<{ readonly invitation: OrganizationInvitationResponse }> {
        return request<{ readonly invitation: OrganizationInvitationResponse }>('/org/members', {
          method: 'POST',
          body: input,
        });
      },
      updateMemberRole(
        membershipId: string,
        input: UpdateMemberRoleInput,
      ): Promise<{ readonly member: OrganizationMemberResponse }> {
        return request<{ readonly member: OrganizationMemberResponse }>(
          `/org/members/${encodeURIComponent(membershipId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      removeMember(membershipId: string): Promise<{ readonly deleted: true }> {
        return request<{ readonly deleted: true }>(
          `/org/members/${encodeURIComponent(membershipId)}`,
          {
            method: 'DELETE',
          },
        );
      },
      cancelInvitation(invitationId: string): Promise<{ readonly canceled: true }> {
        return request<{ readonly canceled: true }>(
          `/org/invitations/${encodeURIComponent(invitationId)}`,
          {
            method: 'DELETE',
          },
        );
      },
      acceptInvitation(input: AcceptInvitationInput): Promise<AcceptInvitationResponse> {
        return request<AcceptInvitationResponse>('/org/invitations/accept', {
          method: 'POST',
          body: input,
        });
      },
    },
    auditees: {
      list(): Promise<{ readonly auditees: readonly AuditeeResponse[] }> {
        return request<{ readonly auditees: readonly AuditeeResponse[] }>('/auditees');
      },
      get(auditeeId: string): Promise<AuditeeDetailResponse> {
        return request<AuditeeDetailResponse>(`/auditees/${encodeURIComponent(auditeeId)}`);
      },
      create(input: AuditeeInput): Promise<{ readonly auditee: AuditeeResponse }> {
        return request<{ readonly auditee: AuditeeResponse }>('/auditees', {
          method: 'POST',
          body: input,
        });
      },
      update(
        auditeeId: string,
        input: AuditeeUpdateInput,
      ): Promise<{ readonly auditee: AuditeeResponse }> {
        return request<{ readonly auditee: AuditeeResponse }>(
          `/auditees/${encodeURIComponent(auditeeId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(auditeeId: string): Promise<{ readonly deleted: true }> {
        return request<{ readonly deleted: true }>(`/auditees/${encodeURIComponent(auditeeId)}`, {
          method: 'DELETE',
        });
      },
      listAssets(auditeeId: string): Promise<{ readonly assets: readonly AssetResponse[] }> {
        return request<{ readonly assets: readonly AssetResponse[] }>(
          `/auditees/${encodeURIComponent(auditeeId)}/assets`,
        );
      },
      createAsset(
        auditeeId: string,
        input: CreateAssetRequestInput,
      ): Promise<{ readonly asset: AssetResponse; readonly assets: readonly AssetResponse[] }> {
        return request<{
          readonly asset: AssetResponse;
          readonly assets: readonly AssetResponse[];
        }>(`/auditees/${encodeURIComponent(auditeeId)}/assets`, {
          method: 'POST',
          body: input,
        });
      },
    },
    assets: {
      update(
        assetId: string,
        input: UpdateAssetRequestInput,
      ): Promise<{ readonly asset: AssetResponse; readonly assets: readonly AssetResponse[] }> {
        return request<{
          readonly asset: AssetResponse;
          readonly assets: readonly AssetResponse[];
        }>(`/assets/${encodeURIComponent(assetId)}`, {
          method: 'PATCH',
          body: input,
        });
      },
      delete(
        assetId: string,
      ): Promise<{ readonly deleted: true; readonly assets: readonly AssetResponse[] }> {
        return request<{ readonly deleted: true; readonly assets: readonly AssetResponse[] }>(
          `/assets/${encodeURIComponent(assetId)}`,
          {
            method: 'DELETE',
          },
        );
      },
    },
    targets: {
      list(query?: TargetListQuery): Promise<{ readonly targets: readonly TargetResponse[] }> {
        const params = new URLSearchParams();
        if (query?.auditeeId) {
          params.set('auditeeId', query.auditeeId);
        }
        if (query?.type) {
          params.set('type', query.type);
        }
        const qs = params.toString();
        return request<{ readonly targets: readonly TargetResponse[] }>(
          qs.length > 0 ? `/targets?${qs}` : '/targets',
        );
      },
      get(targetId: string): Promise<{ readonly target: TargetResponse }> {
        return request<{ readonly target: TargetResponse }>(
          `/targets/${encodeURIComponent(targetId)}`,
        );
      },
      create(input: TargetInput): Promise<{ readonly target: TargetResponse }> {
        return request<{ readonly target: TargetResponse }>('/targets', {
          method: 'POST',
          body: input,
        });
      },
      update(
        targetId: string,
        input: TargetUpdateInput,
      ): Promise<{ readonly target: TargetResponse }> {
        return request<{ readonly target: TargetResponse }>(
          `/targets/${encodeURIComponent(targetId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(targetId: string): Promise<{ readonly deleted: true }> {
        return request<{ readonly deleted: true }>(`/targets/${encodeURIComponent(targetId)}`, {
          method: 'DELETE',
        });
      },
    },
    templates: {
      list(
        query?: TemplateListQuery,
      ): Promise<{ readonly templates: readonly TemplateSummaryResponse[] }> {
        const params = new URLSearchParams();
        if (query?.includeSystem !== undefined) {
          params.set('includeSystem', query.includeSystem ? 'true' : 'false');
        }
        const qs = params.toString();
        return request<{ readonly templates: readonly TemplateSummaryResponse[] }>(
          qs.length > 0 ? `/templates?${qs}` : '/templates',
        );
      },
      get(templateId: string): Promise<TemplateDetailResponse> {
        return request<TemplateDetailResponse>(`/templates/${encodeURIComponent(templateId)}`);
      },
      getVersion(templateId: string, version: number): Promise<TemplateVersionEnvelopeResponse> {
        return request<TemplateVersionEnvelopeResponse>(
          `/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(String(version))}`,
        );
      },
      clone(
        templateId: string,
        input?: CloneTemplateInput,
      ): Promise<TemplateVersionEnvelopeResponse> {
        return request<TemplateVersionEnvelopeResponse>(
          `/templates/${encodeURIComponent(templateId)}/clone`,
          {
            method: 'POST',
            body: input ?? {},
          },
        );
      },
      saveVersion(
        templateId: string,
        input: TemplateVersionInput,
      ): Promise<TemplateVersionEnvelopeResponse> {
        return request<TemplateVersionEnvelopeResponse>(
          `/templates/${encodeURIComponent(templateId)}/versions`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      updateVersion(
        templateId: string,
        version: number,
        input: TemplateVersionInput,
      ): Promise<TemplateVersionEnvelopeResponse> {
        return request<TemplateVersionEnvelopeResponse>(
          `/templates/${encodeURIComponent(templateId)}/versions/${encodeURIComponent(String(version))}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      importYaml(input: ImportTemplateInput): Promise<TemplateVersionEnvelopeResponse> {
        return request<TemplateVersionEnvelopeResponse>('/templates/import', {
          method: 'POST',
          body: input,
        });
      },
      async exportYaml(
        templateId: string,
        version?: number,
      ): Promise<ExportedTemplateYamlResponse> {
        const headers = new Headers({
          Accept: 'application/yaml, application/json',
        });
        if (options?.getAuthToken) {
          const token = await options.getAuthToken();
          if (token && token.trim().length > 0) {
            headers.set('Authorization', `Bearer ${token.trim()}`);
          }
        }
        const qs = version !== undefined ? `?version=${encodeURIComponent(String(version))}` : '';
        const response = await fetchImpl(
          `${baseUrl}/templates/${encodeURIComponent(templateId)}/export${qs}`,
          {
            method: 'GET',
            headers,
            credentials: options?.credentials ?? 'same-origin',
          },
        );

        const rawText = await response.text();
        if (!response.ok) {
          let parsedBody: unknown = null;
          if (rawText.trim().length > 0) {
            try {
              parsedBody = JSON.parse(rawText) as unknown;
            } catch {
              parsedBody = null;
            }
          }
          const errEnvelope =
            typeof parsedBody === 'object' && parsedBody !== null && 'error' in parsedBody
              ? (parsedBody as { error?: unknown }).error
              : null;
          const errObj =
            typeof errEnvelope === 'object' && errEnvelope !== null
              ? (errEnvelope as Partial<ApiErrorPayload>)
              : null;

          throw new ApiClientError(
            response.status,
            typeof errObj?.code === 'string' ? errObj.code : 'REQUEST_FAILED',
            typeof errObj?.message === 'string'
              ? errObj.message
              : `Request failed with status ${response.status}`,
            errObj?.fields,
          );
        }

        const disposition = response.headers.get('Content-Disposition') ?? '';
        const fileNameMatch = /filename="?([^";\r\n]+)"?/i.exec(disposition);
        const fileName = fileNameMatch?.[1]?.trim() || 'template.yaml';

        return {
          yaml: rawText,
          fileName,
        };
      },
    },
    auditProfiles: {
      get(): Promise<{ readonly config: AuditProfilesConfig }> {
        return request<{ readonly config: AuditProfilesConfig }>('/audit-profiles');
      },
      resolve(input: ResolveAuditProfileInput): Promise<{ readonly profile: ResolvedProfile }> {
        return request<{ readonly profile: ResolvedProfile }>('/audit-profiles/resolve', {
          method: 'POST',
          body: input,
        });
      },
    },
    frameworks: {
      list(): Promise<{ readonly frameworks: readonly FrameworkCatalogSummaryResponse[] }> {
        return request<{ readonly frameworks: readonly FrameworkCatalogSummaryResponse[] }>(
          '/frameworks',
        );
      },
      getControls(frameworkId: string): Promise<FrameworkCatalogDetailResponse> {
        return request<FrameworkCatalogDetailResponse>(
          `/frameworks/${encodeURIComponent(frameworkId)}/controls`,
        );
      },
      importYaml(input: ImportFrameworkInput): Promise<ImportedFrameworksResponse> {
        return request<ImportedFrameworksResponse>('/frameworks/import', {
          method: 'POST',
          body: input,
        });
      },
    },
    audits: {
      list(query?: AuditListQuery): Promise<{ readonly audits: readonly AuditSummaryResponse[] }> {
        const params = new URLSearchParams();
        if (query?.status) {
          params.set('status', query.status);
        }
        if (query?.party) {
          params.set('party', query.party);
        }
        if (query?.objective) {
          params.set('objective', query.objective);
        }
        if (query?.auditeeId) {
          params.set('auditeeId', query.auditeeId);
        }
        if (query?.q) {
          params.set('q', query.q);
        }
        const qs = params.toString();
        return request<{ readonly audits: readonly AuditSummaryResponse[] }>(
          qs.length > 0 ? `/audits?${qs}` : '/audits',
        );
      },
      get(auditId: string): Promise<AuditDetailEnvelopeResponse> {
        return request<AuditDetailEnvelopeResponse>(`/audits/${encodeURIComponent(auditId)}`);
      },
      create(input: CreateAuditInput): Promise<AuditDetailEnvelopeResponse> {
        return request<AuditDetailEnvelopeResponse>('/audits', {
          method: 'POST',
          body: input,
        });
      },
      update(auditId: string, input: UpdateAuditInput): Promise<AuditDetailEnvelopeResponse> {
        return request<AuditDetailEnvelopeResponse>(`/audits/${encodeURIComponent(auditId)}`, {
          method: 'PATCH',
          body: input,
        });
      },
      renderProposedRulesOfEngagementHtml(
        auditId: string,
        input: ProposedRulesOfEngagementHtmlRequestInput,
      ): Promise<string> {
        return requestText(`/audits/${encodeURIComponent(auditId)}/rules-of-engagement/html`, {
          method: 'POST',
          body: input,
        });
      },
      setAssignees(auditId: string, input: AssignAuditInput): Promise<AuditDetailEnvelopeResponse> {
        return request<AuditDetailEnvelopeResponse>(
          `/audits/${encodeURIComponent(auditId)}/assignees`,
          {
            method: 'PUT',
            body: input,
          },
        );
      },
      recordOpinion(
        auditId: string,
        input: RecordAuditOpinionInput,
      ): Promise<AuditDetailEnvelopeResponse> {
        return request<AuditDetailEnvelopeResponse>(
          `/audits/${encodeURIComponent(auditId)}/opinion`,
          {
            method: 'PUT',
            body: input,
          },
        );
      },
      transition(
        auditId: string,
        input: TransitionAuditInput,
      ): Promise<AuditDetailEnvelopeResponse & { readonly previousStatus: AuditStatus }> {
        return request<AuditDetailEnvelopeResponse & { readonly previousStatus: AuditStatus }>(
          `/audits/${encodeURIComponent(auditId)}/transition`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listItems(auditId: string): Promise<{ readonly items: readonly AuditItemResponse[] }> {
        return request<{ readonly items: readonly AuditItemResponse[] }>(
          `/audits/${encodeURIComponent(auditId)}/items`,
        );
      },
      updateItem(
        auditId: string,
        itemId: string,
        input: UpdateAuditItemInput,
      ): Promise<{ readonly item: AuditItemResponse }> {
        return request<{ readonly item: AuditItemResponse }>(
          `/audits/${encodeURIComponent(auditId)}/items/${encodeURIComponent(itemId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      createCustomItem(
        auditId: string,
        input: CustomAuditItemCreateInput,
      ): Promise<{ readonly item: AuditItemResponse }> {
        return request<{ readonly item: AuditItemResponse }>(
          `/audits/${encodeURIComponent(auditId)}/items`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listComments(
        auditId: string,
        query?: AuditCommentListQuery,
      ): Promise<{ readonly comments: readonly AuditCommentResponse[] }> {
        const params = new URLSearchParams();
        if (query?.auditItemId) {
          params.set('auditItemId', query.auditItemId);
        }
        if (query?.findingId) {
          params.set('findingId', query.findingId);
        }
        const qs = params.toString();
        return request<{ readonly comments: readonly AuditCommentResponse[] }>(
          qs.length > 0
            ? `/audits/${encodeURIComponent(auditId)}/comments?${qs}`
            : `/audits/${encodeURIComponent(auditId)}/comments`,
        );
      },
      createComment(
        auditId: string,
        input: CreateAuditCommentInput,
      ): Promise<{ readonly comment: AuditCommentResponse }> {
        return request<{ readonly comment: AuditCommentResponse }>(
          `/audits/${encodeURIComponent(auditId)}/comments`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listActivity(
        auditId: string,
        query?: Partial<AuditActivityListQuery>,
      ): Promise<{ readonly entries: readonly AuditActivityEntryResponse[] }> {
        const params = new URLSearchParams();
        if (query?.limit !== undefined) {
          params.set('limit', String(query.limit));
        }
        const qs = params.toString();
        return request<{ readonly entries: readonly AuditActivityEntryResponse[] }>(
          qs.length > 0
            ? `/audits/${encodeURIComponent(auditId)}/activity?${qs}`
            : `/audits/${encodeURIComponent(auditId)}/activity`,
        );
      },
      listEvidence(
        auditId: string,
        query?: AuditEvidenceListQuery,
      ): Promise<{ readonly evidence: readonly AuditEvidenceResponse[] }> {
        const params = new URLSearchParams();
        if (query?.auditItemId) {
          params.set('auditItemId', query.auditItemId);
        }
        if (query?.findingId) {
          params.set('findingId', query.findingId);
        }
        const qs = params.toString();
        return request<{ readonly evidence: readonly AuditEvidenceResponse[] }>(
          qs.length > 0
            ? `/audits/${encodeURIComponent(auditId)}/evidence?${qs}`
            : `/audits/${encodeURIComponent(auditId)}/evidence`,
        );
      },
      listFindings(
        auditId: string,
        query?: AuditFindingListQuery,
      ): Promise<{ readonly findings: readonly AuditFindingResponse[] }> {
        const params = new URLSearchParams();
        if (query?.riskLevel) {
          params.set('riskLevel', query.riskLevel);
        }
        if (query?.status) {
          params.set('status', query.status);
        }
        if (query?.areaKey) {
          params.set('areaKey', query.areaKey);
        }
        if (query?.linkedItemId) {
          params.set('linkedItemId', query.linkedItemId);
        }
        if (query?.likelihood !== undefined) {
          params.set('likelihood', String(query.likelihood));
        }
        if (query?.impact !== undefined) {
          params.set('impact', String(query.impact));
        }
        if (query?.openOnly !== undefined) {
          params.set('openOnly', query.openOnly ? 'true' : 'false');
        }
        const qs = params.toString();
        return request<{ readonly findings: readonly AuditFindingResponse[] }>(
          qs.length > 0
            ? `/audits/${encodeURIComponent(auditId)}/findings?${qs}`
            : `/audits/${encodeURIComponent(auditId)}/findings`,
        );
      },
      getRiskMatrix(
        auditId: string,
        query?: AuditRiskMatrixQuery,
      ): Promise<AuditRiskMatrixResponse | AuditRiskRegisterMatrixResponse> {
        const params = new URLSearchParams();
        if (query?.kind !== undefined) {
          params.set('kind', query.kind);
        }
        const qs = params.toString();
        return request<AuditRiskMatrixResponse | AuditRiskRegisterMatrixResponse>(
          qs.length > 0
            ? `/audits/${encodeURIComponent(auditId)}/risk-matrix?${qs}`
            : `/audits/${encodeURIComponent(auditId)}/risk-matrix`,
        );
      },
      listRisks(auditId: string): Promise<AuditRisksListResponse> {
        return request<AuditRisksListResponse>(`/audits/${encodeURIComponent(auditId)}/risks`);
      },
      createRisk(
        auditId: string,
        input: CreateRiskEntryRequestInput,
      ): Promise<RiskEntryMutationResponse> {
        return request<RiskEntryMutationResponse>(`/audits/${encodeURIComponent(auditId)}/risks`, {
          method: 'POST',
          body: input,
        });
      },
      createActionsFromRisks(auditId: string): Promise<CreateActionsFromRisksResponse> {
        return request<CreateActionsFromRisksResponse>(
          `/audits/${encodeURIComponent(auditId)}/risks/actions`,
          {
            method: 'POST',
          },
        );
      },
      listTimeline(
        auditId: string,
      ): Promise<{ readonly auditId: string; readonly entries: readonly TimelineEntryResponse[] }> {
        return request<{
          readonly auditId: string;
          readonly entries: readonly TimelineEntryResponse[];
        }>(`/audits/${encodeURIComponent(auditId)}/timeline`);
      },
      createTimelineEntry(
        auditId: string,
        input: CreateTimelineEntryRequestInput,
      ): Promise<TimelineEntryMutationResponse> {
        return request<TimelineEntryMutationResponse>(
          `/audits/${encodeURIComponent(auditId)}/timeline`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listRetestItems(auditId: string): Promise<AuditRetestItemsListResponse> {
        return request<AuditRetestItemsListResponse>(
          `/audits/${encodeURIComponent(auditId)}/retest-items`,
        );
      },
      createFinding(
        auditId: string,
        input: FindingCreateRequestInput,
      ): Promise<{ readonly finding: AuditFindingResponse }> {
        return request<{ readonly finding: AuditFindingResponse }>(
          `/audits/${encodeURIComponent(auditId)}/findings`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listActions(auditId: string): Promise<{ readonly actions: readonly AuditActionResponse[] }> {
        return request<{ readonly actions: readonly AuditActionResponse[] }>(
          `/audits/${encodeURIComponent(auditId)}/actions`,
        );
      },
      createAction(
        auditId: string,
        input: CreateActionRequestInput,
      ): Promise<{ readonly action: AuditActionResponse }> {
        return request<{ readonly action: AuditActionResponse }>(
          `/audits/${encodeURIComponent(auditId)}/actions`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      generateActions(auditId: string): Promise<GenerateAuditActionsResponse> {
        return request<GenerateAuditActionsResponse>(
          `/audits/${encodeURIComponent(auditId)}/actions/generate`,
          {
            method: 'POST',
            body: {},
          },
        );
      },
      previewReport(auditId: string): Promise<AuditReportPreviewResponse> {
        return request<AuditReportPreviewResponse>(
          `/audits/${encodeURIComponent(auditId)}/report/preview`,
        );
      },
      publishReport(auditId: string): Promise<PublishAuditReportResponse> {
        return request<PublishAuditReportResponse>(
          `/audits/${encodeURIComponent(auditId)}/report/publish`,
          {
            method: 'POST',
            body: {},
          },
        );
      },
      listViewers(auditId: string): Promise<AuditViewersEnvelopeResponse> {
        return request<AuditViewersEnvelopeResponse>(
          `/audits/${encodeURIComponent(auditId)}/viewers`,
        );
      },
      setViewers(
        auditId: string,
        input: UpdateAuditViewersInput,
      ): Promise<AuditViewersEnvelopeResponse> {
        return request<AuditViewersEnvelopeResponse>(
          `/audits/${encodeURIComponent(auditId)}/viewers`,
          {
            method: 'PUT',
            body: input,
          },
        );
      },
      listControls(auditId: string): Promise<AuditControlsEnvelopeResponse> {
        return request<AuditControlsEnvelopeResponse>(
          `/audits/${encodeURIComponent(auditId)}/controls`,
        );
      },
      overrideControl(
        auditId: string,
        controlStatusId: string,
        input: OverrideControlStatusInput,
      ): Promise<OverrideAuditControlResponse> {
        return request<OverrideAuditControlResponse>(
          `/audits/${encodeURIComponent(auditId)}/controls/${encodeURIComponent(controlStatusId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      listResponders(auditId: string): Promise<AuditRespondersListResponse> {
        return request<AuditRespondersListResponse>(
          `/audits/${encodeURIComponent(auditId)}/responders`,
        );
      },
      inviteResponder(
        auditId: string,
        input: InviteAuditResponderInput,
      ): Promise<InviteAuditResponderResponse> {
        return request<InviteAuditResponderResponse>(
          `/audits/${encodeURIComponent(auditId)}/responders`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      removeResponder(
        auditId: string,
        userOrInvitationId: string,
      ): Promise<RemoveAuditResponderResponse> {
        return request<RemoveAuditResponderResponse>(
          `/audits/${encodeURIComponent(auditId)}/responders/${encodeURIComponent(userOrInvitationId)}`,
          {
            method: 'DELETE',
          },
        );
      },
      listEvidenceRequests(auditId: string): Promise<AuditEvidenceRequestsListResponse> {
        return request<AuditEvidenceRequestsListResponse>(
          `/audits/${encodeURIComponent(auditId)}/evidence-requests`,
        );
      },
      createEvidenceRequest(
        auditId: string,
        input: CreateEvidenceRequestRequestInput,
      ): Promise<{ readonly evidenceRequest: EvidenceRequestResponse }> {
        return request<{ readonly evidenceRequest: EvidenceRequestResponse }>(
          `/audits/${encodeURIComponent(auditId)}/evidence-requests`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listCorrectiveActionPlans(auditId: string): Promise<AuditCorrectiveActionPlansListResponse> {
        return request<AuditCorrectiveActionPlansListResponse>(
          `/audits/${encodeURIComponent(auditId)}/corrective-action-plans`,
        );
      },
      listAttackSteps(auditId: string): Promise<AuditAttackStepsListResponse> {
        return request<AuditAttackStepsListResponse>(
          `/audits/${encodeURIComponent(auditId)}/attack-steps`,
        );
      },
      createAttackStep(
        auditId: string,
        input: CreateAttackStepRequestInput,
      ): Promise<AttackStepMutationResponse> {
        return request<AttackStepMutationResponse>(
          `/audits/${encodeURIComponent(auditId)}/attack-steps`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
      listSeCampaigns(auditId: string): Promise<AuditSeCampaignsListResponse> {
        return request<AuditSeCampaignsListResponse>(
          `/audits/${encodeURIComponent(auditId)}/se-campaigns`,
        );
      },
      createSeCampaign(
        auditId: string,
        input: CreateSeCampaignRequestInput,
      ): Promise<SeCampaignMutationResponse> {
        return request<SeCampaignMutationResponse>(
          `/audits/${encodeURIComponent(auditId)}/se-campaigns`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
    },
    attackSteps: {
      update(
        attackStepId: string,
        input: UpdateAttackStepRequestInput,
      ): Promise<AttackStepMutationResponse> {
        return request<AttackStepMutationResponse>(
          `/attack-steps/${encodeURIComponent(attackStepId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(attackStepId: string): Promise<DeleteAttackStepResponse> {
        return request<DeleteAttackStepResponse>(
          `/attack-steps/${encodeURIComponent(attackStepId)}`,
          {
            method: 'DELETE',
          },
        );
      },
    },
    seCampaigns: {
      update(
        campaignId: string,
        input: UpdateSeCampaignRequestInput,
      ): Promise<SeCampaignMutationResponse> {
        return request<SeCampaignMutationResponse>(
          `/se-campaigns/${encodeURIComponent(campaignId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(campaignId: string): Promise<DeleteSeCampaignResponse> {
        return request<DeleteSeCampaignResponse>(
          `/se-campaigns/${encodeURIComponent(campaignId)}`,
          {
            method: 'DELETE',
          },
        );
      },
    },
    correctiveActionPlans: {
      decide(
        capId: string,
        input: DecideCorrectiveActionPlanRequestInput,
      ): Promise<DecideCorrectiveActionPlanResponse> {
        return request<DecideCorrectiveActionPlanResponse>(
          `/corrective-action-plans/${encodeURIComponent(capId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
    },
    evidenceRequests: {
      update(
        evidenceRequestId: string,
        input: UpdateEvidenceRequestRequestInput,
      ): Promise<{ readonly evidenceRequest: EvidenceRequestResponse }> {
        return request<{ readonly evidenceRequest: EvidenceRequestResponse }>(
          `/evidence-requests/${encodeURIComponent(evidenceRequestId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
    },
    responderPortal: {
      getOverview(): Promise<ResponderPortalOverviewResponse> {
        return request<ResponderPortalOverviewResponse>('/responder');
      },
      getAudit(auditId: string): Promise<ResponderPortalAuditDetailResponse> {
        return request<ResponderPortalAuditDetailResponse>(
          `/responder/audits/${encodeURIComponent(auditId)}`,
        );
      },
    },
    reports: {
      get(reportId: string): Promise<{
        readonly snapshot: ReportSnapshotSummaryResponse;
        readonly model: ReportModel;
        readonly markdown: string;
      }> {
        return request<{
          readonly snapshot: ReportSnapshotSummaryResponse;
          readonly model: ReportModel;
          readonly markdown: string;
        }>(`/reports/${encodeURIComponent(reportId)}`);
      },
      getMarkdownDownloadUrl(reportId: string): string {
        return `${baseUrl}/reports/${encodeURIComponent(reportId)}.md`;
      },
      getPdfDownloadUrl(reportId: string): string {
        return `${baseUrl}/reports/${encodeURIComponent(reportId)}.pdf`;
      },
      listShareLinks(
        reportId: string,
      ): Promise<{ readonly shareLinks: readonly ShareLinkSummaryResponse[] }> {
        return request<{ readonly shareLinks: readonly ShareLinkSummaryResponse[] }>(
          `/reports/${encodeURIComponent(reportId)}/share-links`,
        );
      },
      createShareLink(
        reportId: string,
        input: CreateShareLinkRequestInput = {},
      ): Promise<CreatedShareLinkResponse> {
        return request<CreatedShareLinkResponse>(
          `/reports/${encodeURIComponent(reportId)}/share-links`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
    },
    shareLinks: {
      revoke(shareLinkId: string): Promise<{ readonly shareLink: ShareLinkSummaryResponse }> {
        return request<{ readonly shareLink: ShareLinkSummaryResponse }>(
          `/share-links/${encodeURIComponent(shareLinkId)}`,
          {
            method: 'DELETE',
          },
        );
      },
      getSharedReport(token: string): Promise<PublicSharedReportResponse> {
        return request<PublicSharedReportResponse>(`/share/${encodeURIComponent(token)}`);
      },
    },
    portal: {
      getOverview(): Promise<ViewerPortalOverviewResponse> {
        return request<ViewerPortalOverviewResponse>('/portal');
      },
      getSharedAudit(auditId: string): Promise<ViewerPortalAuditDetailResponse> {
        return request<ViewerPortalAuditDetailResponse>(
          `/portal/audits/${encodeURIComponent(auditId)}`,
        );
      },
    },
    actions: {
      update(
        actionId: string,
        input: UpdateActionRequestInput,
      ): Promise<{ readonly action: AuditActionResponse }> {
        return request<{ readonly action: AuditActionResponse }>(
          `/actions/${encodeURIComponent(actionId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(actionId: string): Promise<{ readonly deleted: true }> {
        return request<{ readonly deleted: true }>(`/actions/${encodeURIComponent(actionId)}`, {
          method: 'DELETE',
        });
      },
    },
    findings: {
      get(findingId: string): Promise<{ readonly finding: AuditFindingResponse }> {
        return request<{ readonly finding: AuditFindingResponse }>(
          `/findings/${encodeURIComponent(findingId)}`,
        );
      },
      update(
        findingId: string,
        input: UpdateFindingInput,
      ): Promise<{ readonly finding: AuditFindingResponse }> {
        return request<{ readonly finding: AuditFindingResponse }>(
          `/findings/${encodeURIComponent(findingId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(findingId: string): Promise<{ readonly deleted: true }> {
        return request<{ readonly deleted: true }>(`/findings/${encodeURIComponent(findingId)}`, {
          method: 'DELETE',
        });
      },
      verify(
        findingId: string,
        input: VerifyFindingRequestInput = {},
      ): Promise<VerifyFindingResponse> {
        return request<VerifyFindingResponse>(`/findings/${encodeURIComponent(findingId)}/verify`, {
          method: 'POST',
          body: input,
        });
      },
      listCorrectiveActionPlans(
        findingId: string,
      ): Promise<FindingCorrectiveActionPlansListResponse> {
        return request<FindingCorrectiveActionPlansListResponse>(
          `/findings/${encodeURIComponent(findingId)}/corrective-action-plans`,
        );
      },
      createCorrectiveActionPlan(
        findingId: string,
        input: CreateCorrectiveActionPlanRequestInput,
      ): Promise<{ readonly correctiveActionPlan: CorrectiveActionPlanResponse }> {
        return request<{ readonly correctiveActionPlan: CorrectiveActionPlanResponse }>(
          `/findings/${encodeURIComponent(findingId)}/corrective-action-plans`,
          {
            method: 'POST',
            body: input,
          },
        );
      },
    },
    evidence: {
      presign(input: PresignEvidenceRequestInput): Promise<PresignEvidenceResponse> {
        return request<PresignEvidenceResponse>('/evidence/presign', {
          method: 'POST',
          body: input,
        });
      },
      confirm(input: ConfirmEvidenceInput): Promise<{ readonly evidence: AuditEvidenceResponse }> {
        return request<{ readonly evidence: AuditEvidenceResponse }>('/evidence/confirm', {
          method: 'POST',
          body: input,
        });
      },
      update(
        evidenceId: string,
        input: UpdateEvidenceInput,
      ): Promise<{ readonly evidence: AuditEvidenceResponse }> {
        return request<{ readonly evidence: AuditEvidenceResponse }>(
          `/evidence/${encodeURIComponent(evidenceId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      getDownloadUrl(evidenceId: string): Promise<EvidenceDownloadUrlResponse> {
        return request<EvidenceDownloadUrlResponse>(
          `/evidence/${encodeURIComponent(evidenceId)}/download`,
        );
      },
    },
    followUps: {
      list(query?: {
        readonly pendingOnly?: boolean;
        readonly sourceAuditId?: string;
      }): Promise<{ readonly followUps: readonly ScheduledAuditResponse[] }> {
        const params = new URLSearchParams();
        if (query?.pendingOnly !== undefined) {
          params.set('pendingOnly', query.pendingOnly ? 'true' : 'false');
        }
        if (query?.sourceAuditId) {
          params.set('sourceAuditId', query.sourceAuditId);
        }
        const qs = params.toString();
        return request<{ readonly followUps: readonly ScheduledAuditResponse[] }>(
          qs.length > 0 ? `/follow-ups?${qs}` : '/follow-ups',
        );
      },
      listByAudit(
        auditId: string,
      ): Promise<{ readonly followUps: readonly ScheduledAuditResponse[] }> {
        return request<{ readonly followUps: readonly ScheduledAuditResponse[] }>(
          `/audits/${encodeURIComponent(auditId)}/follow-ups`,
        );
      },
      get(followUpId: string): Promise<FollowUpDetailResponse> {
        return request<FollowUpDetailResponse>(`/follow-ups/${encodeURIComponent(followUpId)}`);
      },
      updateDueDate(
        followUpId: string,
        input: UpdateFollowUpInput,
      ): Promise<{ readonly followUp: ScheduledAuditResponse }> {
        return request<{ readonly followUp: ScheduledAuditResponse }>(
          `/follow-ups/${encodeURIComponent(followUpId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
    },
    risks: {
      update(
        riskId: string,
        input: UpdateRiskEntryRequestInput,
      ): Promise<RiskEntryMutationResponse> {
        return request<RiskEntryMutationResponse>(`/risks/${encodeURIComponent(riskId)}`, {
          method: 'PATCH',
          body: input,
        });
      },
      delete(riskId: string): Promise<DeleteRiskEntryResponse> {
        return request<DeleteRiskEntryResponse>(`/risks/${encodeURIComponent(riskId)}`, {
          method: 'DELETE',
        });
      },
    },
    timeline: {
      update(
        timelineId: string,
        input: UpdateTimelineEntryRequestInput,
      ): Promise<TimelineEntryMutationResponse> {
        return request<TimelineEntryMutationResponse>(
          `/timeline/${encodeURIComponent(timelineId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
      delete(timelineId: string): Promise<DeleteTimelineEntryResponse> {
        return request<DeleteTimelineEntryResponse>(`/timeline/${encodeURIComponent(timelineId)}`, {
          method: 'DELETE',
        });
      },
    },
    retestItems: {
      update(
        retestItemId: string,
        input: UpdateRetestItemRequestInput,
      ): Promise<RetestItemMutationResponse> {
        return request<RetestItemMutationResponse>(
          `/retest-items/${encodeURIComponent(retestItemId)}`,
          {
            method: 'PATCH',
            body: input,
          },
        );
      },
    },
    dashboard: {
      get(query?: DashboardQuery): Promise<DashboardSummaryResponse> {
        const params = new URLSearchParams();
        if (query?.party) {
          params.set('party', query.party);
        }
        if (query?.objective) {
          params.set('objective', query.objective);
        }
        if (query?.status) {
          params.set('status', query.status);
        }
        if (query?.q) {
          params.set('q', query.q);
        }
        const qs = params.toString();
        return request<DashboardSummaryResponse>(qs.length > 0 ? `/dashboard?${qs}` : '/dashboard');
      },
    },
    automation: {
      getAiDrafts(auditId: string): Promise<{ readonly aiDrafts: AiDraftStateResponse }> {
        return request<{ readonly aiDrafts: AiDraftStateResponse }>(
          `/audits/${encodeURIComponent(auditId)}/ai-drafts`,
        );
      },
      generateAiDraft(
        auditId: string,
        input: AiDraftGenerateInput,
      ): Promise<{ readonly aiDrafts: AiDraftStateResponse }> {
        return request<{ readonly aiDrafts: AiDraftStateResponse }>(
          `/audits/${encodeURIComponent(auditId)}/ai-drafts`,
          { method: 'POST', body: input },
        );
      },
      reviewAiDraft(
        auditId: string,
        input: AiDraftReviewInput,
      ): Promise<{ readonly aiDrafts: AiDraftStateResponse }> {
        return request<{ readonly aiDrafts: AiDraftStateResponse }>(
          `/audits/${encodeURIComponent(auditId)}/ai-drafts`,
          { method: 'PATCH', body: input },
        );
      },
      importScannerOutput(
        auditId: string,
        input: ScannerImportRequestInput,
      ): Promise<{ readonly import: ScannerImportResponse }> {
        return request<{ readonly import: ScannerImportResponse }>(
          `/audits/${encodeURIComponent(auditId)}/scanner-imports`,
          { method: 'POST', body: input },
        );
      },
      runPassiveChecks(
        auditId: string,
        input?: RunPassiveChecksInput,
      ): Promise<{ readonly run: PassiveCheckRunResponse }> {
        return request<{ readonly run: PassiveCheckRunResponse }>(
          `/audits/${encodeURIComponent(auditId)}/passive-checks`,
          { method: 'POST', body: input ?? {} },
        );
      },
    },
    scans: {
      list(auditId: string): Promise<AuditScansResponse> {
        return request<AuditScansResponse>(`/audits/${encodeURIComponent(auditId)}/scans`);
      },
      start(auditId: string, input: StartScanInput): Promise<{ readonly scan: ScanRunResponse }> {
        return request<{ readonly scan: ScanRunResponse }>(
          `/audits/${encodeURIComponent(auditId)}/scans`,
          { method: 'POST', body: input },
        );
      },
      stop(scanRunId: string): Promise<{ readonly scan: ScanRunResponse }> {
        return request<{ readonly scan: ScanRunResponse }>(
          `/scans/${encodeURIComponent(scanRunId)}/stop`,
          { method: 'POST' },
        );
      },
    },
  };
}

export type {
  Cvss4Metrics,
  Cvss4Severity,
  DashboardQuery,
  FindingLocation,
  FollowUpListQuery,
  HttpMethod,
  ProposedRulesOfEngagementHtmlRequestInput,
};

export type ApiClient = ReturnType<typeof createApiClient>;

export const apiClient = createApiClient();

/**
 * PLAN 8.4: request types generated from `/api/v1/openapi.json`. The hand-written client above
 * stays the supported surface; new code can type requests with `paths` and `operations`.
 */
export type { components, operations, paths } from './generated/openapi.js';
