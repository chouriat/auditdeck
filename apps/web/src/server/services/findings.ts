import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  canTransitionFinding,
  cvss4Severity,
  doesFindingRequireCvssForProfile,
  doesProfileUseConformityScheme,
  isAuditChecklistEditable,
  isValidCvss4Vector,
  parseCvss4Vector,
  resolveProfile,
  scannerFromFingerprint,
  scoreCvss4,
  summarizeFindingsRiskMatrix,
  TemplateContentSchema,
  type AuditFindingListQuery,
  type AuditStatus,
  type Cvss4Severity,
  type FindingClassification,
  type FindingInput,
  type FindingLocation,
  type FindingStatus,
  type PermissionContext,
  type RetestOutcome,
  type RiskLevel,
  type RiskMatrix,
  type Role,
  type ScannerName,
  type UpdateFindingInput,
  type VerifyFindingInput,
} from '@auditdeck/core';
import { getAuditProfiles, getRepositories, NotFoundError } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { type AuditCommentDto } from './audits';
import { ensureSystemCatalogSeeded } from './templates';

export interface FindingLatestRetestDto {
  readonly retestItemId: string;
  readonly retestAuditId: string;
  readonly retestAuditTitle: string;
  readonly retestAuditStatus: AuditStatus;
  readonly outcome: RetestOutcome;
  readonly testedAt: string | null;
  readonly appliedAt: string | null;
}

export interface AuditFindingDto {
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
  /** FR-82: remediation is an AI draft nobody has edited or approved yet. */
  readonly remediationIsAiDraft: boolean;
  readonly references: readonly string[];
  readonly status: FindingStatus;
  readonly manuallyVerified: boolean;
  readonly verifiedBy: {
    readonly id: string;
    readonly name: string;
  } | null;
  readonly internalOnly: boolean;
  /** The scanner that reported it, for a finding from an import or a scan. */
  readonly scanner: ScannerName | null;
  readonly evidenceCount: number;
  readonly commentCount: number;
  readonly latestRetest: FindingLatestRetestDto | null;
  readonly createdAt: string;
}

export interface AuditRiskMatrixDto {
  readonly auditId: string;
  readonly matrix: RiskMatrix;
  readonly totalOpenFindings: number;
  readonly totalAllFindings: number;
  readonly openByLevel: Readonly<Record<RiskLevel, number>>;
}

type FindingScopedPermissionAction =
  'finding.view' | 'finding.update' | 'finding.delete' | 'finding.verify';

export function deriveFindingCvssSeverity(row: {
  readonly cvssScore: number | null;
  readonly cvssVector: string | null;
}): Cvss4Severity | null {
  if (
    typeof row.cvssScore === 'number' &&
    Number.isFinite(row.cvssScore) &&
    row.cvssScore >= 0 &&
    row.cvssScore <= 10
  ) {
    return cvss4Severity(row.cvssScore);
  }
  if (typeof row.cvssVector === 'string') {
    const clean = row.cvssVector.trim();
    if (clean.length > 0 && parseCvss4Vector(clean).ok) {
      return cvss4Severity(scoreCvss4(clean));
    }
  }
  return null;
}

function toAuditFindingDto(
  row: Awaited<ReturnType<ReturnType<typeof getRepositories>['findings']['getById']>>,
  latestRetest: FindingLatestRetestDto | null = null,
): AuditFindingDto {
  return {
    id: row.id,
    orgId: row.orgId,
    auditId: row.auditId,
    code: row.code,
    title: row.title,
    description: row.description,
    affectedAsset: row.affectedAsset,
    areaKey: row.areaKey,
    linkedItemIds: [...row.linkedItemIds],
    linkedItems: row.linkedItems.map((item) => ({
      id: item.id,
      itemKey: item.itemKey,
      areaKey: item.areaKey,
      title: item.title,
    })),
    likelihood: row.likelihood,
    impact: row.impact,
    riskScore: row.riskScore,
    riskLevel: row.riskLevel,
    cvssVector: row.cvssVector,
    cvssScore: row.cvssScore,
    cvssSeverity: deriveFindingCvssSeverity(row),
    cweId: row.cweId,
    affectedLocations: row.affectedLocations.map((loc) => ({
      url: loc.url,
      ...(loc.method !== undefined ? { method: loc.method } : {}),
      ...(loc.parameter !== undefined ? { parameter: loc.parameter } : {}),
    })),
    proofRequest: row.proofRequest,
    proofResponse: row.proofResponse,
    classification: row.classification,
    sharedWithAuditee: row.sharedWithAuditee,
    stepsToReproduce: row.stepsToReproduce,
    remediation: row.remediation,
    remediationIsAiDraft: row.remediationIsAiDraft,
    references: [...row.references],
    status: row.status,
    manuallyVerified: row.manuallyVerified,
    verifiedBy: row.verifiedBy
      ? {
          id: row.verifiedBy.id,
          name: row.verifiedBy.name,
        }
      : null,
    internalOnly: row.internalOnly,
    scanner: scannerFromFingerprint(row.scannerFingerprint),
    evidenceCount: row.evidenceCount,
    commentCount: row.commentCount,
    latestRetest,
    createdAt: row.createdAt.toISOString(),
  };
}

async function resolveLatestAccessibleRetestsForFindings(options: {
  readonly orgId: string;
  readonly findingIds: readonly string[];
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<ReadonlyMap<string, FindingLatestRetestDto>> {
  const result = new Map<string, FindingLatestRetestDto>();
  if (
    options.findingIds.length === 0 ||
    options.actorRole === 'AUDITEE_RESPONDER' ||
    options.actorRole === 'VIEWER'
  ) {
    return result;
  }

  const retestRows = await getRepositories().retestItems.listForSourceFindings(
    options.orgId,
    options.findingIds,
  );
  if (retestRows.length === 0) {
    return result;
  }

  const accessibleRows = retestRows.filter((row) =>
    can(options.actorRole, 'audit.view', {
      isAssignedToAudit: row.audit.assigneeUserIds.includes(options.actorUserId),
    }),
  );

  const byFindingId = new Map<string, (typeof accessibleRows)[number][]>();
  for (const row of accessibleRows) {
    const bucket = byFindingId.get(row.sourceFindingId);
    if (bucket) {
      bucket.push(row);
    } else {
      byFindingId.set(row.sourceFindingId, [row]);
    }
  }

  for (const [findingId, rows] of byFindingId.entries()) {
    const recorded = rows.filter((r) => r.outcome !== 'PENDING');
    const pool = recorded.length > 0 ? recorded : rows;
    pool.sort((a, b) => {
      const aTs = (a.appliedAt ?? a.testedAt ?? a.createdAt).getTime();
      const bTs = (b.appliedAt ?? b.testedAt ?? b.createdAt).getTime();
      if (bTs !== aTs) {
        return bTs - aTs;
      }
      return b.id.localeCompare(a.id);
    });
    const latest = pool[0];
    if (latest) {
      result.set(findingId, {
        retestItemId: latest.id,
        retestAuditId: latest.audit.id,
        retestAuditTitle: latest.audit.title,
        retestAuditStatus: latest.audit.status,
        outcome: latest.outcome,
        testedAt: latest.testedAt ? latest.testedAt.toISOString() : null,
        appliedAt: latest.appliedAt ? latest.appliedAt.toISOString() : null,
      });
    }
  }

  return result;
}

function assertAreaExistsInAttachedTemplates(
  auditRow: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
  rawAreaKey: string,
): string {
  const cleanAreaKey = rawAreaKey.trim();
  const hasMatchingArea = auditRow.templates.some((entry) => {
    const content = TemplateContentSchema.parse(entry.templateVersion.content);
    return content.areas.some((area) => area.key === cleanAreaKey);
  });

  if (!hasMatchingArea) {
    const message = `Area "${cleanAreaKey}" does not exist in any template attached to this audit`;
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message,
      fields: {
        areaKey: message,
      },
    });
  }

  return cleanAreaKey;
}

async function assertClassificationPermittedForAudit(
  auditRow: Awaited<ReturnType<ReturnType<typeof getRepositories>['audits']['getById']>>,
  classification: FindingClassification | null | undefined,
): Promise<void> {
  if (classification === undefined || classification === null) {
    return;
  }
  await ensureSystemCatalogSeeded();
  const baseProfile = resolveProfile(getAuditProfiles(), auditRow.party, auditRow.objectives);
  if (!doesProfileUseConformityScheme(baseProfile)) {
    const message =
      'Conformity classification is only supported when the audit profile uses the CONFORMITY finding scheme';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message,
      fields: {
        classification: message,
      },
    });
  }
}

function assertCvssPermittedForProfile(
  profile: ReturnType<typeof resolveProfile>,
  finding: {
    readonly likelihood: number;
    readonly impact: number;
    readonly status?: FindingStatus | undefined;
    readonly cvssVector: string | null | undefined;
  },
): void {
  if (
    doesFindingRequireCvssForProfile(profile, {
      likelihood: finding.likelihood,
      impact: finding.impact,
      status: finding.status,
    }) &&
    !isValidCvss4Vector(finding.cvssVector)
  ) {
    const message =
      'High and Critical findings require a valid CVSS 4.0 vector (CVSS:4.0/...) for this audit profile';
    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message,
      fields: {
        cvssVector: message,
      },
    });
  }
}

export async function resolveAuditFindingsListPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant audit IDs always return 404 NOT_FOUND (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    return {
      isResponderOnAudit: true,
      sharedWithAuditee: true,
      internalOnly: false,
    };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveAuditFindingsCreatePermissionContextForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<PermissionContext> {
  // Org-scoped load first so cross-tenant audit IDs always return 404 NOT_FOUND (NFR-2)
  const auditRow = await getRepositories().audits.getById(options.orgId, options.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    return { isResponderOnAudit };
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return { isAssignedToAudit };
}

export async function resolveFindingPermissionContextForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly action: FindingScopedPermissionAction;
}): Promise<PermissionContext> {
  const repos = getRepositories();
  // Org-scoped load first so cross-tenant finding IDs always return 404 NOT_FOUND (NFR-2)
  const findingRow = await repos.findings.getById(options.orgId, options.findingId);
  const auditRow = await repos.audits.getById(options.orgId, findingRow.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    const responderViewCtx: PermissionContext = {
      isResponderOnAudit,
      sharedWithAuditee: findingRow.sharedWithAuditee,
      internalOnly: findingRow.internalOnly,
    };
    // External responders receive 404 on uninvited audits or unshared/internal findings
    if (!can(options.actorRole, 'finding.view', responderViewCtx)) {
      throw new NotFoundError('Finding not found');
    }
    return responderViewCtx;
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  return {
    isAssignedToAudit,
    sharedWithAuditee: findingRow.sharedWithAuditee,
    internalOnly: findingRow.internalOnly,
    // Pre-input assignment gate for `finding.verify`; `verifyFindingForOrg` re-checks `can()`
    // with the actual parsed `hasVerificationNote` once Zod validates the JSON body.
    ...(options.action === 'finding.verify' && options.actorRole === 'AUDITOR'
      ? { hasVerificationNote: true }
      : {}),
  };
}

export async function listAuditFindingsForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly query?: AuditFindingListQuery;
}): Promise<{ readonly findings: readonly AuditFindingDto[] }> {
  const permCtx = await resolveAuditFindingsListPermissionContextForOrg(options);
  if (!can(options.actorRole, 'finding.view', permCtx)) {
    throw new ForbiddenError();
  }

  const isResponder = options.actorRole === 'AUDITEE_RESPONDER';
  const repos = getRepositories();
  if (options.query?.linkedItemId !== undefined) {
    if (isResponder) {
      throw new ForbiddenError();
    }
    const item = await repos.items.getById(options.orgId, options.query.linkedItemId);
    if (item.auditId !== options.auditId) {
      throw new NotFoundError('Audit item not found');
    }
  }

  const rows = await repos.findings.listByAudit(options.orgId, options.auditId, {
    responderMode: isResponder,
    ...(options.query?.riskLevel !== undefined ? { riskLevel: options.query.riskLevel } : {}),
    ...(options.query?.status !== undefined ? { status: options.query.status } : {}),
    ...(options.query?.areaKey !== undefined ? { areaKey: options.query.areaKey } : {}),
    ...(options.query?.likelihood !== undefined ? { likelihood: options.query.likelihood } : {}),
    ...(options.query?.impact !== undefined ? { impact: options.query.impact } : {}),
    ...(options.query?.openOnly !== undefined ? { openOnly: options.query.openOnly } : {}),
    ...(options.query?.linkedItemId !== undefined
      ? { linkedItemId: options.query.linkedItemId }
      : {}),
  });

  const latestRetestByFindingId = await resolveLatestAccessibleRetestsForFindings({
    orgId: options.orgId,
    findingIds: rows.map((row) => row.id),
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });

  return {
    findings: rows.map((row) =>
      toAuditFindingDto(row, latestRetestByFindingId.get(row.id) ?? null),
    ),
  };
}

export async function getAuditRiskMatrixForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditRiskMatrixDto> {
  const permCtx = await resolveAuditFindingsListPermissionContextForOrg(options);
  if (!can(options.actorRole, 'finding.view', permCtx)) {
    throw new ForbiddenError();
  }

  const rows = await getRepositories().findings.listByAudit(options.orgId, options.auditId, {
    responderMode: options.actorRole === 'AUDITEE_RESPONDER',
  });
  const summary = summarizeFindingsRiskMatrix(rows);

  return {
    auditId: options.auditId,
    matrix: summary.matrix,
    totalOpenFindings: summary.totalOpenFindings,
    totalAllFindings: summary.totalAllFindings,
    openByLevel: summary.openByLevel,
  };
}

export async function createAuditFindingForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: FindingInput;
}): Promise<{ readonly finding: AuditFindingDto }> {
  const repos = getRepositories();
  const auditRow = await repos.audits.getById(options.orgId, options.auditId);

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'finding.create', { isAssignedToAudit })) {
    if (options.actorRole === 'AUDITEE_RESPONDER') {
      const isResponderOnAudit = auditRow.responders.some(
        (entry) => entry.user.id === options.actorUserId,
      );
      if (!isResponderOnAudit) {
        throw new NotFoundError('Audit not found');
      }
    }
    throw new ForbiddenError();
  }

  if (options.input.sharedWithAuditee && !can(options.actorRole, 'finding.shareWithAuditee')) {
    throw new ForbiddenError('Only an Owner or Lead Auditor may share findings with the auditee');
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot create findings while audit is ${auditRow.status}`,
    });
  }

  const validAreaKey = assertAreaExistsInAttachedTemplates(auditRow, options.input.areaKey);
  await ensureSystemCatalogSeeded();
  const baseProfile = resolveProfile(getAuditProfiles(), auditRow.party, auditRow.objectives);
  await assertClassificationPermittedForAudit(auditRow, options.input.classification);
  assertCvssPermittedForProfile(baseProfile, {
    likelihood: options.input.likelihood,
    impact: options.input.impact,
    cvssVector: options.input.cvssVector,
  });

  const created = await repos.findings.create(
    options.orgId,
    auditRow.id,
    {
      title: options.input.title,
      description: options.input.description,
      ...(options.input.affectedAsset !== undefined
        ? { affectedAsset: options.input.affectedAsset }
        : {}),
      areaKey: validAreaKey,
      linkedItemIds: options.input.linkedItemIds,
      likelihood: options.input.likelihood,
      impact: options.input.impact,
      ...(options.input.cvssVector !== undefined ? { cvssVector: options.input.cvssVector } : {}),
      ...(options.input.cweId !== undefined ? { cweId: options.input.cweId } : {}),
      affectedLocations: options.input.affectedLocations,
      ...(options.input.proofRequest !== undefined
        ? { proofRequest: options.input.proofRequest }
        : {}),
      ...(options.input.proofResponse !== undefined
        ? { proofResponse: options.input.proofResponse }
        : {}),
      ...(options.input.classification !== undefined
        ? { classification: options.input.classification }
        : {}),
      sharedWithAuditee: options.input.sharedWithAuditee,
      ...(options.input.stepsToReproduce !== undefined
        ? { stepsToReproduce: options.input.stepsToReproduce }
        : {}),
      ...(options.input.remediation !== undefined
        ? { remediation: options.input.remediation }
        : {}),
      references: options.input.references,
      internalOnly: options.input.internalOnly,
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.FINDING_CREATED,
    entityType: ActivityEntityType.FINDING,
    entityId: created.id,
    clientIp: options.clientIp,
    meta: {
      auditId: auditRow.id,
      code: created.code,
      riskLevel: created.riskLevel,
      riskScore: created.riskScore,
      areaKey: created.areaKey,
      ...(created.classification !== null ? { classification: created.classification } : {}),
    },
  });

  return {
    finding: toAuditFindingDto(created),
  };
}

export async function getFindingForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{ readonly finding: AuditFindingDto }> {
  const permCtx = await resolveFindingPermissionContextForOrg({
    ...options,
    action: 'finding.view',
  });
  if (!can(options.actorRole, 'finding.view', permCtx)) {
    throw new ForbiddenError();
  }

  const findingRow = await getRepositories().findings.getById(options.orgId, options.findingId, {
    responderMode: options.actorRole === 'AUDITEE_RESPONDER',
  });
  const latestRetestByFindingId = await resolveLatestAccessibleRetestsForFindings({
    orgId: options.orgId,
    findingIds: [findingRow.id],
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });
  return {
    finding: toAuditFindingDto(findingRow, latestRetestByFindingId.get(findingRow.id) ?? null),
  };
}

export async function updateFindingForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: UpdateFindingInput;
}): Promise<{ readonly finding: AuditFindingDto }> {
  const repos = getRepositories();
  const existing = await repos.findings.getById(options.orgId, options.findingId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    const responderViewCtx: PermissionContext = {
      isResponderOnAudit,
      sharedWithAuditee: existing.sharedWithAuditee,
      internalOnly: existing.internalOnly,
    };
    if (!can(options.actorRole, 'finding.view', responderViewCtx)) {
      throw new NotFoundError('Finding not found');
    }
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  if (!can(options.actorRole, 'finding.update', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot update findings while audit is ${auditRow.status}`,
    });
  }

  const validAreaKey =
    options.input.areaKey !== undefined
      ? assertAreaExistsInAttachedTemplates(auditRow, options.input.areaKey)
      : undefined;
  await ensureSystemCatalogSeeded();
  const baseProfile = resolveProfile(getAuditProfiles(), auditRow.party, auditRow.objectives);
  await assertClassificationPermittedForAudit(auditRow, options.input.classification);

  const updated = await repos.findings.update(
    options.orgId,
    existing.id,
    {
      ...(options.input.title !== undefined ? { title: options.input.title } : {}),
      ...(options.input.description !== undefined
        ? { description: options.input.description }
        : {}),
      ...(options.input.affectedAsset !== undefined
        ? { affectedAsset: options.input.affectedAsset }
        : {}),
      ...(validAreaKey !== undefined ? { areaKey: validAreaKey } : {}),
      ...(options.input.linkedItemIds !== undefined
        ? { linkedItemIds: options.input.linkedItemIds }
        : {}),
      ...(options.input.likelihood !== undefined ? { likelihood: options.input.likelihood } : {}),
      ...(options.input.impact !== undefined ? { impact: options.input.impact } : {}),
      ...(options.input.cvssVector !== undefined ? { cvssVector: options.input.cvssVector } : {}),
      ...(options.input.cweId !== undefined ? { cweId: options.input.cweId } : {}),
      ...(options.input.affectedLocations !== undefined
        ? { affectedLocations: options.input.affectedLocations }
        : {}),
      ...(options.input.proofRequest !== undefined
        ? { proofRequest: options.input.proofRequest }
        : {}),
      ...(options.input.proofResponse !== undefined
        ? { proofResponse: options.input.proofResponse }
        : {}),
      ...(options.input.classification !== undefined
        ? { classification: options.input.classification }
        : {}),
      ...(options.input.sharedWithAuditee !== undefined
        ? { sharedWithAuditee: options.input.sharedWithAuditee }
        : {}),
      ...(options.input.stepsToReproduce !== undefined
        ? { stepsToReproduce: options.input.stepsToReproduce }
        : {}),
      ...(options.input.remediation !== undefined
        ? { remediation: options.input.remediation }
        : {}),
      ...(options.input.references !== undefined ? { references: options.input.references } : {}),
      ...(options.input.internalOnly !== undefined
        ? { internalOnly: options.input.internalOnly }
        : {}),
      ...(options.input.status !== undefined ? { status: options.input.status } : {}),
    },
    {
      requireEditableAudit: true,
      validateInTx: (lockedExisting) => {
        const nextSharedWithAuditee =
          options.input.sharedWithAuditee ?? lockedExisting.sharedWithAuditee;
        const nextInternalOnly = options.input.internalOnly ?? lockedExisting.internalOnly;
        const visibleBefore = lockedExisting.sharedWithAuditee && !lockedExisting.internalOnly;
        const visibleAfter = nextSharedWithAuditee && !nextInternalOnly;
        const sharedFlagChanged = nextSharedWithAuditee !== lockedExisting.sharedWithAuditee;

        if (
          (visibleBefore !== visibleAfter || sharedFlagChanged) &&
          !can(options.actorRole, 'finding.shareWithAuditee')
        ) {
          throw new ForbiddenError(
            'Only an Owner or Lead Auditor may share findings with the auditee',
          );
        }

        assertCvssPermittedForProfile(baseProfile, {
          likelihood: options.input.likelihood ?? lockedExisting.likelihood,
          impact: options.input.impact ?? lockedExisting.impact,
          status: options.input.status ?? lockedExisting.status,
          cvssVector:
            options.input.cvssVector !== undefined
              ? options.input.cvssVector
              : lockedExisting.cvssVector,
        });

        if (options.input.status !== undefined && options.input.status !== lockedExisting.status) {
          const transitionCheck = canTransitionFinding(
            lockedExisting.status,
            options.input.status,
            options.actorRole,
          );
          if (!transitionCheck.allowed) {
            if (transitionCheck.reasonCode === 'FORBIDDEN_ROLE') {
              throw new ForbiddenError(
                transitionCheck.reasons[0] ??
                  'You do not have permission to perform this finding status transition',
              );
            }
            throw new ApiError({
              code: 'CONFLICT',
              status: 409,
              message:
                transitionCheck.reasons[0] ??
                `Cannot transition finding status from ${lockedExisting.status} to ${options.input.status}.`,
            });
          }
        }
      },
    },
  );

  const updatedFields = Object.keys(options.input).filter(
    (key) => options.input[key as keyof UpdateFindingInput] !== undefined,
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.FINDING_UPDATED,
    entityType: ActivityEntityType.FINDING,
    entityId: updated.id,
    clientIp: options.clientIp,
    meta: {
      auditId: updated.auditId,
      code: updated.code,
      riskLevel: updated.riskLevel,
      riskScore: updated.riskScore,
      status: updated.status,
      ...(updated.classification !== null ? { classification: updated.classification } : {}),
      updatedFields,
    },
  });

  const latestRetestByFindingId = await resolveLatestAccessibleRetestsForFindings({
    orgId: options.orgId,
    findingIds: [updated.id],
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });

  return {
    finding: toAuditFindingDto(updated, latestRetestByFindingId.get(updated.id) ?? null),
  };
}

export async function deleteFindingForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
}): Promise<{ readonly deleted: true }> {
  const permCtx = await resolveFindingPermissionContextForOrg({
    ...options,
    action: 'finding.delete',
  });
  if (!can(options.actorRole, 'finding.delete', permCtx)) {
    throw new ForbiddenError();
  }

  const deleted = await getRepositories().findings.delete(options.orgId, options.findingId, {
    requireEditableAudit: true,
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.FINDING_DELETED,
    entityType: ActivityEntityType.FINDING,
    entityId: deleted.id,
    clientIp: options.clientIp,
    meta: {
      auditId: deleted.auditId,
      code: deleted.code,
    },
  });

  return {
    deleted: true,
  };
}

export async function verifyFindingForOrg(options: {
  readonly orgId: string;
  readonly findingId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: VerifyFindingInput;
}): Promise<{
  readonly finding: AuditFindingDto;
  readonly comment: AuditCommentDto | null;
}> {
  const repos = getRepositories();
  const existing = await repos.findings.getById(options.orgId, options.findingId);
  const auditRow = await repos.audits.getById(options.orgId, existing.auditId);

  if (options.actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = auditRow.responders.some(
      (entry) => entry.user.id === options.actorUserId,
    );
    const responderViewCtx: PermissionContext = {
      isResponderOnAudit,
      sharedWithAuditee: existing.sharedWithAuditee,
      internalOnly: existing.internalOnly,
    };
    if (!can(options.actorRole, 'finding.view', responderViewCtx)) {
      throw new NotFoundError('Finding not found');
    }
    throw new ForbiddenError();
  }

  const isAssignedToAudit = auditRow.assignees.some(
    (entry) => entry.user.id === options.actorUserId,
  );
  const cleanNote = (options.input.note ?? '').trim();
  const hasVerificationNote = cleanNote.length > 0;

  if (
    !can(options.actorRole, 'finding.verify', {
      isAssignedToAudit,
      hasVerificationNote,
    })
  ) {
    throw new ForbiddenError(
      options.actorRole === 'AUDITOR' && isAssignedToAudit
        ? 'An assigned Auditor must include a verification note to manually verify a finding'
        : undefined,
    );
  }

  if (!isAuditChecklistEditable(auditRow.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot verify findings while audit is ${auditRow.status}`,
    });
  }

  const verified = await repos.findings.verify(
    options.orgId,
    existing.id,
    {
      verifiedById: options.actorUserId,
      note: hasVerificationNote ? cleanNote : null,
    },
    { requireEditableAudit: true },
  );

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.FINDING_VERIFIED,
    entityType: ActivityEntityType.FINDING,
    entityId: verified.finding.id,
    clientIp: options.clientIp,
    meta: {
      auditId: verified.finding.auditId,
      code: verified.finding.code,
      riskLevel: verified.finding.riskLevel,
      riskScore: verified.finding.riskScore,
      hasNote: hasVerificationNote,
      ...(verified.comment ? { commentId: verified.comment.id } : {}),
    },
  });

  const commentDto: AuditCommentDto | null = verified.comment
    ? {
        id: verified.comment.id,
        auditId: verified.comment.auditId,
        auditItemId: verified.comment.auditItemId,
        auditItem: verified.comment.auditItem
          ? {
              id: verified.comment.auditItem.id,
              itemKey: verified.comment.auditItem.itemKey,
              areaKey: verified.comment.auditItem.areaKey,
            }
          : null,
        findingId: verified.comment.findingId,
        finding: verified.comment.finding
          ? {
              id: verified.comment.finding.id,
              code: verified.comment.finding.code,
            }
          : null,
        author: {
          id: verified.comment.author.id,
          name: verified.comment.author.name,
        },
        body: verified.comment.body,
        createdAt: verified.comment.createdAt.toISOString(),
      }
    : null;

  const latestRetestByFindingId = await resolveLatestAccessibleRetestsForFindings({
    orgId: options.orgId,
    findingIds: [verified.finding.id],
    actorRole: options.actorRole,
    actorUserId: options.actorUserId,
  });

  return {
    finding: toAuditFindingDto(
      verified.finding,
      latestRetestByFindingId.get(verified.finding.id) ?? null,
    ),
    comment: commentDto,
  };
}
