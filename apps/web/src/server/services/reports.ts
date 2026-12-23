import 'server-only';

import { createHash } from 'node:crypto';
import { createRequire } from 'node:module';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

import {
  ActivityAction,
  ActivityEntityType,
  attachActionDueDatesToFindings,
  AuditObjectiveValues,
  AuditOpinionRecordSchema,
  AuthorizationInputSchema,
  buildReportModel,
  can,
  canTransition,
  evaluatePublishGate,
  EventTriggerSchema,
  FindingStatus,
  OrgSettingsSchema,
  proposeFollowUps,
  publishBlockers,
  resolveProfile,
  ScopeInputSchema,
  type AuditObjective,
  type AuditStatus,
  type EventTrigger,
  type OrgSettings,
  type PermissionContext,
  type PublishBlocker,
  type PublishWarning,
  type ReportAuditInput,
  type ReportContractRequirementStatusInput,
  type ReportFollowUpInput,
  type ReportModel,
  type ReportModuleDataInput,
  type ResolvedProfile,
  type Role,
} from '@auditdeck/core';
import {
  getAuditProfiles,
  getRepositories,
  NotFoundError,
  type LoadedAuditReportSource,
  type ReportSnapshotRecord,
} from '@auditdeck/db';
import { toHtml, toMarkdown } from '@auditdeck/report';

import { env } from '../../env';
import { getSecurityLogger, recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import {
  REPORT_RENDER_TOKEN_HEADER,
  signReportRenderToken,
  verifyReportRenderToken,
} from '../report-render-token';
import { getStoredObjectBounded, putStoredObject } from '../storage/s3';
import { toScheduledAuditDto, type ScheduledAuditDto } from './follow-ups';
import { ensureSystemCatalogSeeded } from './templates';

export interface ReportSnapshotSummaryDto {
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

export interface AuditReportPreviewDto {
  readonly auditId: string;
  readonly auditStatus: AuditStatus;
  readonly publishedAt: string | null;
  readonly model: ReportModel;
  readonly markdown: string;
  readonly publishBlockers: readonly PublishBlocker[];
  readonly publishWarnings: readonly PublishWarning[];
  readonly canPublish: boolean;
  readonly snapshots: readonly ReportSnapshotSummaryDto[];
  readonly followUps: readonly ScheduledAuditDto[];
}

export interface PublishAuditReportDto {
  readonly snapshot: ReportSnapshotSummaryDto;
  readonly auditStatus: AuditStatus;
  readonly previousStatus: AuditStatus;
  readonly publishedAt: string;
  readonly model: ReportModel;
  readonly markdown: string;
  readonly snapshots: readonly ReportSnapshotSummaryDto[];
  readonly followUps: readonly ScheduledAuditDto[];
}

const MAX_REPORT_PDF_SIZE_BYTES = 25 * 1024 * 1024;

let testRenderBaseUrlOverride: string | null = null;
const inFlightPdfJobs = new Map<string, Promise<string>>();

export function setReportRenderBaseUrlForTesting(baseUrl: string | null): void {
  testRenderBaseUrlOverride = baseUrl ? baseUrl.replace(/\/+$/, '') : null;
}

export async function waitForAllInFlightReportPdfJobsForTesting(): Promise<void> {
  const pending = Array.from(inFlightPdfJobs.values());
  if (pending.length > 0) {
    await Promise.allSettled(pending);
  }
}

function resolveTrustedRenderBaseUrl(): string {
  if (testRenderBaseUrlOverride !== null) {
    return testRenderBaseUrlOverride;
  }
  const parsed = new URL(env.REPORT_RENDER_BASE_URL ?? env.APP_URL);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('REPORT_RENDER_BASE_URL / APP_URL must use http or https protocol');
  }
  return parsed.origin;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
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
    const sub = objectiveDetails[objective];
    return isPlainRecord(sub) && Object.hasOwn(sub, fieldKey) ? sub[fieldKey] : undefined;
  }
  const hasNested = AuditObjectiveValues.some((key) => Object.hasOwn(objectiveDetails, key));
  if (!hasNested && Object.hasOwn(objectiveDetails, fieldKey)) {
    return objectiveDetails[fieldKey];
  }
  return undefined;
}

function extractTriggerFromDetails(objectiveDetails: unknown): EventTrigger | undefined {
  const raw = getObjectiveField(objectiveDetails, 'EVENT_DRIVEN', 'trigger');
  const parsed = EventTriggerSchema.safeParse(raw);
  return parsed.success ? parsed.data : undefined;
}

function extractFrameworkKeysForProfile(source: LoadedAuditReportSource): readonly string[] {
  if (source.audit.frameworkKeys.length > 0) {
    return source.audit.frameworkKeys;
  }
  const raw = getObjectiveField(source.audit.objectiveDetails, 'COMPLIANCE', 'frameworks');
  if (!Array.isArray(raw)) {
    return [];
  }
  return raw.filter((v): v is string => typeof v === 'string' && v.trim().length > 0);
}

function parseOrgSettingsOrDefault(raw: unknown): OrgSettings {
  const parsed = OrgSettingsSchema.safeParse(raw);
  return parsed.success ? parsed.data : OrgSettingsSchema.parse({});
}

const CONTRACT_REQUIREMENT_STATUSES = new Set<ReportContractRequirementStatusInput['status']>([
  'MET',
  'PARTIALLY_MET',
  'NOT_MET',
  'NOT_ASSESSED',
]);

function extractSecondPartyRequirementResults(
  partyDetails: unknown,
): readonly ReportContractRequirementStatusInput[] | undefined {
  if (!isPlainRecord(partyDetails) || !Array.isArray(partyDetails['requirementResults'])) {
    return undefined;
  }
  const results: ReportContractRequirementStatusInput[] = [];
  for (const item of partyDetails['requirementResults']) {
    if (!isPlainRecord(item) || typeof item['requirement'] !== 'string') {
      continue;
    }
    const rawStatus = item['status'];
    if (
      typeof rawStatus !== 'string' ||
      !CONTRACT_REQUIREMENT_STATUSES.has(
        rawStatus as ReportContractRequirementStatusInput['status'],
      )
    ) {
      continue;
    }
    results.push({
      requirement: item['requirement'],
      status: rawStatus as ReportContractRequirementStatusInput['status'],
      note: typeof item['note'] === 'string' ? item['note'] : null,
    });
  }
  return results.length > 0 ? results : undefined;
}

function resolveProfileForReportSource(source: LoadedAuditReportSource): ResolvedProfile {
  const config = getAuditProfiles();
  const frameworks = extractFrameworkKeysForProfile(source);
  const trigger = extractTriggerFromDetails(source.audit.objectiveDetails);

  return resolveProfile(config, source.audit.party, source.audit.objectives, {
    targets: source.audit.targets.map((t) => t.name),
    targetTypes: source.audit.targets.map((t) => t.type),
    auditee: source.audit.auditee.name,
    ...(frameworks.length > 0 ? { frameworks } : {}),
    ...(trigger !== undefined ? { trigger } : {}),
  });
}

function buildReportModelAndReadinessFromSource(
  source: LoadedAuditReportSource,
  options?: {
    readonly publishedAtOverride?: Date | null;
    readonly referenceNow?: Date;
  },
): {
  readonly profile: ResolvedProfile;
  readonly model: ReportModel;
  readonly blockers: readonly PublishBlocker[];
  readonly warnings: readonly PublishWarning[];
} {
  const referenceNow = options?.referenceNow ?? new Date();
  const effectivePublishedAt =
    options?.publishedAtOverride !== undefined
      ? options.publishedAtOverride
      : source.audit.publishedAt;

  const profile = resolveProfileForReportSource(source);

  const auditForGate = {
    status: source.audit.status,
    partyDetails: source.audit.partyDetails,
    objectiveDetails: source.audit.objectiveDetails,
    opinion: source.audit.opinion,
    scope: source.audit.scope,
    authorization: source.audit.authorization,
  };

  const readiness = evaluatePublishGate(auditForGate, profile, source.gateData);
  const blockers = readiness.blockers;
  const warnings = readiness.warnings;

  const parsedScope = ScopeInputSchema.safeParse(source.audit.scope);
  const parsedAuth = AuthorizationInputSchema.safeParse(source.audit.authorization);
  const parsedOpinion = AuditOpinionRecordSchema.safeParse(source.audit.opinion);

  const auditInput: ReportAuditInput = {
    id: source.audit.id,
    title: source.audit.title,
    party: source.audit.party,
    objectives: source.audit.objectives,
    partyDetails: source.audit.partyDetails,
    objectiveDetails: source.audit.objectiveDetails,
    auditee: source.audit.auditee,
    targets: source.audit.targets,
    templates: source.audit.templates,
    scope: parsedScope.success
      ? {
          inScope: parsedScope.data.inScope,
          outOfScope: parsedScope.data.outOfScope,
          windowStart: parsedScope.data.windowStart ?? null,
          windowEnd: parsedScope.data.windowEnd ?? null,
        }
      : {
          inScope: [],
          outOfScope: [],
        },
    authorization: parsedAuth.success
      ? {
          name: parsedAuth.data.name,
          role: parsedAuth.data.role,
          date: parsedAuth.data.date,
          documentEvidenceId: parsedAuth.data.documentEvidenceId ?? null,
        }
      : null,
    opinion: parsedOpinion.success
      ? {
          value: parsedOpinion.data.value,
          statement: parsedOpinion.data.statement,
          decidedByName: source.audit.opinionDecidedByName,
          decidedById: parsedOpinion.data.decidedById ?? null,
          decidedAt: parsedOpinion.data.decidedAt ?? null,
        }
      : null,
    methodology: source.audit.methodology,
    summaryOverview: source.audit.summaryOverview,
    toolsUsed: source.audit.toolsUsed,
    leadName: source.audit.lead.name,
    auditorNames: source.audit.auditorNames,
    publishedAt: effectivePublishedAt ? effectivePublishedAt.toISOString() : null,
  };

  let followUps: readonly ReportFollowUpInput[] = source.persistedFollowUps;
  if (followUps.length === 0) {
    const orgSettings = parseOrgSettingsOrDefault(source.org.settings);
    const reportableFindings = source.findings.filter(
      (f) => !f.internalOnly && f.status !== FindingStatus.FALSE_POSITIVE,
    );
    const enrichedFindings = attachActionDueDatesToFindings(reportableFindings, source.actions);
    const proposed = proposeFollowUps(
      {
        id: source.audit.id,
        targetIds: source.audit.targets.map((t) => t.id),
        publishedAt: effectivePublishedAt ?? referenceNow,
        retestItems: source.retestItems,
      },
      enrichedFindings,
      orgSettings,
      effectivePublishedAt ?? referenceNow,
    );
    followUps = proposed.map((fu) => ({
      kind: fu.kind,
      dueDate: fu.dueDate.toISOString(),
      targetIds: fu.targetIds,
    }));
  }

  const eventDescription = getObjectiveField(
    source.audit.objectiveDetails,
    'EVENT_DRIVEN',
    'description',
  );
  const scanCoverageNotes = getObjectiveField(
    source.audit.objectiveDetails,
    'VULNERABILITY_CONFIGURATION',
    'scanCoverageNotes',
  );
  const requirementResults = extractSecondPartyRequirementResults(source.audit.partyDetails);

  const moduleData: ReportModuleDataInput = {
    referenceNow: (effectivePublishedAt ?? referenceNow).toISOString(),
    evidence: source.evidence,
    ...(source.retestItems.length > 0
      ? {
          retestItems: source.retestItems.map((item) => ({
            code: item.sourceSnapshot.code,
            title: item.sourceSnapshot.title,
            likelihood: item.sourceSnapshot.likelihood,
            impact: item.sourceSnapshot.impact,
            outcome: item.outcome,
            notes: item.notes,
            testedAt: item.testedAt ? item.testedAt.toISOString() : null,
            sourceAuditTitle: item.sourceSnapshot.sourceAuditTitle ?? null,
          })),
        }
      : {}),
    compliance: {
      frameworks: source.complianceFrameworks,
      evidenceRequests: source.evidenceRequests,
    },
    secondParty: {
      ...(requirementResults !== undefined ? { requirementResults } : {}),
      correctiveActionPlans: source.correctiveActionPlans,
    },
    pentest: {
      attackSteps: source.attackSteps,
      seCampaigns: source.seCampaigns,
    },
    riskAssessment: {
      assets: source.assets,
      riskEntries: source.riskEntries,
    },
    eventDriven: {
      description: typeof eventDescription === 'string' ? eventDescription : null,
      timeline: source.timelineEntries,
    },
    vulnerability: {
      scanCoverageNotes: typeof scanCoverageNotes === 'string' ? scanCoverageNotes : null,
    },
  };

  const model = buildReportModel(
    auditInput,
    profile,
    source.items,
    source.findings,
    source.actions,
    followUps,
    moduleData,
    {
      id: source.org.id,
      name: source.org.name,
    },
  );

  return {
    profile,
    model,
    blockers,
    warnings,
  };
}

export function toSnapshotSummaryDto(row: ReportSnapshotRecord): ReportSnapshotSummaryDto {
  return {
    id: row.id,
    auditId: row.auditId,
    version: row.version,
    publishedAt: row.publishedAt.toISOString(),
    publishedBy: {
      id: row.publishedBy.id,
      name: row.publishedBy.name,
    },
    pdfReady: typeof row.pdfKey === 'string' && row.pdfKey.length > 0,
    markdownDownloadUrl: `/api/v1/reports/${encodeURIComponent(row.id)}.md`,
    pdfDownloadUrl: `/api/v1/reports/${encodeURIComponent(row.id)}.pdf`,
  };
}

function buildPermissionContextForSource(
  source: LoadedAuditReportSource,
  actorRole: Role,
  actorUserId: string,
): PermissionContext {
  if (actorRole === 'AUDITEE_RESPONDER') {
    const isResponderOnAudit = source.audit.responderUserIds.includes(actorUserId);
    if (!isResponderOnAudit) {
      throw new NotFoundError('Audit not found');
    }
    return {
      isResponderOnAudit: true,
      auditStatus: source.audit.status,
    };
  }

  const isSharedWithViewer = source.audit.sharedViewerUserIds.includes(actorUserId);
  if (
    actorRole === 'VIEWER' &&
    ((source.audit.status !== 'PUBLISHED' && source.audit.status !== 'CLOSED') ||
      !isSharedWithViewer)
  ) {
    throw new NotFoundError('Audit not found');
  }

  return {
    isAssignedToAudit: source.audit.assigneeUserIds.includes(actorUserId),
    auditStatus: source.audit.status,
    isPublished: source.audit.status === 'PUBLISHED' || source.audit.status === 'CLOSED',
    isSharedWithViewer,
  };
}

function buildPermissionContextForSnapshot(
  snapshot: ReportSnapshotRecord,
  actorRole: Role,
  actorUserId: string,
): PermissionContext {
  if (actorRole === 'AUDITEE_RESPONDER') {
    const isResponder = snapshot.audit.responders.some((r) => r.userId === actorUserId);
    if (!isResponder) {
      throw new NotFoundError('Report snapshot not found');
    }
    return {
      isResponderOnAudit: true,
      auditStatus: snapshot.audit.status,
    };
  }

  const isSharedWithViewer = snapshot.audit.sharedWithViewerIds.includes(actorUserId);
  if (
    actorRole === 'VIEWER' &&
    ((snapshot.audit.status !== 'PUBLISHED' && snapshot.audit.status !== 'CLOSED') ||
      !isSharedWithViewer)
  ) {
    throw new NotFoundError('Report snapshot not found');
  }

  return {
    isAssignedToAudit: snapshot.audit.assignees.some((a) => a.userId === actorUserId),
    auditStatus: snapshot.audit.status,
    isPublished: snapshot.audit.status === 'PUBLISHED' || snapshot.audit.status === 'CLOSED',
    isSharedWithViewer,
  };
}

function buildBlockerFields(blockers: readonly PublishBlocker[]): Record<string, string> {
  const fields: Record<string, string> = {};
  for (const blocker of blockers) {
    const key = blocker.field ?? blocker.gate ?? blocker.code;
    fields[key] = Object.hasOwn(fields, key)
      ? `${fields[key]} ${blocker.message}`
      : blocker.message;
  }
  return fields;
}

export function slugifyReportFileName(title: string, version: number, ext: 'md' | 'pdf'): string {
  const base =
    title
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-+|-+$/g, '')
      .slice(0, 64) || 'audit-report';
  return `${base}-v${version}.${ext}`;
}

export function extractStoredReportModel(snapshot: ReportSnapshotRecord): ReportModel {
  if (!isPlainRecord(snapshot.data) || snapshot.data['schemaVersion'] !== 1) {
    throw new ApiError({
      code: 'INTERNAL_ERROR',
      status: 500,
      message: 'Stored report snapshot data is malformed',
    });
  }
  return snapshot.data as unknown as ReportModel;
}

interface PlaywrightChromiumBrowser {
  newContext(options?: {
    readonly javaScriptEnabled?: boolean;
    readonly extraHTTPHeaders?: Readonly<Record<string, string>>;
  }): Promise<{
    route(
      urlPattern: string,
      handler: (route: {
        request(): { url(): string };
        continue(): Promise<void>;
        abort(errorCode?: string): Promise<void>;
      }) => Promise<void>,
    ): Promise<void>;
    newPage(): Promise<{
      goto(
        url: string,
        options?: { readonly waitUntil?: 'load' | 'networkidle'; readonly timeout?: number },
      ): Promise<{ status(): number } | null>;
      pdf(options?: {
        readonly format?: string;
        readonly printBackground?: boolean;
      }): Promise<Buffer>;
    }>;
    close(): Promise<void>;
  }>;
  close(): Promise<void>;
}

export interface PlaywrightChromiumLike {
  launch(options?: {
    readonly headless?: boolean;
    readonly chromiumSandbox?: boolean;
    readonly args?: readonly string[];
  }): Promise<PlaywrightChromiumBrowser>;
}

let testChromiumOverride: PlaywrightChromiumLike | null = null;

export function setReportChromiumForTesting(override: PlaywrightChromiumLike | null): void {
  testChromiumOverride = override;
}

function loadPlaywrightChromium(): PlaywrightChromiumLike {
  if (testChromiumOverride !== null) {
    return testChromiumOverride;
  }

  const candidateUrls = [
    pathToFileURL(path.join(process.cwd(), 'apps/web/package.json')).href,
    pathToFileURL(path.join(process.cwd(), 'package.json')).href,
    import.meta.url,
  ];

  for (const baseHref of candidateUrls) {
    try {
      const req = createRequire(/* turbopackIgnore: true */ baseHref);
      const pwTestPkgPath = req.resolve(
        /* turbopackIgnore: true */ '@playwright/test/package.json',
      );
      const pwCore = createRequire(/* turbopackIgnore: true */ pwTestPkgPath)(
        /* turbopackIgnore: true */ 'playwright-core',
      ) as {
        readonly chromium: PlaywrightChromiumLike;
      };
      if (pwCore?.chromium) {
        return pwCore.chromium;
      }
    } catch {
      // Try next base path
    }
  }

  throw new Error('Unable to resolve playwright-core chromium runtime');
}

function isUnsupportedLinuxSandboxError(err: unknown): boolean {
  if (!(err instanceof Error)) {
    return false;
  }
  return /no usable sandbox|--no-sandbox|zygote_host_impl_linux|setuid_sandbox/i.test(err.message);
}

async function launchChromiumForPdf(
  chromium: PlaywrightChromiumLike,
): Promise<PlaywrightChromiumBrowser> {
  const args = ['--disable-dev-shm-usage'] as const;
  const disableOsSandbox = process.env.REPORT_PDF_CHROMIUM_SANDBOX === 'false';
  if (disableOsSandbox) {
    return chromium.launch({
      headless: true,
      chromiumSandbox: false,
      args,
    });
  }

  try {
    return await chromium.launch({
      headless: true,
      chromiumSandbox: true,
      args,
    });
  } catch (err) {
    // Restricted Linux containers / CI runners with AppArmor unprivileged_userns disabled cannot
    // initialize Chromium's user-namespace sandbox; fall back cleanly while keeping JS disabled
    // and the single-URL egress allowlist active.
    if (process.platform === 'linux' && isUnsupportedLinuxSandboxError(err)) {
      getSecurityLogger().warn('report.pdf_chromium_sandbox_fallback', {
        reason: 'linux_userns_unavailable',
      });
      return chromium.launch({
        headless: true,
        chromiumSandbox: false,
        args,
      });
    }
    throw err;
  }
}

function buildReportArtifactStorageKey(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly reportId: string;
  readonly version: number;
  readonly ext: 'html' | 'pdf';
}): string {
  return `reports/${options.orgId}/${options.auditId}/v${options.version}-${options.reportId}.${options.ext}`;
}

async function runReportPdfJobInternal(options: {
  readonly orgId: string;
  readonly reportId: string;
}): Promise<string> {
  const repos = getRepositories();
  const snapshot = await repos.reports.getById(options.orgId, options.reportId);
  if (snapshot.pdfKey && snapshot.pdfKey.length > 0) {
    return snapshot.pdfKey;
  }

  const model = extractStoredReportModel(snapshot);
  const standaloneHtml = toHtml(model);

  const baseUrl = resolveTrustedRenderBaseUrl();
  const renderToken = signReportRenderToken({
    orgId: options.orgId,
    reportId: snapshot.id,
  });
  const targetHtmlUrl = `${baseUrl}/api/v1/reports/${encodeURIComponent(snapshot.id)}/html`;

  const chromium = loadPlaywrightChromium();
  const browser = await launchChromiumForPdf(chromium);

  let pdfBytes: Uint8Array;
  try {
    const context = await browser.newContext({
      javaScriptEnabled: false,
      extraHTTPHeaders: {
        [REPORT_RENDER_TOKEN_HEADER]: renderToken,
      },
    });
    // Strict egress guard: headless Chromium may ONLY load the single snapshot HTML route URL
    await context.route('**/*', async (route) => {
      if (route.request().url() === targetHtmlUrl) {
        await route.continue();
        return;
      }
      await route.abort('blockedbyclient');
    });

    const page = await context.newPage();
    const response = await page.goto(targetHtmlUrl, {
      waitUntil: 'load',
      timeout: 20_000,
    });
    if (!response || response.status() !== 200) {
      throw new Error(
        `Snapshot HTML route returned HTTP ${response ? String(response.status()) : 'no response'}`,
      );
    }

    const pdfBuffer = await page.pdf({
      format: 'A4',
      printBackground: true,
    });
    pdfBytes = new Uint8Array(pdfBuffer);
    await context.close();
  } finally {
    await browser.close();
  }

  const htmlBytes = new Uint8Array(Buffer.from(standaloneHtml, 'utf8'));
  const htmlSha256 = createHash('sha256').update(htmlBytes).digest('hex');
  const pdfSha256 = createHash('sha256').update(pdfBytes).digest('hex');

  const htmlKey = buildReportArtifactStorageKey({
    orgId: options.orgId,
    auditId: snapshot.auditId,
    reportId: snapshot.id,
    version: snapshot.version,
    ext: 'html',
  });
  const pdfKey = buildReportArtifactStorageKey({
    orgId: options.orgId,
    auditId: snapshot.auditId,
    reportId: snapshot.id,
    version: snapshot.version,
    ext: 'pdf',
  });

  await Promise.all([
    putStoredObject({
      storageKey: htmlKey,
      bytes: htmlBytes,
      contentType: 'text/html; charset=utf-8',
      sha256Hex: htmlSha256,
      ifNoneMatchStar: false,
    }),
    putStoredObject({
      storageKey: pdfKey,
      bytes: pdfBytes,
      contentType: 'application/pdf',
      sha256Hex: pdfSha256,
      ifNoneMatchStar: false,
    }),
  ]);

  await repos.reports.updateArtifactKeys(options.orgId, snapshot.id, {
    htmlKey,
    pdfKey,
  });

  return pdfKey;
}

/**
 * Ensures the PDF artifact for `(orgId, reportId)` is rendered via Playwright Chromium and stored
 * in S3-compatible object storage, coalescing concurrent callers onto a single render job.
 */
export function ensureReportPdfGenerated(options: {
  readonly orgId: string;
  readonly reportId: string;
}): Promise<string> {
  const jobKey = `${options.orgId}:${options.reportId}`;
  const existing = inFlightPdfJobs.get(jobKey);
  if (existing) {
    return existing;
  }

  const promise = runReportPdfJobInternal(options).finally(() => {
    inFlightPdfJobs.delete(jobKey);
  });
  inFlightPdfJobs.set(jobKey, promise);
  return promise;
}

/**
 * Enqueues background Playwright Chromium PDF rendering for a newly published `ReportSnapshot`
 * (`PLAN 6.2`), logging failures without rejecting the already-committed HTTP publish response.
 */
export function enqueueReportPdfJob(options: {
  readonly orgId: string;
  readonly reportId: string;
}): void {
  if (env.REPORT_PDF_MODE === 'deferred') {
    // A separate worker (`REPORT_PDF_MODE=worker`) picks the snapshot up from the database.
    return;
  }
  void ensureReportPdfGenerated(options).catch((err) => {
    getSecurityLogger().warn('report.pdf_job_failed', {
      reportId: options.reportId,
      errorName: err instanceof Error ? err.name : 'UnknownError',
      errorMessage: err instanceof Error ? err.message : 'PDF rendering failed',
    });
  });
}

function evaluatePublishTransitionOrThrow(options: {
  readonly source: LoadedAuditReportSource;
  readonly profile: ResolvedProfile;
  readonly actorRole: Role;
}): void {
  const currentStatus = options.source.audit.status;
  if (currentStatus === 'CLOSED' || currentStatus === 'ARCHIVED') {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot publish report while audit is ${currentStatus}`,
    });
  }
  if (currentStatus !== 'IN_REVIEW' && currentStatus !== 'PUBLISHED') {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Audit must be IN_REVIEW to publish (current status: ${currentStatus})`,
    });
  }

  // Evaluate identical FR-31 transition & profile/gate checks (for PUBLISHED republish, evaluate
  // from IN_REVIEW -> PUBLISHED so required profile fields and publishBlockers are enforced).
  const effectiveFromStatus = currentStatus === 'PUBLISHED' ? 'IN_REVIEW' : currentStatus;
  const auditForGate = {
    status: effectiveFromStatus,
    partyDetails: options.source.audit.partyDetails,
    objectiveDetails: options.source.audit.objectiveDetails,
    opinion: options.source.audit.opinion,
    scope: options.source.audit.scope,
    authorization: options.source.audit.authorization,
  };

  const check = canTransition(
    effectiveFromStatus,
    'PUBLISHED',
    options.actorRole,
    options.profile,
    auditForGate,
    options.source.gateData,
  );

  if (!check.allowed) {
    if (check.reasonCode === 'FORBIDDEN_ROLE') {
      throw new ForbiddenError(
        check.reasons[0] ?? 'Only an Owner or Lead Auditor may publish an audit report',
      );
    }

    if (check.reasonCode === 'INVALID_TRANSITION') {
      throw new ApiError({
        code: 'CONFLICT',
        status: 409,
        message: check.reasons[0] ?? `Audit must be IN_REVIEW to publish`,
      });
    }

    const allBlockers = publishBlockers(auditForGate, options.profile, options.source.gateData);
    const fields = buildBlockerFields(allBlockers);
    if (Object.keys(fields).length === 0) {
      fields['status'] = check.reasons.join(' ') || 'Audit publish preconditions not met.';
    }

    throw new ApiError({
      code: 'VALIDATION_ERROR',
      status: 422,
      message: check.reasons.join(' ') || 'Audit publish preconditions not met.',
      fields,
    });
  }
}

/**
 * Live report preview (`GET /api/v1/audits/:id/report/preview`, `FR-60`, `PLAN 6.2`).
 * Loads org-scoped audit state first so cross-org IDs always return `404` (`NFR-2`), then checks
 * `report.preview` RBAC.
 */
export async function previewAuditReportForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditReportPreviewDto> {
  await ensureSystemCatalogSeeded();
  const source = await getRepositories().reports.loadReportSource(options.orgId, options.auditId);
  const permCtx = buildPermissionContextForSource(source, options.actorRole, options.actorUserId);

  if (!can(options.actorRole, 'report.preview', permCtx)) {
    throw new ForbiddenError();
  }

  const { profile, model, blockers, warnings } = buildReportModelAndReadinessFromSource(source);
  const markdown = toMarkdown(model);
  const isPublishableStatus =
    source.audit.status === 'IN_REVIEW' || source.audit.status === 'PUBLISHED';
  const transitionCheck = isPublishableStatus
    ? canTransition(
        'IN_REVIEW',
        'PUBLISHED',
        options.actorRole,
        profile,
        {
          status: 'IN_REVIEW',
          partyDetails: source.audit.partyDetails,
          objectiveDetails: source.audit.objectiveDetails,
          opinion: source.audit.opinion,
          scope: source.audit.scope,
          authorization: source.audit.authorization,
        },
        source.gateData,
      )
    : null;
  const canActorPublish = Boolean(transitionCheck?.allowed);

  const scheduledRows = await getRepositories().reports.listScheduledAudits(options.orgId, {
    sourceAuditId: source.audit.id,
  });

  return {
    auditId: source.audit.id,
    auditStatus: source.audit.status,
    publishedAt: source.audit.publishedAt ? source.audit.publishedAt.toISOString() : null,
    model,
    markdown,
    publishBlockers: blockers,
    publishWarnings: warnings,
    canPublish: canActorPublish,
    snapshots: source.snapshots.map(toSnapshotSummaryDto),
    followUps: scheduledRows.map(toScheduledAuditDto),
  };
}

export async function previewAuditReportOrNullForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<AuditReportPreviewDto | null> {
  try {
    return await previewAuditReportForOrg(options);
  } catch (err) {
    if (err instanceof NotFoundError || err instanceof ForbiddenError) {
      return null;
    }
    throw err;
  }
}

/**
 * Publishes an audit report (`POST /api/v1/audits/:id/report/publish`, `FR-31`, `FR-60`, `FR-61`, `PLAN 6.2`):
 * 1. Verifies org-scoped audit ownership (`404` across orgs for all roles) and `audit.publish` RBAC (`403`).
 * 2. Acquires `Audit FOR UPDATE` row lock; requires `IN_REVIEW` (initial publish) or `PUBLISHED` (republish `v(n+1)`),
 *    returning `409 CONFLICT` for `DRAFT`, `IN_PROGRESS`, `CLOSED`, or `ARCHIVED`.
 * 3. Evaluates `canTransition('IN_REVIEW', 'PUBLISHED', ...)` (`403` on role denial, `422` on blockers / invalid details).
 * 4. Builds immutable `ReportModel` + `toMarkdown(model)` and persists `ReportSnapshot` (`version = n + 1`),
 *    transitioning `IN_REVIEW` to `PUBLISHED`.
 * 5. Records `ActivityAction.REPORT_PUBLISHED` and enqueues the Playwright Chromium PDF job.
 */
export async function publishAuditReportForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly enqueuePdf?: boolean;
}): Promise<PublishAuditReportDto> {
  await ensureSystemCatalogSeeded();
  const repos = getRepositories();

  // Org-scoped check first so cross-org IDs always return 404 NOT_FOUND across all roles (NFR-2)
  await repos.audits.getById(options.orgId, options.auditId);

  if (!can(options.actorRole, 'audit.publish')) {
    throw new ForbiddenError('Only an Owner or Lead Auditor may publish an audit report');
  }

  const published = await repos.reports.publishAuditSnapshot(options.orgId, options.auditId, {
    publishedById: options.actorUserId,
    buildSnapshotInTx: ({ source, publishedAt }) => {
      const { profile, model } = buildReportModelAndReadinessFromSource(source, {
        publishedAtOverride: publishedAt,
        referenceNow: publishedAt,
      });

      evaluatePublishTransitionOrThrow({
        source,
        profile,
        actorRole: options.actorRole,
      });

      const markdown = toMarkdown(model);
      return {
        model,
        markdown,
        extra: source.snapshots,
      };
    },
  });

  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorUserId,
    action: ActivityAction.REPORT_PUBLISHED,
    entityType: ActivityEntityType.REPORT_SNAPSHOT,
    entityId: published.snapshot.id,
    clientIp: options.clientIp,
    meta: {
      auditId: options.auditId,
      reportId: published.snapshot.id,
      version: published.snapshot.version,
      previousStatus: published.previousStatus,
    },
  });

  if (options.enqueuePdf !== false) {
    enqueueReportPdfJob({
      orgId: options.orgId,
      reportId: published.snapshot.id,
    });
  }

  const allSnapshots = [published.snapshot, ...(published.extra ?? [])];

  return {
    snapshot: toSnapshotSummaryDto(published.snapshot),
    auditStatus: 'PUBLISHED',
    previousStatus: published.previousStatus,
    publishedAt: published.publishedAt.toISOString(),
    model: published.model,
    markdown: published.snapshot.markdown,
    snapshots: allSnapshots.map(toSnapshotSummaryDto),
    followUps: published.scheduledAudits.map(toScheduledAuditDto),
  };
}

/**
 * Ensures an audit transitioned to `PUBLISHED` via `/api/v1/audits/:id/transition` also freezes
 * a `ReportSnapshot` `v1` in PostgreSQL under an `Audit FOR UPDATE` row lock (`SPEC FR-60`),
 * and enqueues background PDF generation when an HTTP render endpoint is active.
 */
export async function ensureInitialSnapshotOnStatusPublishForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorUserId: string;
}): Promise<void> {
  const repos = getRepositories();
  const created = await repos.reports.createInitialSnapshotIfMissing(
    options.orgId,
    options.auditId,
    {
      publishedById: options.actorUserId,
      buildFromSourceInTx: (source) => {
        const snapshotTimestamp = source.audit.publishedAt ?? new Date();
        const { model } = buildReportModelAndReadinessFromSource(source, {
          publishedAtOverride: snapshotTimestamp,
          referenceNow: snapshotTimestamp,
        });
        return {
          data: model,
          markdown: toMarkdown(model),
          ...(source.audit.publishedAt ? { publishedAt: source.audit.publishedAt } : {}),
        };
      },
    },
  );

  if (created && (env.NODE_ENV !== 'test' || testRenderBaseUrlOverride !== null)) {
    enqueueReportPdfJob({
      orgId: options.orgId,
      reportId: created.id,
    });
  }
}

export async function getReportSnapshotJsonForOrg(options: {
  readonly orgId: string;
  readonly reportId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{
  readonly snapshot: ReportSnapshotSummaryDto;
  readonly model: ReportModel;
  readonly markdown: string;
}> {
  const snapshot = await getRepositories().reports.getById(options.orgId, options.reportId);
  const permCtx = buildPermissionContextForSnapshot(
    snapshot,
    options.actorRole,
    options.actorUserId,
  );
  if (!can(options.actorRole, 'report.view', permCtx)) {
    throw new ForbiddenError();
  }

  return {
    snapshot: toSnapshotSummaryDto(snapshot),
    model: extractStoredReportModel(snapshot),
    markdown: snapshot.markdown,
  };
}

export async function downloadReportMarkdownForOrg(options: {
  readonly orgId: string;
  readonly reportId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{
  readonly markdown: string;
  readonly fileName: string;
}> {
  const snapshot = await getRepositories().reports.getById(options.orgId, options.reportId);
  const permCtx = buildPermissionContextForSnapshot(
    snapshot,
    options.actorRole,
    options.actorUserId,
  );
  if (!can(options.actorRole, 'report.view', permCtx)) {
    throw new ForbiddenError();
  }

  const model = extractStoredReportModel(snapshot);
  return {
    markdown: snapshot.markdown,
    fileName: slugifyReportFileName(model.title, snapshot.version, 'md'),
  };
}

/** Seconds a client should wait before retrying a PDF that the worker has not rendered yet. */
export const PDF_NOT_READY_RETRY_AFTER_SECONDS = 10;
/** How long a download request waits for the worker before answering 503 (deferred mode). */
const DEFAULT_DEFERRED_PDF_WAIT_MS = 25_000;
const DEFERRED_PDF_POLL_MS = 1_000;
let deferredPdfWaitMs = DEFAULT_DEFERRED_PDF_WAIT_MS;

export function setDeferredPdfWaitMsForTesting(waitMs: number | null): void {
  deferredPdfWaitMs = waitMs ?? DEFAULT_DEFERRED_PDF_WAIT_MS;
}

/**
 * Deferred mode: the PDF worker renders a just-published report within seconds, so a download
 * clicked right after publishing waits for it instead of failing straight away.
 */
async function waitForWorkerRenderedPdfKey(orgId: string, reportId: string): Promise<string> {
  const repos = getRepositories();
  const deadline = Date.now() + deferredPdfWaitMs;
  for (;;) {
    const current = await repos.reports.getById(orgId, reportId);
    if (current.pdfKey) {
      return current.pdfKey;
    }
    if (Date.now() + DEFERRED_PDF_POLL_MS > deadline) {
      throw new PdfNotReadyError();
    }
    await new Promise((resolve) => setTimeout(resolve, DEFERRED_PDF_POLL_MS));
  }
}

class PdfNotReadyError extends ApiError {
  constructor() {
    super({
      code: 'SERVICE_UNAVAILABLE',
      status: 503,
      message: 'The PDF is being generated. Try again in a moment.',
      headers: { 'Retry-After': String(PDF_NOT_READY_RETRY_AFTER_SECONDS) },
    });
    this.name = 'PdfNotReadyError';
  }
}

export async function resolveSnapshotPdfBytesForOrg(
  orgId: string,
  snapshot: ReportSnapshotRecord,
): Promise<{
  readonly pdfBytes: Uint8Array;
  readonly fileName: string;
}> {
  const repos = getRepositories();
  const model = extractStoredReportModel(snapshot);

  const deferred = env.REPORT_PDF_MODE === 'deferred';

  try {
    let pdfKey = snapshot.pdfKey;

    if (!pdfKey && deferred) {
      pdfKey = await waitForWorkerRenderedPdfKey(orgId, snapshot.id);
    }

    if (!pdfKey) {
      pdfKey = await ensureReportPdfGenerated({
        orgId,
        reportId: snapshot.id,
      });
    }

    let stored = await getStoredObjectBounded(pdfKey, MAX_REPORT_PDF_SIZE_BYTES);
    if (stored.status === 'not_found') {
      // Re-render if bucket object was missing/evicted
      await repos.reports.updateArtifactKeys(orgId, snapshot.id, { pdfKey: null });
      if (deferred) {
        // The worker re-renders it on its next sweep.
        throw new PdfNotReadyError();
      }
      pdfKey = await ensureReportPdfGenerated({
        orgId,
        reportId: snapshot.id,
      });
      stored = await getStoredObjectBounded(pdfKey, MAX_REPORT_PDF_SIZE_BYTES);
    }

    if (stored.status !== 'ok') {
      throw new Error(`Unexpected object storage read status: ${stored.status}`);
    }

    return {
      pdfBytes: stored.bytes,
      fileName: slugifyReportFileName(model.title, snapshot.version, 'pdf'),
    };
  } catch (err) {
    if (err instanceof ApiError) {
      throw err;
    }
    getSecurityLogger().warn('report.pdf_download_unavailable', {
      reportId: snapshot.id,
      errorName: err instanceof Error ? err.name : 'UnknownError',
      errorMessage: err instanceof Error ? err.message : 'PDF renderer unavailable',
    });
    throw new ApiError({
      code: 'SERVICE_UNAVAILABLE',
      status: 503,
      message:
        'Report PDF is still being generated or the PDF renderer is temporarily unavailable. Please retry in a few seconds, or download the Markdown (.md) snapshot now.',
      headers: {
        'Retry-After': '5',
      },
    });
  }
}

export async function downloadReportPdfForOrg(options: {
  readonly orgId: string;
  readonly reportId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
}): Promise<{
  readonly pdfBytes: Uint8Array;
  readonly fileName: string;
}> {
  const repos = getRepositories();
  const snapshot = await repos.reports.getById(options.orgId, options.reportId);
  const permCtx = buildPermissionContextForSnapshot(
    snapshot,
    options.actorRole,
    options.actorUserId,
  );
  if (!can(options.actorRole, 'report.view', permCtx)) {
    throw new ForbiddenError();
  }

  return resolveSnapshotPdfBytesForOrg(options.orgId, snapshot);
}

/**
 * Renders the standalone snapshot HTML document (`GET /api/v1/reports/:id/html`), authorizing
 * either a valid short-lived `renderToken` (from the Playwright Chromium PDF job) OR an
 * authenticated MFA-verified session with `report.view`.
 */
export async function renderReportSnapshotHtmlForOrgOrToken(options: {
  readonly reportId: string;
  readonly renderToken: string | null;
  readonly cspNonce?: string | undefined;
  readonly sessionActor: {
    readonly orgId: string;
    readonly userId: string;
    readonly role: Role;
  } | null;
}): Promise<string> {
  const repos = getRepositories();

  if (options.renderToken !== null && options.renderToken.trim().length > 0) {
    const verified = verifyReportRenderToken({
      token: options.renderToken,
      expectedReportId: options.reportId,
    });
    if (!verified) {
      throw new ForbiddenError('Invalid or expired report render token');
    }
    const snapshot = await repos.reports.getById(verified.orgId, verified.reportId);
    const model = extractStoredReportModel(snapshot);
    return toHtml(model, options.cspNonce ? { cspNonce: options.cspNonce } : undefined);
  }

  if (!options.sessionActor) {
    throw new ApiError({
      code: 'UNAUTHORIZED',
      status: 401,
      message: 'Authentication required',
    });
  }

  const snapshot = await repos.reports.getById(options.sessionActor.orgId, options.reportId);
  const permCtx = buildPermissionContextForSnapshot(
    snapshot,
    options.sessionActor.role,
    options.sessionActor.userId,
  );
  if (!can(options.sessionActor.role, 'report.view', permCtx)) {
    throw new ForbiddenError();
  }

  const model = extractStoredReportModel(snapshot);
  return toHtml(model, options.cspNonce ? { cspNonce: options.cspNonce } : undefined);
}
