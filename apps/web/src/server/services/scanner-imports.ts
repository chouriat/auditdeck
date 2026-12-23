import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  can,
  detectScannerFormat,
  isAuditChecklistEditable,
  parseScannerOutput,
  planScannerImport,
  SCANNER_LABELS,
  ScannerParseError,
  TemplateContentSchema,
  type RiskLevel,
  type Role,
  type ScannerFormat,
  type ScannerImportInput,
  type ScannerImportSkipReason,
  type ScannerName,
  type ScannerSeverity,
} from '@auditdeck/core';
import { getRepositories } from '@auditdeck/db';

import { recordOrgActivity } from '../activity-log';
import { ApiError, ForbiddenError } from '../errors';
import { storeGeneratedJsonEvidenceForOrg } from './evidence';

export interface ScannerImportEntryDto {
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
  /** Code of the finding created from this entry (not on a dry run). */
  readonly createdFindingCode: string | null;
}

export interface ScannerImportResultDto {
  readonly format: ScannerFormat;
  readonly scanner: string;
  readonly dryRun: boolean;
  readonly entries: readonly ScannerImportEntryDto[];
  readonly createdCount: number;
  readonly skippedCount: number;
  /** Evidence file holding the imported scanner output (not on a dry run). */
  readonly evidenceId: string | null;
}

function validation(field: string, message: string): ApiError {
  return new ApiError({
    code: 'VALIDATION_ERROR',
    status: 422,
    message,
    fields: { [field]: message },
  });
}

const FORMAT_SCANNER: Readonly<Record<ScannerFormat, ScannerName>> = {
  zap_json: 'zap',
  zap_xml: 'zap',
  nuclei_jsonl: 'nuclei',
  trivy_json: 'trivy',
};

/**
 * FR-81 / PLAN 8.2: imports ZAP, nuclei or Trivy output as draft findings. Drafts are
 * internal-only and unverified, so they stay out of client-facing reports and the publish gate
 * still asks for manual verification of High and Critical ones. Issues that match an existing
 * finding (same scanner rule, or same title) are skipped. With `dryRun` nothing is written.
 */
export async function importScannerOutputForOrg(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorRole: Role;
  readonly actorUserId: string;
  readonly clientIp: string | null;
  readonly input: ScannerImportInput;
}): Promise<{ readonly import: ScannerImportResultDto }> {
  const repos = getRepositories();
  const audit = await repos.audits.getById(options.orgId, options.auditId);
  const isAssignedToAudit = audit.assignees.some((a) => a.user.id === options.actorUserId);
  if (!can(options.actorRole, 'finding.create', { isAssignedToAudit })) {
    throw new ForbiddenError();
  }
  if (!isAuditChecklistEditable(audit.status)) {
    throw new ApiError({
      code: 'CONFLICT',
      status: 409,
      message: `Cannot import findings while the audit is ${audit.status}`,
    });
  }

  const format =
    options.input.format ?? detectScannerFormat(options.input.fileName, options.input.content);
  if (!format) {
    throw validation(
      'format',
      'Could not tell which scanner wrote this file. Choose ZAP, nuclei or Trivy.',
    );
  }
  let issues;
  try {
    issues = parseScannerOutput(format, options.input.content);
  } catch (err) {
    if (err instanceof ScannerParseError) {
      throw validation('content', err.message);
    }
    throw err;
  }

  const areaKeys = [
    ...new Set(
      audit.templates.flatMap((entry) =>
        TemplateContentSchema.parse(entry.templateVersion.content).areas.map((a) => a.key),
      ),
    ),
  ];
  const plan = planScannerImport({
    issues,
    existingFindings: await repos.findings.listDedupKeysByAudit(options.orgId, audit.id),
    availableAreaKeys: areaKeys,
    includeInformational: options.input.includeInformational,
  });
  const selected = options.input.fingerprints ? new Set(options.input.fingerprints) : null;

  const entries: ScannerImportEntryDto[] = [];
  let createdCount = 0;
  for (const entry of plan) {
    const notSelected =
      entry.draft !== null && selected !== null && !selected.has(entry.issue.fingerprint);
    let createdFindingCode: string | null = null;
    if (entry.draft && !notSelected && !options.input.dryRun) {
      const created = await repos.findings.create(
        options.orgId,
        audit.id,
        {
          title: entry.draft.title,
          description: entry.draft.description,
          affectedAsset: entry.draft.affectedAsset,
          areaKey: entry.draft.areaKey,
          likelihood: entry.draft.likelihood,
          impact: entry.draft.impact,
          ...(entry.draft.cweId !== undefined ? { cweId: entry.draft.cweId } : {}),
          affectedLocations: entry.draft.affectedLocations,
          remediation: entry.draft.remediation,
          references: entry.draft.references,
          internalOnly: true,
          sharedWithAuditee: false,
          scannerFingerprint: entry.draft.fingerprint,
        },
        { requireEditableAudit: true },
      );
      createdFindingCode = created.code;
      createdCount += 1;
      await recordOrgActivity({
        orgId: options.orgId,
        actorId: options.actorUserId,
        action: ActivityAction.FINDING_CREATED,
        entityType: ActivityEntityType.FINDING,
        entityId: created.id,
        clientIp: options.clientIp,
        meta: {
          auditId: audit.id,
          code: created.code,
          riskLevel: created.riskLevel,
          riskScore: created.riskScore,
          areaKey: created.areaKey,
          source: 'scanner_import',
          scanner: entry.issue.scanner,
        },
      });
    }
    entries.push({
      fingerprint: entry.issue.fingerprint,
      scanner: entry.issue.scanner,
      ruleId: entry.issue.ruleId,
      title: entry.issue.title,
      severity: entry.issue.severity,
      instanceCount: entry.issue.instances.length,
      areaKey: entry.draft?.areaKey ?? null,
      riskLevel: entry.draft?.riskLevel ?? null,
      skip: notSelected ? 'not_selected' : entry.skip,
      duplicateOf: entry.duplicateOf,
      createdFindingCode,
    });
  }

  let evidenceId: string | null = null;
  if (!options.input.dryRun && createdCount > 0) {
    // Keep the original file with the audit, internal only, so every draft can be traced back.
    const document =
      format === 'zap_json' || format === 'trivy_json'
        ? options.input.content
        : JSON.stringify({
            kind: 'auditdeck.scanner-import',
            format,
            fileName: options.input.fileName,
            content: options.input.content,
          });
    const evidence = await storeGeneratedJsonEvidenceForOrg({
      orgId: options.orgId,
      auditId: audit.id,
      fileName: `scanner-${FORMAT_SCANNER[format]}-${new Date().toISOString().slice(0, 10)}.json`,
      bytes: new TextEncoder().encode(document),
      internalOnly: true,
      uploadedById: options.actorUserId,
      clientIp: options.clientIp,
      source: 'scanner_import',
    });
    evidenceId = evidence.id;
  }

  const scanner = SCANNER_LABELS[FORMAT_SCANNER[format]];
  if (!options.input.dryRun) {
    await recordOrgActivity({
      orgId: options.orgId,
      actorId: options.actorUserId,
      action: ActivityAction.SCANNER_IMPORTED,
      entityType: ActivityEntityType.AUDIT,
      entityId: audit.id,
      clientIp: options.clientIp,
      meta: {
        auditId: audit.id,
        format,
        issueCount: entries.length,
        createdCount,
        ...(evidenceId ? { evidenceId } : {}),
      },
    });
  }

  return {
    import: {
      format,
      scanner,
      dryRun: options.input.dryRun,
      entries,
      createdCount,
      skippedCount: entries.filter((e) => e.skip !== null).length,
      evidenceId,
    },
  };
}
