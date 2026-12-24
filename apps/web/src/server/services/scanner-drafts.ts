import 'server-only';

import {
  ActivityAction,
  ActivityEntityType,
  TemplateContentSchema,
  type RiskLevel,
  type ScannerFindingDraft,
  type ScannerFormat,
  type ScannerName,
} from '@auditdeck/core';

import { recordOrgActivity } from '../activity-log';

/** What a file import (FR-81) and a finished scan (FR-123) do alike with scanner results. */

export const FORMAT_SCANNER: Readonly<Record<ScannerFormat, ScannerName>> = {
  zap_json: 'zap',
  zap_xml: 'zap',
  nuclei_jsonl: 'nuclei',
  trivy_json: 'trivy',
  naabu_jsonl: 'naabu',
};

export function auditAreaKeys(audit: {
  readonly templates: readonly { readonly templateVersion: { readonly content: unknown } }[];
}): readonly string[] {
  return [
    ...new Set(
      audit.templates.flatMap((entry) =>
        TemplateContentSchema.parse(entry.templateVersion.content).areas.map((a) => a.key),
      ),
    ),
  ];
}

/** Always internal, unverified and not shared: a person decides what reaches a report. */
export function toDraftFinding(draft: ScannerFindingDraft) {
  return {
    title: draft.title,
    description: draft.description,
    affectedAsset: draft.affectedAsset,
    areaKey: draft.areaKey,
    likelihood: draft.likelihood,
    impact: draft.impact,
    ...(draft.cweId !== undefined ? { cweId: draft.cweId } : {}),
    affectedLocations: draft.affectedLocations,
    remediation: draft.remediation,
    references: draft.references,
    internalOnly: true,
    sharedWithAuditee: false,
    scannerFingerprint: draft.fingerprint,
  };
}

export async function logDraftFinding(options: {
  readonly orgId: string;
  readonly auditId: string;
  readonly actorId: string | null;
  readonly clientIp: string | null;
  readonly finding: {
    readonly id: string;
    readonly code: string;
    readonly riskLevel: RiskLevel;
    readonly riskScore: number;
    readonly areaKey: string;
  };
  readonly source:
    | { readonly source: 'scanner_import'; readonly scanner: ScannerName }
    | { readonly source: 'scan'; readonly scanner: ScannerName; readonly scanRunId: string };
}): Promise<void> {
  const { finding } = options;
  await recordOrgActivity({
    orgId: options.orgId,
    actorId: options.actorId,
    action: ActivityAction.FINDING_CREATED,
    entityType: ActivityEntityType.FINDING,
    entityId: finding.id,
    clientIp: options.clientIp,
    meta: {
      auditId: options.auditId,
      code: finding.code,
      riskLevel: finding.riskLevel,
      riskScore: finding.riskScore,
      areaKey: finding.areaKey,
      ...options.source,
    },
  });
}
