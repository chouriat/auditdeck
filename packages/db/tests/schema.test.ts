import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { describe, expect, it } from 'vitest';

import {
  ActionStatusValues,
  AuditObjectiveValues,
  AuditPartyValues,
  AuditStatusValues,
  CapDecisionValues,
  ControlStatusValues,
  EvidenceRequestStatusValues,
  FindingClassificationValues,
  FindingStatusValues,
  FrameworkKindValues,
  ItemResultValues,
  RetestOutcomeValues,
  RiskLevelValues,
  RiskStatusValues,
  RiskTreatmentValues,
  RoleValues,
  ScanKindValues,
  ScanRunStatusValues,
  ScheduledAuditKindValues,
  SeCampaignTypeValues,
  TargetTypeValues,
} from '@auditdeck/core';

import * as dbPublicExports from '../src/index.js';

const currentDir = path.dirname(fileURLToPath(import.meta.url));
const schemaPath = path.resolve(currentDir, '../prisma/schema.prisma');

interface ParsedModel {
  readonly name: string;
  readonly body: string;
  readonly scalarFields: ReadonlySet<string>;
  readonly relationForeignKeys: readonly {
    readonly relationField: string;
    readonly fkColumn: string;
    readonly onDelete: string | null;
  }[];
  readonly leadingIndexedColumns: ReadonlySet<string>;
}

function parsePrismaEnums(schemaText: string): ReadonlyMap<string, readonly string[]> {
  const enums = new Map<string, readonly string[]>();
  const enumRegex = /enum\s+(\w+)\s*\{([^}]*)\}/g;
  for (const match of schemaText.matchAll(enumRegex)) {
    const name = match[1]!;
    const values = match[2]!
      .split('\n')
      .map((line) => line.replace(/\/\/.*$/, '').trim())
      .filter((line) => line.length > 0);
    enums.set(name, values);
  }
  return enums;
}

function parsePrismaModels(schemaText: string): ReadonlyMap<string, ParsedModel> {
  const models = new Map<string, ParsedModel>();
  const modelRegex = /model\s+(\w+)\s*\{([^}]*)\}/g;

  for (const match of schemaText.matchAll(modelRegex)) {
    const name = match[1]!;
    const body = match[2]!;
    const lines = body
      .split('\n')
      .map((line) => line.replace(/\/\/.*$/, '').trim())
      .filter((line) => line.length > 0);

    const scalarFields = new Set<string>();
    const leadingIndexedColumns = new Set<string>();
    const relationForeignKeys: Array<{
      readonly relationField: string;
      readonly fkColumn: string;
      readonly onDelete: string | null;
    }> = [];

    for (const line of lines) {
      if (line.startsWith('@@')) {
        // Leading column of @@id([a, ...]), @@unique([a, ...]), or @@index([a, ...]) is B-tree indexed in Postgres
        const attrMatch = /^@@(?:id|unique|index)\(\[\s*(\w+)/.exec(line);
        if (attrMatch?.[1]) {
          leadingIndexedColumns.add(attrMatch[1]);
        }
        continue;
      }

      const fieldTokens = line.split(/\s+/);
      const fieldName = fieldTokens[0];
      if (!fieldName) {
        continue;
      }

      if (/\b@id\b/.test(line) || /\b@unique\b/.test(line)) {
        leadingIndexedColumns.add(fieldName);
      }

      const relMatch = /@relation\(([^)]*)\)/.exec(line);
      if (relMatch?.[1]) {
        const relArgs = relMatch[1];
        const fieldsMatch = /fields:\s*\[\s*(\w+)\s*\]/.exec(relArgs);
        if (fieldsMatch?.[1]) {
          const onDeleteMatch = /onDelete:\s*(\w+)/.exec(relArgs);
          relationForeignKeys.push({
            relationField: fieldName,
            fkColumn: fieldsMatch[1],
            onDelete: onDeleteMatch?.[1] ?? null,
          });
        }
      } else {
        scalarFields.add(fieldName);
      }
    }

    models.set(name, {
      name,
      body,
      scalarFields,
      relationForeignKeys,
      leadingIndexedColumns,
    });
  }

  return models;
}

describe('Prisma schema parity and SPEC §8 invariants (Task 2.1)', () => {
  const schemaText = readFileSync(schemaPath, 'utf8');
  const prismaEnums = parsePrismaEnums(schemaText);
  const prismaModels = parsePrismaModels(schemaText);

  it('keeps all 21 domain enums in exact 1-to-1 sync with @auditdeck/core', () => {
    const expectedEnums: Readonly<Record<string, readonly string[]>> = {
      Role: RoleValues,
      TargetType: TargetTypeValues,
      AuditStatus: AuditStatusValues,
      ItemResult: ItemResultValues,
      RiskLevel: RiskLevelValues,
      FindingStatus: FindingStatusValues,
      ActionStatus: ActionStatusValues,
      AuditParty: AuditPartyValues,
      AuditObjective: AuditObjectiveValues,
      FindingClassification: FindingClassificationValues,
      ControlStatus: ControlStatusValues,
      EvidenceRequestStatus: EvidenceRequestStatusValues,
      CapDecision: CapDecisionValues,
      RiskTreatment: RiskTreatmentValues,
      RiskStatus: RiskStatusValues,
      SeCampaignType: SeCampaignTypeValues,
      ScheduledAuditKind: ScheduledAuditKindValues,
      RetestOutcome: RetestOutcomeValues,
      FrameworkKind: FrameworkKindValues,
      ScanKind: ScanKindValues,
      ScanRunStatus: ScanRunStatusValues,
    };

    expect([...prismaEnums.keys()].sort()).toEqual(Object.keys(expectedEnums).sort());
    for (const [enumName, coreValues] of Object.entries(expectedEnums)) {
      expect(prismaEnums.get(enumName), `Enum ${enumName}`).toEqual([...coreValues]);
    }
  });

  it('defines all 37 SPEC §8 domain models and 5 Better Auth persistence models (Task 2.1 + 2.3 + 10.4 + 11.2)', () => {
    const expectedModels = [
      'Organization',
      'User',
      'Membership',
      'Session',
      'Account',
      'Verification',
      'TwoFactor',
      'Invitation',
      'Auditee',
      'Target',
      'Template',
      'TemplateVersion',
      'Audit',
      'AuditTarget',
      'AuditTemplate',
      'AuditAssignee',
      'AuditResponder',
      'AuditItem',
      'Finding',
      'FindingItem',
      'Evidence',
      'Action',
      'ActionFinding',
      'ScheduledAudit',
      'ReportSnapshot',
      'ShareLink',
      'Framework',
      'FrameworkControl',
      'AuditFramework',
      'AuditControlStatus',
      'EvidenceRequest',
      'EvidenceRequestEvidence',
      'CorrectiveActionPlan',
      'AttackStep',
      'SocialEngineeringCampaign',
      'RetestItem',
      'Asset',
      'RiskEntry',
      'TimelineEntry',
      'Comment',
      'ActivityLog',
      'ScanRun',
    ];

    expect([...prismaModels.keys()].sort()).toEqual([...expectedModels].sort());
  });

  it('indexes every orgId, auditId, and foreign key column across all models (SPEC §8)', () => {
    for (const model of prismaModels.values()) {
      for (const requiredKey of ['orgId', 'auditId']) {
        if (model.scalarFields.has(requiredKey)) {
          expect(
            model.leadingIndexedColumns.has(requiredKey),
            `${model.name}.${requiredKey} must have a leading index or unique/PK constraint`,
          ).toBe(true);
        }
      }

      for (const rel of model.relationForeignKeys) {
        expect(
          model.leadingIndexedColumns.has(rel.fkColumn),
          `${model.name}.${rel.fkColumn} (FK for ${rel.relationField}) must be indexed`,
        ).toBe(true);
      }
    }
  });

  it('enforces PLAN 2.1 onDelete cascade on audit children, restrict on used TemplateVersion, and SetNull on Action.ownerUser', () => {
    const auditCascadeChildren = [
      'AuditTarget',
      'AuditTemplate',
      'AuditAssignee',
      'AuditResponder',
      'AuditItem',
      'Finding',
      'Evidence',
      'Action',
      'ReportSnapshot',
      'AuditFramework',
      'AuditControlStatus',
      'EvidenceRequest',
      'AttackStep',
      'SocialEngineeringCampaign',
      'RetestItem',
      'RiskEntry',
      'TimelineEntry',
      'Comment',
      'ScanRun',
    ];

    for (const modelName of auditCascadeChildren) {
      const model = prismaModels.get(modelName)!;
      const auditRel = model.relationForeignKeys.find((r) => r.fkColumn === 'auditId');
      expect(auditRel?.onDelete, `${modelName}.audit onDelete`).toBe('Cascade');
    }

    const auditTemplate = prismaModels.get('AuditTemplate')!;
    const tplVersionRel = auditTemplate.relationForeignKeys.find(
      (r) => r.fkColumn === 'templateVersionId',
    );
    expect(tplVersionRel?.onDelete).toBe('Restrict');

    const actionModel = prismaModels.get('Action')!;
    const ownerRel = actionModel.relationForeignKeys.find((r) => r.fkColumn === 'ownerUserId');
    expect(ownerRel?.onDelete).toBe('SetNull');
  });

  it('does not export an unscoped PrismaClient or prisma instance from @auditdeck/db public barrel (SPEC §7.2)', () => {
    const exportedKeys = Object.keys(dbPublicExports);
    expect(exportedKeys).not.toContain('prisma');
    expect(exportedKeys).not.toContain('PrismaClient');
    expect(exportedKeys).not.toContain('createPrismaClient');
    expect(exportedKeys).not.toContain('createRepositories');
    expect(exportedKeys).toContain('getRepositories');
    expect(exportedKeys).toContain('seedDatabase');
  });
});
