import { readdirSync, readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { parse } from 'yaml';

import {
  ActionStatus,
  AuditObjective,
  AuditOpinion,
  AuditParty,
  buildReportModel,
  CapDecision,
  ControlStatus,
  createCustomAuditItem,
  DEFAULT_SLA_DAYS,
  deriveControlStatus,
  draftActionsFromFindings,
  EventTrigger,
  EvidenceRequestStatus,
  FindingClassification,
  FindingStatus,
  generateAuditItems,
  ItemResult,
  loadContent,
  proposeFollowUps,
  resolveProfile,
  RetestOutcome,
  RiskStatus,
  RiskTreatment,
  SeCampaignType,
  TargetType,
  type FrameworkDef,
  type GeneratedAuditItem,
  type LoadedContent,
  type OrgSettings,
  type ReportActionInput,
  type ReportAuditInput,
  type ReportAuditItemInput,
  type ReportComplianceControlInput,
  type ReportComplianceFrameworkInput,
  type ReportFindingInput,
  type ReportFollowUpInput,
  type ReportModel,
  type ReportModuleDataInput,
  type ReportOrgInput,
  type ResolvedProfile,
  type TemplateContent,
} from '../../src/index.js';

export type ReportFixtureKey =
  | 'internal-vulnerability'
  | 'external-iso27001-compliance'
  | 'second-party-vendor'
  | 'pentest-with-se'
  | 'pentest-retest'
  | 'risk-assessment'
  | 'incident-driven-review';

export interface ReportFixtureBundle {
  readonly key: ReportFixtureKey;
  readonly description: string;
  readonly org: ReportOrgInput;
  readonly audit: ReportAuditInput;
  readonly profile: ResolvedProfile;
  readonly items: readonly ReportAuditItemInput[];
  readonly findings: readonly ReportFindingInput[];
  readonly actions: readonly ReportActionInput[];
  readonly followUps: readonly ReportFollowUpInput[];
  readonly moduleData: ReportModuleDataInput;
}

const repoRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../../..');
const contentDir = path.join(repoRoot, 'content');

let cachedContent: LoadedContent | null = null;

export function getRealLoadedContent(): LoadedContent {
  if (cachedContent !== null) {
    return cachedContent;
  }
  const templatesDir = path.join(contentDir, 'templates');
  const templateFiles = readdirSync(templatesDir)
    .filter((f) => f.endsWith('.yaml') || f.endsWith('.yml'))
    .sort();

  cachedContent = loadContent({
    auditProfiles: parse(readFileSync(path.join(contentDir, 'audit-profiles.yaml'), 'utf8')),
    frameworks: parse(readFileSync(path.join(contentDir, 'frameworks.yaml'), 'utf8')),
    templates: templateFiles.map((file) =>
      parse(readFileSync(path.join(templatesDir, file), 'utf8')),
    ),
  });
  return cachedContent;
}

function getTemplate(content: LoadedContent, key: string): TemplateContent {
  const found = content.templates.find((tpl) => tpl.key === key);
  if (!found) {
    throw new Error(`Missing seed template "${key}"`);
  }
  return found;
}

function getFramework(content: LoadedContent, key: string): FrameworkDef {
  const found = content.frameworks.frameworks.find((fw) => fw.key === key);
  if (!found) {
    throw new Error(`Missing seed framework "${key}"`);
  }
  return found;
}

interface ItemOverride {
  readonly result: ItemResult;
  readonly notes?: string | null;
}

function materializeAuditItems(
  generated: readonly GeneratedAuditItem[],
  idPrefix: string,
  defaultResult: ItemResult,
  overrides: Readonly<Record<string, ItemOverride>>,
  defaultNote?: string | null,
): readonly (ReportAuditItemInput & { readonly controls: readonly string[] })[] {
  return generated.map((item, idx) => {
    const override = Object.hasOwn(overrides, item.itemKey) ? overrides[item.itemKey] : undefined;
    const result = override?.result ?? defaultResult;
    const notes =
      override !== undefined && override.notes !== undefined
        ? override.notes
        : (defaultNote ?? null);

    return {
      id: `${idPrefix}-item-${String(idx + 1).padStart(3, '0')}`,
      templateKey: item.templateKey,
      areaKey: item.areaKey,
      itemKey: item.itemKey,
      title: item.title,
      isCustom: item.isCustom,
      result,
      notes,
      sortOrder: item.sortOrder,
      controls: item.guidance.controls,
    };
  });
}

function deriveComplianceFrameworkInput(
  framework: FrameworkDef,
  items: readonly (ReportAuditItemInput & { readonly controls: readonly string[] })[],
  overrides: Readonly<
    Record<
      string,
      {
        readonly overrideStatus: ControlStatus;
        readonly overrideJustification: string;
      }
    >
  > = {},
): ReportComplianceFrameworkInput {
  const controls: ReportComplianceControlInput[] = framework.controls.map((ctrl) => {
    const ref = `${framework.key}/${ctrl.id}`;
    const mappedItems = items.filter((item) => item.controls.includes(ref));
    const derived = deriveControlStatus(mappedItems.map((i) => ({ result: i.result })));
    const manualOverride = Object.hasOwn(overrides, ctrl.id) ? overrides[ctrl.id] : undefined;

    return {
      controlId: ctrl.id,
      title: ctrl.title,
      derivedStatus: derived,
      overrideStatus: manualOverride?.overrideStatus ?? null,
      overrideJustification: manualOverride?.overrideJustification ?? null,
      mappedItemKeys: mappedItems.map((i) => i.itemKey),
    };
  });

  return {
    key: framework.key,
    name: framework.name,
    controls,
  };
}

const DEFAULT_FIXTURE_ORG_SETTINGS: Pick<OrgSettings, 'slaDays' | 'reauditMonths'> = {
  slaDays: DEFAULT_SLA_DAYS,
  reauditMonths: 12,
};

/**
 * 1. Internal vulnerability audit (original format) — `INTERNAL` + `['VULNERABILITY_CONFIGURATION']`
 * Exercises: `🔒 Website Security Audit Checklist for Acme Customer Portal`, all 5 item icons
 * (`✅ ❌ ⚠️ ➖ ⬜`), multi-line note collapsing, custom item (`CUST-01`), >5 reportable findings
 * (verifying top-5 cap & open-only 5×5 risk matrix), `internalOnly` + `FALSE_POSITIVE` filtering,
 * drafted actions, follow-ups, and public vs internal evidence filtering.
 */
export function buildInternalVulnerabilityReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const webTemplate = getTemplate(content, 'web-app-security-audit');
  const profile = resolveProfile(content.auditProfiles, AuditParty.INTERNAL, [
    AuditObjective.VULNERABILITY_CONFIGURATION,
  ]);

  const baseGenerated = generateAuditItems([webTemplate], [TargetType.WEBSITE]);
  const customGenerated = createCustomAuditItem(
    {
      templateKey: webTemplate.key,
      areaKey: 'AC',
      title: 'Step-up WebAuthn enforced before high-value wire transfer approval',
      appliesTo: [TargetType.WEBSITE],
    },
    baseGenerated,
  );

  const items = materializeAuditItems(
    [...baseGenerated, customGenerated],
    'vuln',
    ItemResult.PASS,
    {
      'IG-01': {
        result: ItemResult.PASS,
        notes: 'Signed scope & test window\nconfirmed with VP Engineering on 2026-04-01.',
      },
      'AC-04': {
        result: ItemResult.FAIL,
        notes: 'GET /api/v1/invoices/:id returns records across customer accounts (IDOR).',
      },
      'AC-06': {
        result: ItemResult.PARTIAL,
        notes: 'TOTP MFA available for customers, but legacy SMS fallback still enabled.',
      },
      'IV-01': {
        result: ItemResult.FAIL,
        notes: 'Order search filter concatenates raw sort direction into SQL ORDER BY.',
      },
      'SC-04': {
        result: ItemResult.FAIL,
        notes:
          'Content-Security-Policy header missing nonce on /checkout;\nX-Frame-Options absent.',
      },
      'SC-05': {
        result: ItemResult.FAIL,
        notes: 'Session cookie lacks SameSite=Lax and Secure attributes on /auth/callback.',
      },
      'TP-02': {
        result: ItemResult.PARTIAL,
        notes: 'Trivy flagged lodash and sharp CVEs in worker image.',
      },
      'BR-03': {
        result: ItemResult.NA,
        notes: 'Disaster recovery restore test covered under separate Q2 infrastructure exercise.',
      },
      'CM-04': {
        result: ItemResult.NEEDS_REVIEW,
        notes: 'Q3 external pentest vendor selection awaiting CISO sign-off.',
      },
      'CM-05': {
        result: ItemResult.NOT_STARTED,
        notes: null,
      },
      'CUST-01': {
        result: ItemResult.PASS,
        notes: 'Hardware FIDO2 challenge verified on transfers >= EUR 10,000.',
      },
    },
    'Verified against production baseline.',
  );

  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-04-10T15:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-vuln-1',
      code: 'F-001',
      title: 'SQL injection in order history sort parameter',
      description:
        'Unvalidated sort expression in /api/v1/orders allows authenticated users to extract database rows via boolean-blind payloads.',
      affectedAsset: 'https://portal.acme.example/api/v1/orders',
      areaKey: 'IV',
      linkedItemIds: [itemIdByKey.get('IV-01')!],
      likelihood: 5,
      impact: 5,
      remediation:
        'Whitelist allowed sort columns and directions in Prisma query builder; never interpolate raw SQL identifiers.',
      references: ['ASVS 5.0 V5.3.4', 'CWE-89'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
    {
      id: 'f-vuln-2',
      code: 'F-002',
      title: 'Cross-account invoice disclosure (IDOR)',
      description:
        'Invoice download endpoint checks authentication session but omits tenant/customer ownership check.',
      affectedAsset: 'https://portal.acme.example/api/v1/invoices/:id',
      areaKey: 'AC',
      linkedItemIds: [itemIdByKey.get('AC-04')!],
      likelihood: 4,
      impact: 4,
      remediation:
        'Scope every invoice repository lookup by session customerId and add cross-account integration tests.',
      references: ['ASVS 5.0 V4.2.1', 'WSTG-ATHZ-04'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
    {
      id: 'f-vuln-3',
      code: 'F-003',
      title: 'Session cookie missing Secure and SameSite flags on OAuth callback',
      description:
        'The fallback OAuth callback handler sets the session cookie without Secure or SameSite=Lax.',
      affectedAsset: 'https://portal.acme.example/auth/callback',
      areaKey: 'SC',
      linkedItemIds: [itemIdByKey.get('SC-05')!],
      likelihood: 3,
      impact: 4,
      remediation:
        'Centralize cookie serialization with HttpOnly, Secure, and SameSite=Lax across all auth routes.',
      references: ['ASVS 5.0 V3.4.1', 'CWE-614'],
      status: FindingStatus.IN_REMEDIATION,
      manuallyVerified: true,
    },
    {
      id: 'f-vuln-4',
      code: 'F-004',
      title: 'Missing nonce-based Content-Security-Policy on checkout flow',
      description:
        'Checkout routes serve unsafe-inline script policy without frame-ancestors restriction.',
      affectedAsset: 'https://portal.acme.example/checkout',
      areaKey: 'SC',
      linkedItemIds: [itemIdByKey.get('SC-04')!],
      likelihood: 3,
      impact: 3,
      remediation:
        'Deploy per-request CSP nonces and set frame-ancestors none on checkout responses.',
      references: ['ASVS 5.0 V14.4.3'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
    {
      id: 'f-vuln-5',
      code: 'F-005',
      title: 'Outdated image-processing dependency in background worker',
      description:
        'Worker container ships a vulnerable libvips/sharp build reachable via avatar upload.',
      affectedAsset: 'portal-worker:2026.03',
      areaKey: 'TP',
      linkedItemIds: [itemIdByKey.get('TP-02')!],
      likelihood: 2,
      impact: 3,
      remediation: 'Upgrade sharp to >= 0.34.x and enforce Trivy blocking gate in CI.',
      references: ['ASVS 5.0 V14.2.1'],
      status: FindingStatus.FIXED,
      manuallyVerified: false,
    },
    {
      id: 'f-vuln-6',
      code: 'F-006',
      title: 'Legacy SMS MFA fallback remains enabled for standard accounts',
      description: 'Users who enroll TOTP can still downgrade recovery factor to SMS OTP.',
      affectedAsset: 'https://portal.acme.example/settings/security',
      areaKey: 'AC',
      linkedItemIds: [itemIdByKey.get('AC-06')!],
      likelihood: 1,
      impact: 3,
      remediation: 'Disable SMS MFA fallback once TOTP or passkey enrollment completes.',
      references: ['ASVS 5.0 V2.8.6'],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
    },
    {
      id: 'f-vuln-internal',
      code: 'F-007',
      title: 'Internal auditor scratch note on WAF honeypot header',
      description: 'Internal blue-team telemetry note not meant for published distribution.',
      affectedAsset: 'internal-waf-rule-42',
      areaKey: 'IG',
      likelihood: 5,
      impact: 5,
      remediation: 'Internal honey-token rotation task.',
      status: FindingStatus.OPEN,
      manuallyVerified: true,
      internalOnly: true,
    },
    {
      id: 'f-vuln-fp',
      code: 'F-008',
      title: 'Scanner-reported directory listing on /assets',
      description: 'Automated scan flagged /assets, verified to be a static CDN manifest.',
      affectedAsset: 'https://portal.acme.example/assets',
      areaKey: 'VS',
      likelihood: 3,
      impact: 3,
      remediation: 'No action required.',
      status: FindingStatus.FALSE_POSITIVE,
      manuallyVerified: true,
    },
  ];

  const reportableFindings = findings.filter(
    (f) => !f.internalOnly && f.status !== FindingStatus.FALSE_POSITIVE,
  );
  const draftedActions = draftActionsFromFindings(
    reportableFindings,
    DEFAULT_FIXTURE_ORG_SETTINGS,
    new Date(publishedAt),
  );

  const actions: readonly ReportActionInput[] = [
    ...draftedActions.map((draft, idx) => ({
      id: `act-vuln-${idx + 1}`,
      title: draft.title,
      description: draft.description,
      linkedFindingIds: draft.linkedFindingIds,
      ownerName: idx < 2 ? 'Sofia Bernard (Portal Backend Lead)' : 'Platform Engineering Team',
      dueDate: draft.dueDate.toISOString(),
      resources: idx === 0 ? '2 backend engineer-days + DBA review' : '1 sprint engineering slot',
      status: idx === 2 ? ActionStatus.IN_PROGRESS : ActionStatus.TODO,
    })),
    {
      id: 'act-vuln-internal-only',
      title: 'Rotate internal WAF honey-token secret',
      description: 'Linked only to internalOnly finding F-007; must be excluded from snapshot.',
      linkedFindingIds: ['f-vuln-internal'],
      ownerName: 'SOC Internal',
      dueDate: '2026-04-17T15:00:00.000Z',
      status: ActionStatus.TODO,
    },
  ];

  const proposedFollowUps = proposeFollowUps(
    {
      id: 'audit-vuln-001',
      targetIds: ['target-acme-portal'],
      publishedAt,
    },
    reportableFindings,
    DEFAULT_FIXTURE_ORG_SETTINGS,
    new Date(publishedAt),
  );

  const followUps: readonly ReportFollowUpInput[] = proposedFollowUps.map((fu) => ({
    kind: fu.kind,
    dueDate: fu.dueDate.toISOString(),
    targetIds: fu.targetIds,
  }));

  const org: ReportOrgInput = {
    id: 'org-acme',
    name: 'Acme Corp',
  };

  const audit: ReportAuditInput = {
    id: 'audit-vuln-001',
    party: AuditParty.INTERNAL,
    objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
    partyDetails: {
      purpose: 'ROUTINE_CONTROL_CHECK',
      independenceNote:
        'Security engineering auditors report to the CISO and do not develop or operate the Acme Customer Portal.',
    },
    objectiveDetails: {
      VULNERABILITY_CONFIGURATION: {
        baselines: ['OWASP ASVS 5.0 Level 2', 'CIS NGINX Benchmark v2.1.0'],
      },
    },
    auditee: {
      id: 'auditee-acme-self',
      name: 'Acme Corp',
      isSelf: true,
    },
    targets: [
      {
        id: 'target-acme-portal',
        name: 'Acme Customer Portal',
        type: TargetType.WEBSITE,
        environment: 'production',
      },
    ],
    templates: [webTemplate],
    scope: {
      inScope: ['https://portal.acme.example/*', 'https://portal.acme.example/api/v1/*'],
      outOfScope: ['Third-party payment iframe (pay.stripe.com)', 'Marketing blog'],
      windowStart: '2026-04-01T08:00:00.000Z',
      windowEnd: '2026-04-09T18:00:00.000Z',
    },
    authorization: {
      name: 'Elena Rostova',
      role: 'VP of Engineering',
      date: '2026-03-28',
      documentEvidenceId: 'ev-vuln-auth',
    },
    methodology: 'OWASP Web Security Testing Guide v4.2 & OWASP ASVS 5.0 Level 2 verification',
    toolsUsed: ['OWASP ZAP 2.15', 'Burp Suite Professional', 'Trivy 0.58', 'testssl.sh'],
    leadName: 'Lucas Meyer',
    auditorNames: ['Lucas Meyer', 'Amira Haddad'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    vulnerability: {
      scanCoverageNotes:
        'Authenticated and unauthenticated scans executed against all 42 OpenAPI routes and 18 portal pages.',
    },
    evidence: [
      {
        id: 'ev-vuln-auth',
        fileName: 'signed-audit-authorization-2026-q2.pdf',
        contentType: 'application/pdf',
        size: 184_320,
        sha256: '1111111111111111111111111111111111111111111111111111111111111111',
        createdAt: '2026-03-28T14:10:00.000Z',
      },
      {
        id: 'ev-vuln-sqli',
        fileName: 'orders-sort-sqli-poc.txt',
        contentType: 'text/plain',
        size: 4_096,
        sha256: '2222222222222222222222222222222222222222222222222222222222222222',
        auditItemId: itemIdByKey.get('IV-01')!,
        findingId: 'f-vuln-1',
        createdAt: '2026-04-04T11:22:00.000Z',
      },
      {
        id: 'ev-vuln-internal-note',
        fileName: 'internal-waf-debug.har',
        contentType: 'application/json',
        size: 92_160,
        sha256: '3333333333333333333333333333333333333333333333333333333333333333',
        internalOnly: true,
        createdAt: '2026-04-04T12:00:00.000Z',
      },
      {
        id: 'ev-vuln-linked-to-internal-finding',
        fileName: 'honeypot-trace.log',
        contentType: 'text/plain',
        size: 2_048,
        sha256: '4444444444444444444444444444444444444444444444444444444444444444',
        findingId: 'f-vuln-internal',
        createdAt: '2026-04-04T12:05:00.000Z',
      },
    ],
  };

  return {
    key: 'internal-vulnerability',
    description: 'Internal vulnerability audit (original format)',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

/**
 * 2. External ISO 27001 compliance audit — `EXTERNAL` + `['COMPLIANCE']`
 * Exercises: `assessor_statement`, `opinion` (`CONFORMS_WITH_EXCEPTIONS` + conformity classification counts),
 * `control_conformity` (derived + manual override with justification), `framework_coverage`, and
 * `evidence_request_status`.
 */
export function buildExternalIso27001ComplianceReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const complianceTemplate = getTemplate(content, 'security-program-compliance');
  const isoFramework = getFramework(content, 'ISO27001-2022');
  const profile = resolveProfile(content.auditProfiles, AuditParty.EXTERNAL, [
    AuditObjective.COMPLIANCE,
  ]);

  const generated = generateAuditItems([complianceTemplate], [TargetType.ORGANIZATION]);
  const items = materializeAuditItems(
    generated,
    'iso',
    ItemResult.PASS,
    {
      'AST-03': {
        result: ItemResult.PARTIAL,
        notes: 'Q4 privileged access review completed 19 days after policy SLA.',
      },
      'OPS-01': {
        result: ItemResult.FAIL,
        notes: 'Three staging jump hosts missed monthly vulnerability patch window.',
      },
      'SUP-02': {
        result: ItemResult.PARTIAL,
        notes: '2 of 18 legacy supplier DPAs lack updated 24h incident notification addendum.',
      },
      'PRV-02': {
        result: ItemResult.NA,
        notes: 'GDPR Art. 32 technical annex evaluated under separate privacy engagement.',
      },
    },
    'Conformity verified against sampled ISMS records.',
  );

  const isoControlsInput = deriveComplianceFrameworkInput(isoFramework, items, {
    'A.5.15': {
      overrideStatus: ControlStatus.MET,
      overrideJustification:
        'Access control rulebook approved in ISMS-POL-04 v3.2 and verified via compensating IAM policy export.',
    },
  });

  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-04-15T17:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-iso-1',
      code: 'NC-001',
      title: 'Monthly vulnerability remediation SLA missed on non-production jump hosts',
      description:
        'Three bastion hosts in the EU-West VPC exceeded the 30-day high-severity patching policy defined in ISMS-STD-08.',
      affectedAsset: 'Nimbus Cloud EU-West Bastion Fleet',
      areaKey: 'OPS',
      linkedItemIds: [itemIdByKey.get('OPS-01')!],
      likelihood: 3,
      impact: 4,
      classification: FindingClassification.MINOR_NONCONFORMITY,
      remediation:
        'Enroll all non-production bastion instances in automated SSM patch baselines with weekly compliance alerts.',
      references: ['ISO/IEC 27001:2022 A.8.8'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
    {
      id: 'f-iso-2',
      code: 'NC-002',
      title: 'Delayed Q4 privileged access recertification sign-off',
      description:
        'Q4 privileged role review was completed 19 days after the quarterly deadline required by ISMS-PRO-11.',
      affectedAsset: 'Nimbus Cloud Production AWS Organizations',
      areaKey: 'AST',
      linkedItemIds: [itemIdByKey.get('AST-03')!],
      likelihood: 2,
      impact: 3,
      classification: FindingClassification.MINOR_NONCONFORMITY,
      remediation:
        'Automate quarterly IAM entitlement review tickets 14 days prior to quarter close with escalation to VP Engineering.',
      references: ['ISO/IEC 27001:2022 A.5.18', 'ISO/IEC 27001:2022 A.8.2'],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
    },
    {
      id: 'f-iso-3',
      code: 'OBS-001',
      title: 'Two legacy sub-processor contracts pending updated incident notice clause',
      description:
        'Two pre-2024 supplier agreements use 72-hour notification wording rather than the current 24-hour standard template.',
      affectedAsset: 'Vendor Contract Repository',
      areaKey: 'SUP',
      linkedItemIds: [itemIdByKey.get('SUP-02')!],
      likelihood: 2,
      impact: 2,
      classification: FindingClassification.OBSERVATION,
      remediation: 'Execute the 2026 security addendum at upcoming Q3 contract renewal.',
      references: ['ISO/IEC 27001:2022 A.5.20'],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
    },
  ];

  const actions: readonly ReportActionInput[] = [
    {
      id: 'act-iso-1',
      title: 'Enroll bastion fleet in automated weekly patch baseline',
      description: 'Close minor nonconformity NC-001 ahead of 90-day surveillance verification.',
      linkedFindingIds: ['f-iso-1'],
      ownerExternal: { name: 'Marc Delaunay', email: 'm.delaunay@nimbus.example' },
      dueDate: '2026-05-15T00:00:00.000Z',
      resources: 'Cloud Infrastructure Team (16h)',
      status: ActionStatus.IN_PROGRESS,
    },
    {
      id: 'act-iso-2',
      title: 'Automate quarterly IAM access review reminders and escalation',
      description: 'Close minor nonconformity NC-002.',
      linkedFindingIds: ['f-iso-2'],
      ownerExternal: { name: 'Nadia Benali', email: 'n.benali@nimbus.example' },
      dueDate: '2026-06-30T00:00:00.000Z',
      resources: 'IT Governance & Security Operations',
      status: ActionStatus.TODO,
    },
  ];

  const followUps: readonly ReportFollowUpInput[] = [
    {
      kind: 'RETEST',
      dueDate: '2026-05-22T00:00:00.000Z',
      targetIds: ['target-nimbus-isms'],
    },
    {
      kind: 'PERIODIC',
      dueDate: '2027-04-15T17:00:00.000Z',
      targetIds: ['target-nimbus-isms'],
    },
  ];

  const org: ReportOrgInput = {
    id: 'org-veritas',
    name: 'Veritas Assurance LLP',
  };

  const audit: ReportAuditInput = {
    id: 'audit-iso-002',
    party: AuditParty.EXTERNAL,
    objectives: [AuditObjective.COMPLIANCE],
    partyDetails: {
      auditee: 'auditee-nimbus',
      assessorFirm: 'Veritas Assurance LLP',
      accreditation: 'ISO_CERTIFICATION_BODY',
      engagementType: 'ISO27001_STAGE2',
      independenceDeclaration:
        'Veritas Assurance LLP and all assigned assessors confirm independence from Nimbus Cloud SAS in accordance with ISO/IEC 17021-1:2015.',
      periodUnderReview: {
        start: '2025-04-01',
        end: '2026-03-31',
      },
      samplingMethod:
        'Attribute sampling across 25 production change tickets, 15 onboarding/offboarding records, and 4 quarterly access reviews.',
    },
    objectiveDetails: {
      COMPLIANCE: {
        frameworks: ['ISO27001-2022'],
      },
    },
    auditee: {
      id: 'auditee-nimbus',
      name: 'Nimbus Cloud SAS',
      isSelf: false,
    },
    targets: [
      {
        id: 'target-nimbus-isms',
        name: 'Nimbus Cloud ISMS',
        type: TargetType.ORGANIZATION,
        environment: 'corporate',
      },
    ],
    templates: [complianceTemplate],
    scope: {
      inScope: [
        'Cloud hosting platform operations (Paris & Frankfurt regions)',
        'Corporate IT, HR, Engineering, and Customer Support functions',
      ],
      outOfScope: ['Legacy on-premises archive decommissioned in Q1 2025'],
      windowStart: '2026-04-06T08:00:00.000Z',
      windowEnd: '2026-04-14T18:00:00.000Z',
    },
    authorization: {
      name: 'Jean-Luc Garnier',
      role: 'Chief Executive Officer, Nimbus Cloud SAS',
      date: '2026-03-15',
      documentEvidenceId: 'ev-iso-engagement-letter',
    },
    opinion: {
      value: AuditOpinion.CONFORMS_WITH_EXCEPTIONS,
      statement:
        'In our opinion, the Information Security Management System of Nimbus Cloud SAS conforms to ISO/IEC 27001:2022 for the period 2025-04-01 to 2026-03-31, subject to corrective action on two minor nonconformities (NC-001, NC-002).',
      decidedById: 'user-claire-moreau',
      decidedByName: 'Claire Moreau, Lead ISO/IEC 27001 Auditor',
      decidedAt: '2026-04-15T15:30:00.000Z',
    },
    methodology: 'ISO/IEC 17021-1:2015 & ISO/IEC 27006:2024 Stage 2 Certification Audit',
    toolsUsed: ['AuditDeck Control Mapper', 'AWS Config Snapshot Verifier'],
    leadName: 'Claire Moreau',
    auditorNames: ['Claire Moreau', 'Henrik Lindqvist'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    compliance: {
      frameworks: [isoControlsInput],
      evidenceRequests: [
        {
          id: 'er-iso-1',
          title: 'Statement of Applicability (SoA) v4.1 signed by management',
          controlRefs: ['ISO27001-2022/6.1.3', 'ISO27001-2022/A.5.1'],
          requestedFromName: 'Nadia Benali (Head of GRC)',
          dueDate: '2026-04-07',
          status: EvidenceRequestStatus.ACCEPTED,
        },
        {
          id: 'er-iso-2',
          title: 'Q1–Q4 privileged access recertification exports',
          controlRefs: ['ISO27001-2022/A.5.18', 'ISO27001-2022/A.8.2'],
          requestedFromName: 'Marc Delaunay (Head of Cloud Infra)',
          dueDate: '2026-04-08',
          status: EvidenceRequestStatus.ACCEPTED,
        },
        {
          id: 'er-iso-3',
          title: 'March vulnerability scan & patch compliance export for EU-West VPC',
          controlRefs: ['ISO27001-2022/A.8.8'],
          requestedFromName: 'Marc Delaunay (Head of Cloud Infra)',
          dueDate: '2026-04-09',
          status: EvidenceRequestStatus.PROVIDED,
        },
        {
          id: 'er-iso-4',
          title: 'Signed 2026 security addenda for all Tier-1 suppliers',
          controlRefs: ['ISO27001-2022/A.5.20'],
          requestedFromName: 'Legal & Procurement',
          dueDate: '2026-04-10',
          status: EvidenceRequestStatus.REJECTED,
        },
      ],
    },
    evidence: [
      {
        id: 'ev-iso-engagement-letter',
        fileName: 'veritas-nimbus-stage2-engagement-letter.pdf',
        contentType: 'application/pdf',
        size: 256_000,
        sha256: 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa',
        createdAt: '2026-03-15T10:00:00.000Z',
      },
      {
        id: 'ev-iso-soa',
        fileName: 'nimbus-soa-v4.1-signed.pdf',
        contentType: 'application/pdf',
        size: 412_800,
        sha256: 'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
        auditItemId: itemIdByKey.get('RSK-02')!,
        createdAt: '2026-04-06T14:20:00.000Z',
      },
    ],
  };

  return {
    key: 'external-iso27001-compliance',
    description: 'External ISO 27001 compliance audit',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

/**
 * 3. Second-party vendor audit — `SECOND_PARTY` + `['COMPLIANCE']`
 * Exercises: `contract_requirements`, `control_conformity` & `framework_coverage` (SOC 2),
 * `corrective_action_plan` (`ACCEPTED` + `PENDING` supplier CAPs, excluding internalOnly CAPs),
 * and `evidence_request_status`.
 */
export function buildSecondPartyVendorReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const vendorTemplate = getTemplate(content, 'vendor-security-assessment');
  const soc2Framework = getFramework(content, 'SOC2');
  const profile = resolveProfile(content.auditProfiles, AuditParty.SECOND_PARTY, [
    AuditObjective.COMPLIANCE,
  ]);

  const generated = generateAuditItems([vendorTemplate], [TargetType.ORGANIZATION]);
  const items = materializeAuditItems(
    generated,
    'vendor',
    ItemResult.PASS,
    {
      'VCT-03': {
        result: ItemResult.PARTIAL,
        notes: 'Fourth-party sub-processor register missing region column for analytics provider.',
      },
      'VSC-03': {
        result: ItemResult.FAIL,
        notes: 'Container base image rebuild SLA is 45 days instead of contractual 14 days.',
      },
    },
    'Verified via supplier questionnaire and SOC 2 bridge letter.',
  );

  const soc2ControlsInput = deriveComplianceFrameworkInput(soc2Framework, items);
  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-04-12T12:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-ven-1',
      code: 'VF-001',
      title: 'Supplier container patching cadence exceeds 14-day DPA requirement',
      description:
        'PayFlow rebuilds payment webhook worker images monthly rather than within 14 days for High CVEs as stipulated in DPA Annex B §4.3.',
      affectedAsset: 'PayFlow Webhook Dispatch Cluster',
      areaKey: 'VSC',
      linkedItemIds: [itemIdByKey.get('VSC-03')!],
      likelihood: 3,
      impact: 4,
      remediation:
        'Enable automated weekly base-image rebuilds and emergency 7-day rebuild pipeline for Critical/High CVEs.',
      references: ['SOC 2 CC7.1', 'MSA-2025-PF-019 Annex B §4.3'],
      status: FindingStatus.IN_REMEDIATION,
      manuallyVerified: true,
    },
    {
      id: 'f-ven-2',
      code: 'VF-002',
      title: 'Incomplete data-residency column in sub-processor inventory',
      description:
        'Sub-processor disclosure table lists all sub-processors but omits hosting region for telemetry vendor.',
      affectedAsset: 'PayFlow Sub-Processor Trust Page',
      areaKey: 'VCT',
      linkedItemIds: [itemIdByKey.get('VCT-03')!],
      likelihood: 2,
      impact: 2,
      remediation:
        'Publish hosting region and transfer mechanism for all listed sub-processors and notify customer contacts.',
      references: ['SOC 2 CC9.2'],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
    },
    {
      id: 'f-ven-internal',
      code: 'VF-003',
      title: 'Internal procurement commercial leverage note',
      description: 'Confidential commercial renewal note for Acme procurement.',
      areaKey: 'VCT',
      likelihood: 1,
      impact: 2,
      status: FindingStatus.OPEN,
      internalOnly: true,
    },
  ];

  const actions: readonly ReportActionInput[] = [
    {
      id: 'act-ven-1',
      title: 'Switch payment webhook workers to weekly automated image rebuilds',
      description: 'Created from accepted supplier Corrective Action Plan.',
      linkedFindingIds: ['f-ven-1'],
      ownerExternal: {
        name: 'Priya Nair (VP Engineering, PayFlow)',
        email: 'priya.nair@payflow.example',
      },
      dueDate: '2026-05-10',
      resources: 'PayFlow DevSecOps Team',
      status: ActionStatus.IN_PROGRESS,
    },
  ];

  const followUps: readonly ReportFollowUpInput[] = [
    {
      kind: 'RETEST',
      dueDate: '2026-05-17T00:00:00.000Z',
      targetIds: ['target-payflow-org'],
    },
    {
      kind: 'PERIODIC',
      dueDate: '2027-04-12T12:00:00.000Z',
      targetIds: ['target-payflow-org'],
    },
  ];

  const org: ReportOrgInput = {
    id: 'org-acme',
    name: 'Acme Corp',
  };

  const audit: ReportAuditInput = {
    id: 'audit-vendor-003',
    party: AuditParty.SECOND_PARTY,
    objectives: [AuditObjective.COMPLIANCE],
    partyDetails: {
      auditee: 'auditee-payflow',
      contractReference: 'MSA-2025-PF-019 / DPA Annex B',
      dataShared: [
        'Customer billing contact details',
        'Tokenized payment references',
        'Webhook transaction metadata',
      ],
      contractualRequirements: [
        '24-hour critical security incident notification',
        'Annual SOC 2 Type II report with clean bridge letter',
        '14-day remediation SLA for Critical and High vulnerabilities',
      ],
      correctiveActionDeadlineDays: 30,
    },
    objectiveDetails: {
      COMPLIANCE: {
        frameworks: ['SOC2'],
      },
    },
    auditee: {
      id: 'auditee-payflow',
      name: 'PayFlow Processing Ltd',
      isSelf: false,
    },
    targets: [
      {
        id: 'target-payflow-org',
        name: 'PayFlow Hosted Checkout Operations',
        type: TargetType.ORGANIZATION,
        environment: 'production',
      },
    ],
    templates: [vendorTemplate],
    scope: {
      inScope: ['PayFlow hosted checkout service and webhook delivery pipeline'],
      outOfScope: ['PayFlow POS hardware terminal division'],
      windowStart: '2026-04-01T00:00:00.000Z',
      windowEnd: '2026-04-11T00:00:00.000Z',
    },
    authorization: {
      name: 'Priya Nair',
      role: 'VP Engineering, PayFlow Processing Ltd',
      date: '2026-03-25',
      documentEvidenceId: 'ev-ven-nda',
    },
    methodology: 'Acme Third-Party Risk Management Standard v3.0',
    toolsUsed: ['AuditDeck Vendor Portal'],
    leadName: 'Amira Haddad',
    auditorNames: ['Amira Haddad'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    compliance: {
      frameworks: [soc2ControlsInput],
      evidenceRequests: [
        {
          id: 'er-ven-1',
          title: '2025 SOC 2 Type II report & Q1 2026 bridge letter',
          controlRefs: ['SOC2/CC6.1', 'SOC2/CC6.7'],
          requestedFromName: 'Priya Nair',
          dueDate: '2026-04-03',
          status: EvidenceRequestStatus.ACCEPTED,
        },
        {
          id: 'er-ven-2',
          title: 'Updated sub-processor register with hosting regions',
          controlRefs: ['SOC2/CC9.2'],
          requestedFromName: 'PayFlow Legal',
          dueDate: '2026-04-14',
          status: EvidenceRequestStatus.REQUESTED,
        },
      ],
    },
    secondParty: {
      requirementResults: [
        {
          requirement: '24-hour critical security incident notification',
          status: 'MET',
          note: 'Verified in incident runbook IR-02 and DPA §8.1.',
        },
        {
          requirement: 'Annual SOC 2 Type II report with clean bridge letter',
          status: 'MET',
          note: 'Unqualified SOC 2 Type II report covering Jan–Dec 2025 reviewed.',
        },
        {
          requirement: '14-day remediation SLA for Critical and High vulnerabilities',
          status: 'NOT_MET',
          note: 'Container rebuild cadence is currently 30–45 days (see VF-001).',
        },
      ],
      correctiveActionPlans: [
        {
          findingId: 'f-ven-1',
          plannedAction:
            'Migrate webhook worker builds to automated weekly GitHub Actions image pipeline with Trivy gate.',
          ownerName: 'Priya Nair',
          targetDate: '2026-05-10',
          comment: 'Pipeline PR already deployed in staging.',
          decision: CapDecision.ACCEPTED,
          decisionComment: 'Accepted; re-test scheduled for 2026-05-17.',
        },
        {
          findingId: 'f-ven-2',
          plannedAction: 'Add AWS/GCP region and SCC status columns to trust center table.',
          ownerName: 'Daniel Okafor (PayFlow Privacy Counsel)',
          targetDate: '2026-04-28',
          decision: CapDecision.PENDING,
        },
        {
          findingId: 'f-ven-internal',
          plannedAction: 'Should never appear because linked finding is internalOnly.',
          ownerName: 'Internal',
          targetDate: '2026-05-01',
          decision: CapDecision.PENDING,
        },
      ],
    },
    evidence: [
      {
        id: 'ev-ven-nda',
        fileName: 'payflow-audit-consent-2026.pdf',
        contentType: 'application/pdf',
        size: 128_500,
        sha256: 'cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc',
        createdAt: '2026-03-25T09:15:00.000Z',
      },
    ],
  };

  return {
    key: 'second-party-vendor',
    description: 'Second-party vendor audit',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

/**
 * 4. Pentest with SE campaign — `EXTERNAL` + `['PENETRATION_SOCIAL_ENGINEERING']`
 * Exercises: multi-template checklist (`web-app-security-audit` + `social-engineering`),
 * `assessor_statement`, `opinion`, `attack_narrative` (ordered steps with finding codes & filtered public
 * evidence), `social_engineering_results` (aggregate metrics, `delivered`-denominator rates & footnote),
 * and CVSS 4.0 findings.
 */
export function buildPentestWithSeReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const webTemplate = getTemplate(content, 'web-app-security-audit');
  const seTemplate = getTemplate(content, 'social-engineering');
  const profile = resolveProfile(content.auditProfiles, AuditParty.EXTERNAL, [
    AuditObjective.PENETRATION_SOCIAL_ENGINEERING,
  ]);

  const generated = generateAuditItems(
    [webTemplate, seTemplate],
    [TargetType.WEBSITE, TargetType.WEB_API, TargetType.ORGANIZATION],
  );
  const items = materializeAuditItems(
    generated,
    'pentest',
    ItemResult.PASS,
    {
      'AC-03': {
        result: ItemResult.FAIL,
        notes: 'OAuth token exchange accepted forged scope claim in partner sandbox.',
      },
      'SM-02': {
        result: ItemResult.FAIL,
        notes: 'Refresh token remained valid after password reset.',
      },
      'SEC-01': {
        result: ItemResult.PARTIAL,
        notes:
          '4 of 190 recipients submitted credentials on simulated SSO portal before SOC block.',
      },
      'SEC-02': {
        result: ItemResult.PASS,
        notes: 'FIDO2 hardware key blocked replay of phished credentials against production IdP.',
      },
    },
    'Tested within signed Rules of Engagement.',
  );

  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-04-14T18:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-pt-1',
      code: 'PT-001',
      title:
        'Privilege escalation via unverified OAuth scope parameter on OpenBanking token endpoint',
      description:
        'Token exchange endpoint trusted client-supplied scope list during refresh grant, enabling upgrade from read:balances to payments:initiate.',
      affectedAsset: 'https://api-staging.helios.example/oauth/token',
      affectedLocations: [
        {
          url: 'https://api-staging.helios.example/oauth/token',
          method: 'POST',
          parameter: 'scope',
        },
      ],
      areaKey: 'AC',
      linkedItemIds: [itemIdByKey.get('AC-03')!],
      likelihood: 4,
      impact: 5,
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:H/VA:N/SC:N/SI:N/SA:N',
      cvssScore: 8.7,
      cweId: 'CWE-269',
      classification: FindingClassification.MAJOR_NONCONFORMITY,
      stepsToReproduce:
        '1. Obtain a refresh token scoped to read:balances.\n2. POST /oauth/token with grant_type=refresh_token&scope=payments:initiate.',
      proofRequest: [
        'POST /oauth/token HTTP/1.1',
        'Host: api-staging.helios.example',
        'Authorization: Basic [redacted]',
        'Content-Type: application/x-www-form-urlencoded',
        '',
        'grant_type=refresh_token&refresh_token=[redacted]&scope=payments:initiate',
      ].join('\n'),
      proofResponse: [
        'HTTP/1.1 200 OK',
        'Content-Type: application/json',
        '',
        '{"access_token":"[redacted]","token_type":"Bearer","expires_in":900,"scope":"read:balances payments:initiate"}',
      ].join('\n'),
      remediation:
        'Intersect requested refresh scopes strictly against the original authorization grant persisted server-side.',
      references: ['RFC 6749 §6', 'ASVS 5.0 V4.1.3'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
    {
      id: 'f-pt-2',
      code: 'PT-002',
      title: 'Active refresh tokens not revoked on password reset',
      description:
        'Resetting an account password rotated the web session cookie but left issued API refresh tokens active for up to 30 days.',
      affectedAsset: 'https://online-staging.helios.example/auth/reset',
      affectedLocations: [
        {
          url: 'https://online-staging.helios.example/auth/reset',
          method: 'POST',
          parameter: 'newPassword',
        },
      ],
      areaKey: 'SM',
      linkedItemIds: [itemIdByKey.get('SM-02')!],
      likelihood: 3,
      impact: 4,
      cvssVector: 'CVSS:4.0/AV:N/AC:L/AT:N/PR:L/UI:N/VC:H/VI:L/VA:N/SC:N/SI:N/SA:N',
      cvssScore: 7.1,
      cweId: 'CWE-613',
      classification: FindingClassification.MINOR_NONCONFORMITY,
      stepsToReproduce:
        '1. Issue an API refresh token for test customer account.\n2. Complete POST /auth/reset and replay the refresh token against /oauth/token.',
      proofRequest: [
        'POST /oauth/token HTTP/1.1',
        'Host: api-staging.helios.example',
        'Content-Type: application/x-www-form-urlencoded',
        '',
        'grant_type=refresh_token&refresh_token=[redacted]',
      ].join('\n'),
      proofResponse: [
        'HTTP/1.1 200 OK',
        'Content-Type: application/json',
        '',
        '{"access_token":"[redacted]","token_type":"Bearer","expires_in":900}',
      ].join('\n'),
      remediation:
        'Revoke all refresh token families for the user ID atomically inside the password-reset transaction.',
      references: ['ASVS 5.0 V3.3.2'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
    {
      id: 'f-pt-3',
      code: 'PT-003',
      title: 'Phishing simulation yielded 2.11% credential submission rate in back-office cohort',
      description:
        'During the approved phishing campaign, 4 employees entered first-factor credentials on the simulated SSO page, though FIDO2 prevented account takeover.',
      affectedAsset: 'Helios Operations Staff',
      areaKey: 'SEC',
      linkedItemIds: [itemIdByKey.get('SEC-01')!],
      likelihood: 2,
      impact: 2,
      classification: FindingClassification.OBSERVATION,
      remediation:
        'Deliver targeted domain-verification micro-training to cohorts that clicked and enforce WebAuthn passkeys across remaining contractors.',
      references: ['ISO/IEC 27001:2022 A.6.3'],
      status: FindingStatus.OPEN,
      manuallyVerified: false,
    },
  ];

  const actions: readonly ReportActionInput[] = [
    {
      id: 'act-pt-1',
      title: 'Bind refresh grant scopes to server-stored authorization grant',
      linkedFindingIds: ['f-pt-1'],
      ownerExternal: {
        name: 'Koenraad De Vries (IAM Lead, Helios Bank)',
        email: 'k.devries@helios.example',
      },
      dueDate: '2026-04-21T18:00:00.000Z',
      resources: 'IAM Squad (hotfix release)',
      status: ActionStatus.IN_PROGRESS,
    },
    {
      id: 'act-pt-2',
      title: 'Revoke refresh token families on password change and reset',
      linkedFindingIds: ['f-pt-2'],
      ownerExternal: {
        name: 'Koenraad De Vries (IAM Lead, Helios Bank)',
        email: 'k.devries@helios.example',
      },
      dueDate: '2026-05-14T18:00:00.000Z',
      resources: 'IAM Squad',
      status: ActionStatus.TODO,
    },
  ];

  const followUps: readonly ReportFollowUpInput[] = [
    {
      kind: 'RETEST',
      dueDate: '2026-05-21T18:00:00.000Z',
      targetIds: ['target-helios-web', 'target-helios-api'],
    },
  ];

  const org: ReportOrgInput = {
    id: 'org-redshield',
    name: 'RedShield Offensive Security BV',
  };

  const audit: ReportAuditInput = {
    id: 'audit-pentest-004',
    party: AuditParty.EXTERNAL,
    objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
    partyDetails: {
      auditee: 'auditee-helios',
      assessorFirm: 'RedShield Offensive Security BV',
      accreditation: 'OTHER_ACCREDITED',
      engagementType: 'INDEPENDENT_PENTEST',
      independenceDeclaration:
        'RedShield Offensive Security BV holds CREST accreditation and has no operational or development role at Helios Bank NV.',
      periodUnderReview: {
        start: '2026-03-30',
        end: '2026-04-10',
      },
    },
    objectiveDetails: {
      PENETRATION_SOCIAL_ENGINEERING: {
        testApproach: 'GREY_BOX',
        rulesOfEngagement: {
          allowedTechniques: [
            'Authenticated and unauthenticated web/API exploitation in staging',
            'Single HR-approved corporate SSO phishing wave',
          ],
          forbiddenTechniques: [
            'Denial-of-service or volumetric load testing',
            'Physical tailgating or personal email targeting',
          ],
          testingWindows: 'Mon-Fri 08:00-18:00 UTC',
          sourceIps: ['198.51.100.24/32'],
          emergencyStopContact: 'Helios SOC Duty Manager (+31-20-555-0199)',
          dataHandling:
            'No real customer IBANs accessed; encrypted test captures destroyed 14 days post-report.',
          thirdPartyPermission: 'Cloud hosting provider pentest authorization #NL-2026-4418',
          stopConditions:
            'Halt active requests immediately if staging 5xx rate exceeds 2% or upon Helios SOC request.',
          signedBy: 'Hendrik van Dijk, CISO',
          signedDate: '2026-03-24',
          documentEvidenceId: 'ev-pt-roe',
        },
      },
    },
    summaryOverview:
      'RedShield Offensive Security BV conducted an external grey-box penetration test and approved phishing simulation against Helios Bank NV staging environments between 30 March and 10 April 2026. Testing identified one High-risk OAuth scope escalation flaw (PT-001) on the OpenBanking token endpoint, one Medium-risk session revocation gap after password reset (PT-002), and resilient FIDO2 second-factor protection during the phishing exercise (PT-003).',
    auditee: {
      id: 'auditee-helios',
      name: 'Helios Bank NV',
      isSelf: false,
    },
    targets: [
      {
        id: 'target-helios-web',
        name: 'Helios Online Banking',
        type: TargetType.WEBSITE,
        environment: 'staging',
      },
      {
        id: 'target-helios-api',
        name: 'Helios OpenBanking API',
        type: TargetType.WEB_API,
        environment: 'staging',
      },
      {
        id: 'target-helios-staff',
        name: 'Helios Operations Staff',
        type: TargetType.ORGANIZATION,
        environment: 'corporate',
      },
    ],
    templates: [webTemplate, seTemplate],
    scope: {
      inScope: [
        'https://online-staging.helios.example',
        'https://api-staging.helios.example',
        '200-person Operations cohort (approved phishing wave)',
      ],
      outOfScope: ['SWIFT gateway', 'Core ledger mainframe'],
      windowStart: '2026-03-30T08:00:00.000Z',
      windowEnd: '2026-04-10T18:00:00.000Z',
    },
    authorization: {
      name: 'Hendrik van Dijk',
      role: 'Chief Information Security Officer, Helios Bank NV',
      date: '2026-03-24',
      documentEvidenceId: 'ev-pt-roe',
    },
    opinion: {
      value: AuditOpinion.DOES_NOT_CONFORM,
      statement:
        'Due to critical OAuth scope escalation (PT-001) on the OpenBanking token endpoint, staging promotion to production should remain gated until remediation is re-tested.',
      decidedById: 'user-sander-visser',
      decidedByName: 'Sander Visser, Principal Penetration Tester',
      decidedAt: '2026-04-14T16:00:00.000Z',
    },
    methodology: 'PTES, OWASP WSTG v4.2, and CREST Social Engineering Framework',
    toolsUsed: ['Burp Suite Professional', 'GoPhish (isolated instance)', 'ffuf'],
    leadName: 'Sander Visser',
    auditorNames: ['Sander Visser', 'Lotte Bakker'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    pentest: {
      attackSteps: [
        {
          order: 2,
          at: '2026-04-02T10:14:00.000Z',
          description:
            'Replayed refresh_token grant with elevated scope="payments:initiate" and obtained privileged bearer token.',
          findingIds: ['f-pt-1'],
          evidenceIds: ['ev-pt-oauth-trace', 'ev-pt-internal-raw'],
        },
        {
          order: 1,
          at: '2026-04-02T09:40:00.000Z',
          description:
            'Authenticated with grey-box read-only sandbox TPP client credentials and enumerated token endpoint parameters.',
          findingIds: [],
          evidenceIds: [],
        },
        {
          order: 3,
          at: '2026-04-03T14:05:00.000Z',
          description:
            'Triggered password reset on test retail account and confirmed prior refresh token continued minting access tokens.',
          findingIds: ['f-pt-2'],
          evidenceIds: [],
        },
      ],
      seCampaigns: [
        {
          type: SeCampaignType.PHISHING,
          startAt: '2026-04-06T08:30:00.000Z',
          endAt: '2026-04-08T17:00:00.000Z',
          populationSize: 200,
          metrics: {
            sent: 200,
            delivered: 190,
            opened: 76,
            clicked: 19,
            submitted: 4,
            reported: 57,
            minutesToFirstReport: 6,
          },
          notes:
            'First report arrived at SOC phishing mailbox within 6 minutes; FIDO2 MFA prevented all 4 submitted sessions from completing login.',
        },
      ],
    },
    evidence: [
      {
        id: 'ev-pt-roe',
        fileName: 'helios-signed-rules-of-engagement.pdf',
        contentType: 'application/pdf',
        size: 310_400,
        sha256: 'dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd',
        createdAt: '2026-03-24T16:00:00.000Z',
      },
      {
        id: 'ev-pt-oauth-trace',
        fileName: 'oauth-refresh-scope-escalation-redacted.txt',
        contentType: 'text/plain',
        size: 6_144,
        sha256: 'eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee',
        auditItemId: itemIdByKey.get('AC-03')!,
        findingId: 'f-pt-1',
        createdAt: '2026-04-02T10:20:00.000Z',
      },
      {
        id: 'ev-pt-internal-raw',
        fileName: 'raw-burp-project-internal.json',
        contentType: 'application/json',
        size: 1_048_576,
        sha256: 'ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff',
        internalOnly: true,
        createdAt: '2026-04-02T11:00:00.000Z',
      },
    ],
  };

  return {
    key: 'pentest-with-se',
    description: 'Pentest with SE campaign',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

/**
 * 4b. Penetration re-test — `INTERNAL` + `['PENETRATION_SOCIAL_ENGINEERING']`
 * Exercises: `retestReportTitle` ("Penetration Re-test Report for {target}"),
 * `summaryPosition: 'FIRST'` (Executive Summary first), `retest_results` (totals & outcome rows),
 * `engagement_overview` (excluding `emergencyStopContact`), `finding_details`, and OWASP WSTG 4.2
 * checklist collapsing (`NOT_STARTED` checks replaced by `"N checks not repeated in this re-test"`).
 */
export function buildPentestRetestReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const wstgTemplate = getTemplate(content, 'owasp-wstg-4-2');
  const profile = resolveProfile(content.auditProfiles, AuditParty.INTERNAL, [
    AuditObjective.PENETRATION_SOCIAL_ENGINEERING,
  ]);

  const generated = generateAuditItems([wstgTemplate], [TargetType.WEBSITE, TargetType.WEB_API]);
  const items = materializeAuditItems(
    generated,
    'pentest-retest',
    ItemResult.NOT_STARTED,
    {
      'WSTG-ATHZ-02': {
        result: ItemResult.PASS,
        notes: 'OAuth refresh grant now intersects requested scopes with server-stored grant.',
      },
      'WSTG-SESS-06': {
        result: ItemResult.PARTIAL,
        notes:
          'Primary browser refresh tokens revoke on password reset, but mobile device-bound family token remained active for 15 minutes.',
      },
    },
    null,
  );

  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-05-22T15:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-ptr-1',
      code: 'PTR-001',
      title: 'Device-bound mobile refresh token cache accepts revoked family for 15-minute TTL',
      description:
        'During re-testing of PT-002, database refresh-token revocation worked immediately, but the edge gateway cached token-family revocation lists for 15 minutes.',
      affectedAsset: 'https://api-staging.helios.example/oauth/token',
      affectedLocations: [
        {
          url: 'https://api-staging.helios.example/oauth/token',
          method: 'POST',
          parameter: 'refresh_token',
        },
      ],
      areaKey: 'WSTG-SESS',
      linkedItemIds: [itemIdByKey.get('WSTG-SESS-06')!],
      likelihood: 2,
      impact: 3,
      cvssVector: 'CVSS:4.0/AV:N/AC:H/AT:P/PR:L/UI:N/VC:L/VI:L/VA:N/SC:N/SI:N/SA:N',
      cvssScore: 2.1,
      cweId: 'CWE-613',
      stepsToReproduce:
        '1. Mint a mobile device-bound refresh token.\n2. Reset the user password via POST /auth/reset.\n3. Replay the mobile refresh token within the 15-minute edge cache window.',
      proofRequest: [
        'POST /oauth/token HTTP/1.1',
        'Host: api-staging.helios.example',
        'Authorization: Bearer [redacted]',
        'Content-Type: application/x-www-form-urlencoded',
        '',
        'grant_type=refresh_token&refresh_token=[redacted]&client_id=helios-mobile',
      ].join('\n'),
      proofResponse: [
        'HTTP/1.1 200 OK',
        'Content-Type: application/json',
        '',
        '{"access_token":"[redacted]","token_type":"Bearer","expires_in":300}',
      ].join('\n'),
      remediation:
        'Publish password-reset revocation events to the edge gateway Redis pub/sub channel to evict cached token-family entries immediately.',
      references: ['OWASP WSTG-SESS-06', 'ASVS 5.0 V3.3.2'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
  ];

  const actions: readonly ReportActionInput[] = [
    {
      id: 'act-ptr-1',
      title: 'Push synchronous Redis revocation eviction on password reset',
      linkedFindingIds: ['f-ptr-1'],
      ownerName: 'Koenraad De Vries (IAM Lead)',
      dueDate: '2026-06-05T17:00:00.000Z',
      resources: 'IAM & API Gateway Squad',
      status: ActionStatus.IN_PROGRESS,
    },
  ];

  const followUps: readonly ReportFollowUpInput[] = [
    {
      kind: 'RETEST',
      dueDate: '2026-06-12T17:00:00.000Z',
      targetIds: ['target-helios-web', 'target-helios-api'],
    },
  ];

  const org: ReportOrgInput = {
    id: 'org-helios',
    name: 'Helios Bank NV',
  };

  const audit: ReportAuditInput = {
    id: 'audit-pentest-retest-004b',
    party: AuditParty.INTERNAL,
    objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
    partyDetails: {
      purpose: 'MANAGEMENT_REQUEST',
      independenceNote:
        'Verification performed by Helios Offensive Security Team, organizationally independent from IAM and OpenBanking engineering.',
    },
    objectiveDetails: {
      PENETRATION_SOCIAL_ENGINEERING: {
        testApproach: 'GREY_BOX',
        rulesOfEngagement: {
          allowedTechniques: [
            'Targeted re-verification of OAuth scope intersection and refresh-token revocation in staging',
          ],
          forbiddenTechniques: ['Social engineering waves', 'Denial-of-service load generation'],
          testingWindows: '2026-05-20 to 2026-05-22, 08:00-17:00 UTC',
          sourceIps: ['198.51.100.40/32'],
          emergencyStopContact: 'Helios SOC Duty Manager (+31-20-555-0199)',
          dataHandling: 'Synthetic staging accounts only; capture logs purged within 7 days.',
          thirdPartyPermission: 'Staging VPC authorization #NL-2026-5102',
          stopConditions: 'Stop immediately on staging gateway alert or SOC request.',
          signedBy: 'Hendrik van Dijk, CISO',
          signedDate: '2026-05-19',
          documentEvidenceId: 'ev-ptr-roe',
        },
      },
    },
    auditee: {
      id: 'auditee-helios-self',
      name: 'Helios Bank NV',
      isSelf: true,
    },
    targets: [
      {
        id: 'target-helios-web',
        name: 'Helios Online Banking',
        type: TargetType.WEBSITE,
        environment: 'staging',
      },
      {
        id: 'target-helios-api',
        name: 'Helios OpenBanking API',
        type: TargetType.WEB_API,
        environment: 'staging',
      },
    ],
    templates: [wstgTemplate],
    scope: {
      inScope: [
        'https://online-staging.helios.example/auth/reset',
        'https://api-staging.helios.example/oauth/token',
      ],
      outOfScope: ['Production OpenBanking endpoints', 'Employee phishing cohorts'],
      windowStart: '2026-05-20T08:00:00.000Z',
      windowEnd: '2026-05-22T17:00:00.000Z',
    },
    authorization: {
      name: 'Hendrik van Dijk',
      role: 'Chief Information Security Officer, Helios Bank NV',
      date: '2026-05-19',
      documentEvidenceId: 'ev-ptr-roe',
    },
    summaryOverview:
      'Focused remediation re-test of the Q1 OpenBanking penetration test confirmed that High-risk OAuth scope escalation (PT-001) is fully resolved. Refresh-token revocation on password reset (PT-002) is partially remediated: browser tokens revoke immediately, while a residual 15-minute edge cache TTL on mobile device-bound tokens was logged as Low-risk finding PTR-001.',
    methodology: 'OWASP WSTG v4.2 Targeted Remediation Verification',
    toolsUsed: ['Burp Suite Professional'],
    leadName: 'Sander Visser',
    auditorNames: ['Sander Visser'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    retestItems: [
      {
        code: 'PT-001',
        title:
          'Privilege escalation via unverified OAuth scope parameter on OpenBanking token endpoint',
        likelihood: 4,
        impact: 5,
        outcome: RetestOutcome.FIXED,
        notes:
          'Verified that POST /oauth/token rejects elevated scope="payments:initiate" with HTTP 400 invalid_scope.',
        testedAt: '2026-05-21T10:30:00.000Z',
        sourceAuditTitle: 'Q1 Helios OpenBanking Penetration Test',
      },
      {
        code: 'PT-002',
        title: 'Active refresh tokens not revoked on password reset',
        likelihood: 3,
        impact: 4,
        outcome: RetestOutcome.PARTIALLY_FIXED,
        notes:
          'Database token family is revoked on reset, but edge gateway revocation cache retains mobile tokens for up to 15 minutes (see PTR-001).',
        testedAt: '2026-05-21T14:15:00.000Z',
        sourceAuditTitle: 'Q1 Helios OpenBanking Penetration Test',
      },
      {
        code: 'PT-003',
        title: 'Phishing simulation yielded 2.11% credential submission rate in back-office cohort',
        likelihood: 2,
        impact: 2,
        outcome: RetestOutcome.NOT_TESTED,
        notes:
          'Social engineering wave excluded from technical re-test scope; scheduled for Q3 awareness exercise.',
        testedAt: '2026-05-21T15:00:00.000Z',
        sourceAuditTitle: 'Q1 Helios OpenBanking Penetration Test',
      },
    ],
    pentest: {
      attackSteps: [
        {
          order: 1,
          at: '2026-05-21T14:10:00.000Z',
          description:
            'Confirmed PT-001 fix rejected scope escalation, then replayed a mobile refresh token immediately after password reset to identify the 15-minute edge cache window.',
          findingIds: ['f-ptr-1'],
          evidenceIds: ['ev-ptr-trace'],
        },
      ],
      seCampaigns: [],
    },
    evidence: [
      {
        id: 'ev-ptr-roe',
        fileName: 'helios-retest-signed-roe-may2026.pdf',
        contentType: 'application/pdf',
        size: 194_200,
        sha256: '7878787878787878787878787878787878787878787878787878787878787878',
        createdAt: '2026-05-19T15:00:00.000Z',
      },
      {
        id: 'ev-ptr-trace',
        fileName: 'mobile-refresh-cache-window-trace.txt',
        contentType: 'text/plain',
        size: 4_096,
        sha256: '9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a9a',
        auditItemId: itemIdByKey.get('WSTG-SESS-06')!,
        findingId: 'f-ptr-1',
        createdAt: '2026-05-21T14:20:00.000Z',
      },
    ],
  };

  return {
    key: 'pentest-retest',
    description: 'Penetration re-test with collapsed WSTG checks',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

/**
 * 5. Risk assessment — `INTERNAL` + `['RISK_ASSESSMENT']`
 * Exercises: `risk_register` (methodology `ISO_27005`, `riskAppetite: 9`, asset register with CIA 1–5,
 * inherent vs residual scores & `aboveAppetite` flags), `inherent_vs_residual_matrix`, and `treatment_plan`
 * (`MITIGATE`, `TRANSFER`, and approved `ACCEPT`).
 */
export function buildRiskAssessmentReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const riskTemplate = getTemplate(content, 'risk-assessment');
  const profile = resolveProfile(content.auditProfiles, AuditParty.INTERNAL, [
    AuditObjective.RISK_ASSESSMENT,
  ]);

  const generated = generateAuditItems([riskTemplate], [TargetType.ORGANIZATION]);
  const items = materializeAuditItems(
    generated,
    'risk',
    ItemResult.PASS,
    {
      'RAT-01': {
        result: ItemResult.PARTIAL,
        notes:
          'Mitigation roadmap funded for R-001 and R-002; KMS rotation workstream in progress.',
      },
    },
    'Completed during Q2 ISO 27005 workshop.',
  );

  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-04-13T14:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-risk-1',
      code: 'RF-001',
      title:
        'Cross-region backup bucket shares administrative IAM boundary with primary production account',
      description:
        'Compromise of primary AWS account root/admin role could delete or re-encrypt disaster-recovery snapshots.',
      affectedAsset: 'Customer Database Backups',
      areaKey: 'RAT',
      linkedItemIds: [itemIdByKey.get('RAT-01')!],
      likelihood: 3,
      impact: 5,
      remediation:
        'Migrate DR backups to isolated AWS account with Object Lock Compliance mode and separate quorum approval.',
      references: ['ISO/IEC 27005:2022', 'ISO/IEC 27001:2022 A.8.13'],
      status: FindingStatus.OPEN,
      manuallyVerified: true,
    },
  ];

  const actions: readonly ReportActionInput[] = [
    {
      id: 'act-risk-1',
      title: 'Isolate DR backup account with S3 Object Lock Compliance mode',
      description: 'Mitigation action generated from risk R-001.',
      linkedFindingIds: ['f-risk-1'],
      ownerName: 'Thomas Weber (Cloud Architecture Lead)',
      dueDate: '2026-05-13T14:00:00.000Z',
      resources: 'Cloud Platform Squad + EUR 4,500/yr dedicated DR account budget',
      status: ActionStatus.IN_PROGRESS,
    },
  ];

  const followUps: readonly ReportFollowUpInput[] = [
    {
      kind: 'RETEST',
      dueDate: '2026-05-20T14:00:00.000Z',
      targetIds: ['target-acme-core-ops'],
    },
    {
      kind: 'PERIODIC',
      dueDate: '2027-04-13T14:00:00.000Z',
      targetIds: ['target-acme-core-ops'],
    },
  ];

  const org: ReportOrgInput = {
    id: 'org-acme',
    name: 'Acme Corp',
  };

  const audit: ReportAuditInput = {
    id: 'audit-risk-005',
    party: AuditParty.INTERNAL,
    objectives: [AuditObjective.RISK_ASSESSMENT],
    partyDetails: {
      purpose: 'MANAGEMENT_REQUEST',
      independenceNote:
        'Enterprise GRC facilitated the ISO 27005 assessment independently of engineering asset owners.',
    },
    objectiveDetails: {
      RISK_ASSESSMENT: {
        methodology: 'ISO_27005',
        riskAppetite: 9,
      },
    },
    auditee: {
      id: 'auditee-acme-self',
      name: 'Acme Corp',
      isSelf: true,
    },
    targets: [
      {
        id: 'target-acme-core-ops',
        name: 'Acme Core Platform & Cloud Operations',
        type: TargetType.ORGANIZATION,
        environment: 'production',
      },
    ],
    templates: [riskTemplate],
    scope: {
      inScope: [
        'Production SaaS databases, backup vault, CI/CD control plane, and key SaaS vendors',
      ],
      outOfScope: ['Office Wi-Fi guest network'],
      windowStart: '2026-04-01T00:00:00.000Z',
      windowEnd: '2026-04-12T00:00:00.000Z',
    },
    authorization: {
      name: 'Maya Lin',
      role: 'Chief Information Security Officer',
      date: '2026-03-30',
    },
    leadName: 'Lucas Meyer',
    auditorNames: ['Lucas Meyer'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    riskAssessment: {
      assets: [
        {
          id: 'asset-db',
          name: 'Customer PostgreSQL Cluster & DR Vault',
          type: 'Data Store',
          owner: 'Thomas Weber',
          confidentiality: 5,
          integrity: 5,
          availability: 5,
        },
        {
          id: 'asset-cicd',
          name: 'GitHub Enterprise & Deployment Pipeline',
          type: 'Platform',
          owner: 'Elena Rostova',
          confidentiality: 4,
          integrity: 5,
          availability: 3,
        },
        {
          id: 'asset-analytics',
          name: 'Anonymized Product Telemetry Warehouse',
          type: 'Analytics',
          owner: 'Product Analytics Lead',
          confidentiality: 2,
          integrity: 3,
          availability: 2,
        },
      ],
      riskEntries: [
        {
          id: 're-1',
          code: 'R-001',
          title:
            'Ransomware or destructive admin compromise encrypted across primary and DR backups',
          assetIds: ['asset-db'],
          threat: 'Compromised cloud administrator credentials used for destructive wipe',
          vulnerability:
            'Shared AWS administrative boundary between primary cluster and backup vault',
          existingControls: 'SSO with WebAuthn MFA, CloudTrail alerting, daily encrypted snapshots',
          inherentLikelihood: 4,
          inherentImpact: 5,
          residualLikelihood: 3,
          residualImpact: 5,
          treatment: RiskTreatment.MITIGATE,
          treatmentDetails:
            'Segregate DR backups into standalone AWS Organization account with S3 Object Lock Compliance mode.',
          ownerName: 'Thomas Weber',
          dueDate: '2026-05-13',
          status: RiskStatus.TREATING,
          findingIds: ['f-risk-1'],
        },
        {
          id: 're-2',
          code: 'R-002',
          title: 'Malicious third-party npm dependency compromises CI build runner',
          assetIds: ['asset-cicd'],
          threat: 'Supply-chain compromise of upstream open-source package',
          vulnerability: 'Build runners have outbound registry access during bundling',
          existingControls:
            'Lockfile pinning, pnpm minimumReleaseAge=1440, OIDC short-lived deploy tokens',
          inherentLikelihood: 4,
          inherentImpact: 4,
          residualLikelihood: 2,
          residualImpact: 5,
          treatment: RiskTreatment.MITIGATE,
          treatmentDetails:
            'Run build steps in network-isolated ephemeral sandboxes with pre-vetted internal registry mirror.',
          ownerName: 'Elena Rostova',
          dueDate: '2026-06-15',
          status: RiskStatus.TREATING,
        },
        {
          id: 're-3',
          code: 'R-003',
          title: 'Delayed analytics warehouse availability during regional cloud maintenance',
          assetIds: ['asset-analytics'],
          threat: 'Single-region analytics warehouse outage',
          vulnerability: 'No hot standby replica for internal telemetry warehouse',
          existingControls: 'Daily snapshot export and 8-hour IaC rebuild runbook',
          inherentLikelihood: 3,
          inherentImpact: 3,
          residualLikelihood: 2,
          residualImpact: 3,
          treatment: RiskTreatment.ACCEPT,
          treatmentDetails:
            'Residual score 6 is within appetite (<= 9); analytics warehouse carries no customer SLA.',
          ownerName: 'Product Analytics Lead',
          acceptedByName: 'Maya Lin (CISO)',
          acceptedAt: '2026-04-12T16:00:00.000Z',
          status: RiskStatus.CLOSED,
        },
      ],
    },
  };

  return {
    key: 'risk-assessment',
    description: 'Risk assessment',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

/**
 * 6. Incident-driven review — `INTERNAL` + `['EVENT_DRIVEN']`
 * Exercises: `trigger_summary` (`SECURITY_INCIDENT`, `deadlineStatus: 'DUE_SOON'`), `timeline`
 * (chronologically sorted entries with filtered public evidence), `root_cause_and_lessons`, and
 * `area_checklists` where trigger filtering populates `EVI` and preserves `EVC` / `EVR` with
 * `"No applicable items"`.
 */
export function buildIncidentDrivenReviewReportFixture(): ReportFixtureBundle {
  const content = getRealLoadedContent();
  const eventTemplate = getTemplate(content, 'event-driven-review');
  const profile = resolveProfile(content.auditProfiles, AuditParty.INTERNAL, [
    AuditObjective.EVENT_DRIVEN,
  ]);

  const generated = generateAuditItems(
    [eventTemplate],
    [TargetType.ORGANIZATION],
    EventTrigger.SECURITY_INCIDENT,
  );
  const items = materializeAuditItems(
    generated,
    'inc',
    ItemResult.PASS,
    {
      'EVI-04': {
        result: ItemResult.FAIL,
        notes: 'Contractor CI deploy token survived HR offboarding due to missing webhook sync.',
      },
      'EVI-05': {
        result: ItemResult.PARTIAL,
        notes:
          'OIDC migration complete for 14 of 16 repositories; 2 legacy repos scheduled this week.',
      },
    },
    'Verified against incident ticket INC-2026-0412.',
  );

  const itemIdByKey = new Map(items.map((i) => [i.itemKey, i.id!] as const));
  const publishedAt = '2026-04-14T10:00:00.000Z';

  const findings: readonly ReportFindingInput[] = [
    {
      id: 'f-inc-1',
      code: 'INC-F01',
      title: 'Static CI deployment token remained active after contractor offboarding',
      description:
        'A static staging deploy token created manually in 2025 was not bound to an individual SSO identity and remained valid 11 days after contractor offboarding.',
      affectedAsset: 'Acme CI/CD Staging Deploy Pipeline',
      areaKey: 'EVI',
      linkedItemIds: [itemIdByKey.get('EVI-04')!],
      likelihood: 3,
      impact: 4,
      remediation:
        'Eliminate static CI deploy tokens across all repositories in favor of short-lived GitHub OIDC workload federation.',
      references: ['ISO/IEC 27001:2022 A.5.27', 'ISO/IEC 27001:2022 A.6.5'],
      status: FindingStatus.IN_REMEDIATION,
      manuallyVerified: true,
    },
  ];

  const actions: readonly ReportActionInput[] = [
    {
      id: 'act-inc-1',
      title: 'Complete OIDC workload federation migration on remaining 2 repositories',
      linkedFindingIds: ['f-inc-1'],
      ownerName: 'Elena Rostova (VP of Engineering)',
      dueDate: '2026-04-18T17:00:00.000Z',
      resources: 'DevEx Squad (2 engineer-days)',
      status: ActionStatus.IN_PROGRESS,
    },
  ];

  const followUps: readonly ReportFollowUpInput[] = [
    {
      kind: 'RETEST',
      dueDate: '2026-04-25T17:00:00.000Z',
      targetIds: ['target-acme-cicd'],
    },
  ];

  const org: ReportOrgInput = {
    id: 'org-acme',
    name: 'Acme Corp',
  };

  const audit: ReportAuditInput = {
    id: 'audit-incident-006',
    party: AuditParty.INTERNAL,
    objectives: [AuditObjective.EVENT_DRIVEN],
    partyDetails: {
      purpose: 'MANAGEMENT_REQUEST',
      independenceNote:
        'Post-incident review conducted by Internal Audit independently of the Release Engineering team.',
    },
    objectiveDetails: {
      EVENT_DRIVEN: {
        trigger: EventTrigger.SECURITY_INCIDENT,
        triggerDate: '2026-04-02',
        deadline: '2026-04-16',
        triggerReference: 'INC-2026-0412',
        rootCause:
          'A legacy long-lived CI deploy token lacked IP allow-listing and identity binding, allowing unauthorized staging API calls after contractor offboarding.',
        lessonsLearned:
          'Forbid static cloud credentials in CI pipelines via organization SCP and enforce automated credential revocation checks in the HR offboarding runbook.',
      },
    },
    auditee: {
      id: 'auditee-acme-self',
      name: 'Acme Corp',
      isSelf: true,
    },
    targets: [
      {
        id: 'target-acme-cicd',
        name: 'Acme Identity & CI/CD Environment',
        type: TargetType.ORGANIZATION,
        environment: 'production',
      },
    ],
    templates: [eventTemplate],
    scope: {
      inScope: ['GitHub organization secrets, AWS staging deploy roles, and HR offboarding logs'],
      outOfScope: ['Customer-facing production database (confirmed untouched via CloudTrail)'],
      windowStart: '2026-04-02T19:00:00.000Z',
      windowEnd: '2026-04-14T09:00:00.000Z',
    },
    authorization: {
      name: 'Maya Lin',
      role: 'Chief Information Security Officer',
      date: '2026-04-03',
      documentEvidenceId: 'ev-inc-charter',
    },
    methodology: 'NIST SP 800-61r2 Post-Incident Review',
    toolsUsed: ['AWS CloudTrail Lake', 'GitHub Enterprise Audit Log'],
    leadName: 'Amira Haddad',
    auditorNames: ['Amira Haddad'],
    publishedAt,
  };

  const moduleData: ReportModuleDataInput = {
    referenceNow: publishedAt,
    eventDriven: {
      description:
        'Unauthorized staging deployment API call detected from unrecognized ASN using an unrotated CI token; contained within 18 minutes with zero production or customer data impact.',
      timeline: [
        {
          at: '2026-04-02T18:42:00.000Z',
          description: 'SIEM alert triggered on staging AssumeRole call from anomalous IP.',
          source: 'CloudTrail / GuardDuty Alert GD-9981',
          evidenceIds: ['ev-inc-cloudtrail'],
        },
        {
          at: '2026-04-02T18:24:00.000Z',
          description: 'Anomalous CI token used to query staging parameter store metadata.',
          source: 'AWS CloudTrail Lake',
          evidenceIds: ['ev-inc-cloudtrail', 'ev-inc-internal-pcap'],
        },
        {
          at: '2026-04-02T19:00:00.000Z',
          description:
            'On-call security engineer revoked static IAM access key and rotated staging secrets.',
          source: 'Incident ticket INC-2026-0412',
          evidenceIds: [],
        },
        {
          at: '2026-04-03T09:30:00.000Z',
          description:
            'Forensic review confirmed zero access to production accounts or customer data.',
          source: 'IR Lead Summary',
          evidenceIds: [],
        },
      ],
    },
    evidence: [
      {
        id: 'ev-inc-charter',
        fileName: 'inc-2026-0412-review-charter.pdf',
        contentType: 'application/pdf',
        size: 98_400,
        sha256: '1212121212121212121212121212121212121212121212121212121212121212',
        createdAt: '2026-04-03T08:00:00.000Z',
      },
      {
        id: 'ev-inc-cloudtrail',
        fileName: 'cloudtrail-staging-assumerole-extract.json',
        contentType: 'application/json',
        size: 14_200,
        sha256: '3434343434343434343434343434343434343434343434343434343434343434',
        auditItemId: itemIdByKey.get('EVI-01')!,
        createdAt: '2026-04-02T20:15:00.000Z',
      },
      {
        id: 'ev-inc-internal-pcap',
        fileName: 'internal-honeynet-capture.pcap',
        contentType: 'application/octet-stream',
        size: 524_288,
        sha256: '5656565656565656565656565656565656565656565656565656565656565656',
        internalOnly: true,
        createdAt: '2026-04-02T20:30:00.000Z',
      },
    ],
  };

  return {
    key: 'incident-driven-review',
    description: 'Incident-driven review',
    org,
    audit,
    profile,
    items,
    findings,
    actions,
    followUps,
    moduleData,
  };
}

export function buildAllReportFixtures(): readonly ReportFixtureBundle[] {
  return [
    buildInternalVulnerabilityReportFixture(),
    buildExternalIso27001ComplianceReportFixture(),
    buildSecondPartyVendorReportFixture(),
    buildPentestWithSeReportFixture(),
    buildPentestRetestReportFixture(),
    buildRiskAssessmentReportFixture(),
    buildIncidentDrivenReviewReportFixture(),
  ];
}

export function buildReportModelFromFixture(fixture: ReportFixtureBundle): ReportModel {
  return buildReportModel(
    fixture.audit,
    fixture.profile,
    fixture.items,
    fixture.findings,
    fixture.actions,
    fixture.followUps,
    fixture.moduleData,
    fixture.org,
  );
}
