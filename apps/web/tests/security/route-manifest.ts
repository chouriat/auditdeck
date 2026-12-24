/**
 * Cross-org security manifest for every `/api/v1` route (PLAN 7.1).
 *
 * `route-manifest.test.ts` walks `src/app/api/v1/**\/route.ts` and fails when a route file has no
 * entry here, an entry has no route file, or a dynamic segment has no fixture. Adding a route
 * therefore forces a decision about how its cross-org access is tested.
 */
import { readdirSync, statSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const HTTP_METHODS = ['GET', 'POST', 'PUT', 'PATCH', 'DELETE'] as const;
export type HttpMethod = (typeof HTTP_METHODS)[number];

/** Rows seeded in the victim org (A). Each value becomes a path parameter. */
export type FixtureKey =
  | 'action'
  | 'asset'
  | 'attackStep'
  | 'audit'
  | 'auditee'
  | 'cap'
  | 'controlStatus'
  | 'evidence'
  | 'evidenceRequest'
  | 'finding'
  | 'followUp'
  | 'framework'
  | 'invitation'
  | 'item'
  | 'membership'
  | 'report'
  | 'responderUser'
  | 'retestItem'
  | 'risk'
  | 'scanRun'
  | 'seCampaign'
  | 'shareLink'
  | 'target'
  | 'template'
  | 'templateVersionNumber'
  | 'timelineEntry';

export type Fixtures = Readonly<Record<FixtureKey, string>> & {
  readonly auditeeId: string;
  readonly targetId: string;
  readonly auditId: string;
  readonly templateVersionId: string;
};

export type BodyBuilder = (victim: Fixtures) => unknown;

export type RouteSpec =
  | {
      /** Every dynamic segment names a victim row; the attacker must get the same answer as for a missing row. */
      readonly kind: 'scoped';
      readonly params: Readonly<Record<string, FixtureKey>>;
      readonly bodies?: Partial<Record<HttpMethod, BodyBuilder>>;
    }
  | {
      /** No path id: the caller's own org is implied. Responses must not contain victim data. */
      readonly kind: 'collection';
      readonly bodies?: Partial<Record<HttpMethod, BodyBuilder>>;
    }
  | {
      /** Intentionally reachable without a session (bearer token in the path or body). */
      readonly kind: 'public';
      readonly reason: string;
    };

const audit = { id: 'audit' } as const;

const templateVersionBody: BodyBuilder = () => ({
  name: 'Cross-org template',
  objectives: ['COMPLIANCE'],
  recommendedParties: ['INTERNAL'],
  areas: [
    {
      key: 'XORG',
      number: 1,
      title: 'Cross-org',
      objective: 'Cross-org write attempt.',
      items: [
        {
          key: 'XORG-01',
          title: 'Cross-org item',
          why: 'Cross-org write attempt.',
          howToTest: ['Replay a foreign id.'],
          passCriteria: 'HTTP 404.',
          tools: [],
          references: [],
          controls: [],
          defaultSeverity: 'LOW',
          appliesTo: ['WEBSITE'],
          remediationHint: 'Scope by org.',
        },
      ],
    },
  ],
});

export const ROUTE_MANIFEST: Readonly<Record<string, RouteSpec>> = {
  '/actions/[id]': {
    kind: 'scoped',
    params: { id: 'action' },
    bodies: { PATCH: () => ({ title: 'xorg' }) },
  },
  '/assets/[id]': {
    kind: 'scoped',
    params: { id: 'asset' },
    bodies: { PATCH: () => ({ name: 'x' }) },
  },
  '/attack-steps/[id]': {
    kind: 'scoped',
    params: { id: 'attackStep' },
    bodies: { PATCH: () => ({ description: 'xorg' }) },
  },
  '/audit-profiles': { kind: 'collection' },
  '/audit-profiles/resolve': { kind: 'collection' },
  '/auditees': { kind: 'collection' },
  '/auditees/[id]': {
    kind: 'scoped',
    params: { id: 'auditee' },
    bodies: { PATCH: () => ({ name: 'x' }) },
  },
  '/auditees/[id]/assets': {
    kind: 'scoped',
    params: { id: 'auditee' },
    bodies: {
      POST: () => ({ name: 'x', type: 'DATA', confidentiality: 3, integrity: 3, availability: 3 }),
    },
  },
  '/audits': {
    kind: 'collection',
    bodies: {
      // Attacker-org audit that names the victim's auditee, target and template version.
      POST: (v) => ({
        title: 'Cross-org audit',
        auditeeId: v.auditeeId,
        targetIds: [v.targetId],
        party: 'INTERNAL',
        objectives: ['RISK_ASSESSMENT'],
        partyDetails: { purpose: 'ROUTINE_CONTROL_CHECK', independenceNote: 'Cross-org test.' },
        objectiveDetails: { RISK_ASSESSMENT: { methodology: 'ISO_27005', riskAppetite: 9 } },
        templateVersionIds: [v.templateVersionId],
        scope: { inScope: ['x'], outOfScope: [] },
        authorization: { name: 'Cross Org', role: 'Tester', date: '2026-12-17' },
      }),
    },
  },
  '/audits/[id]': { kind: 'scoped', params: audit, bodies: { PATCH: () => ({ title: 'xorg' }) } },
  '/audits/[id]/actions': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ title: 'xorg', dueDate: '2030-01-01' }) },
  },
  '/audits/[id]/actions/generate': { kind: 'scoped', params: audit, bodies: { POST: () => ({}) } },
  '/audits/[id]/activity': { kind: 'scoped', params: audit },
  '/audits/[id]/assignees': {
    kind: 'scoped',
    params: audit,
    bodies: { PUT: () => ({ assigneeIds: [] }) },
  },
  '/audits/[id]/attack-steps': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ description: 'xorg' }) },
  },
  '/audits/[id]/comments': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ body: 'xorg' }) },
  },
  '/audits/[id]/controls': { kind: 'scoped', params: audit },
  '/audits/[id]/controls/[controlStatusId]': {
    kind: 'scoped',
    params: { id: 'audit', controlStatusId: 'controlStatus' },
    bodies: {
      PATCH: () => ({ overrideStatus: 'MET', overrideJustification: 'cross-org override attempt' }),
    },
  },
  '/audits/[id]/corrective-action-plans': { kind: 'scoped', params: audit },
  '/audits/[id]/evidence': { kind: 'scoped', params: audit },
  '/audits/[id]/evidence-requests': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ title: 'xorg' }) },
  },
  '/audits/[id]/findings': { kind: 'scoped', params: audit },
  '/audits/[id]/follow-ups': { kind: 'scoped', params: audit },
  '/audits/[id]/items': { kind: 'scoped', params: audit },
  '/audits/[id]/items/[itemId]': {
    kind: 'scoped',
    params: { id: 'audit', itemId: 'item' },
    bodies: { PATCH: () => ({ result: 'PASS' }) },
  },
  '/audits/[id]/scanner-imports': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ fileName: 'zap.json', content: '{"site":[]}', dryRun: true }) },
  },
  '/audits/[id]/scans': {
    kind: 'scoped',
    params: audit,
    bodies: {
      POST: (v) => ({ targetId: v.targetId, kind: 'KNOWN_VULNERABILITIES', confirmedTerms: true }),
    },
  },
  '/audits/[id]/passive-checks': { kind: 'scoped', params: audit, bodies: { POST: () => ({}) } },
  '/audits/[id]/ai-drafts': {
    kind: 'scoped',
    params: audit,
    bodies: {
      POST: () => ({ target: 'summary_overview' }),
      PATCH: () => ({ action: 'discard', target: 'summary_overview' }),
    },
  },
  '/audits/[id]/opinion': {
    kind: 'scoped',
    params: audit,
    bodies: { PUT: () => ({ value: 'CONFORMS', statement: 'Cross-org opinion attempt.' }) },
  },
  '/audits/[id]/report/preview': { kind: 'scoped', params: audit },
  '/audits/[id]/report/publish': { kind: 'scoped', params: audit, bodies: { POST: () => ({}) } },
  '/audits/[id]/responders': { kind: 'scoped', params: audit },
  '/audits/[id]/responders/[userId]': {
    kind: 'scoped',
    params: { id: 'audit', userId: 'responderUser' },
  },
  '/audits/[id]/retest-items': { kind: 'scoped', params: audit },
  '/audits/[id]/risk-matrix': { kind: 'scoped', params: audit },
  '/audits/[id]/risks': { kind: 'scoped', params: audit },
  '/audits/[id]/risks/actions': { kind: 'scoped', params: audit, bodies: { POST: () => ({}) } },
  '/audits/[id]/rules-of-engagement/html': {
    kind: 'scoped',
    params: audit,
    bodies: {
      POST: () => ({
        scope: { inScope: ['https://example.test'] },
        rulesOfEngagement: {
          allowedTechniques: ['Passive review'],
          emergencyStopContact: 'soc@example.test',
          dataHandling: 'Purge within 7 days',
        },
      }),
    },
  },
  '/audits/[id]/se-campaigns': { kind: 'scoped', params: audit },
  '/audits/[id]/timeline': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ at: '2026-01-01T00:00:00.000Z', description: 'xorg' }) },
  },
  '/audits/[id]/transition': {
    kind: 'scoped',
    params: audit,
    bodies: { POST: () => ({ status: 'IN_PROGRESS' }) },
  },
  '/audits/[id]/viewers': {
    kind: 'scoped',
    params: audit,
    bodies: { PUT: () => ({ viewerUserIds: [] }) },
  },
  '/corrective-action-plans/[id]': { kind: 'scoped', params: { id: 'cap' } },
  '/dashboard': { kind: 'collection' },
  '/evidence-requests/[id]': { kind: 'scoped', params: { id: 'evidenceRequest' } },
  '/evidence/[id]': {
    kind: 'scoped',
    params: { id: 'evidence' },
    bodies: { PATCH: () => ({ internalOnly: true }) },
  },
  '/evidence/[id]/download': { kind: 'scoped', params: { id: 'evidence' } },
  '/evidence/confirm': { kind: 'collection' },
  '/evidence/presign': {
    kind: 'collection',
    bodies: {
      POST: (v) => ({
        auditId: v.auditId,
        fileName: 'x.txt',
        contentType: 'text/plain',
        size: 1,
        sha256: 'a'.repeat(64),
      }),
    },
  },
  '/findings/[id]': {
    kind: 'scoped',
    params: { id: 'finding' },
    bodies: { PATCH: () => ({ title: 'xorg' }) },
  },
  '/findings/[id]/corrective-action-plans': { kind: 'scoped', params: { id: 'finding' } },
  '/findings/[id]/verify': { kind: 'scoped', params: { id: 'finding' } },
  '/follow-ups': { kind: 'collection' },
  '/follow-ups/[id]': { kind: 'scoped', params: { id: 'followUp' } },
  '/frameworks': { kind: 'collection' },
  '/frameworks/[id]/controls': { kind: 'scoped', params: { id: 'framework' } },
  '/frameworks/import': { kind: 'collection' },
  '/me': { kind: 'collection' },
  '/openapi.json': { kind: 'collection' },
  '/org/invitations/[id]': { kind: 'scoped', params: { id: 'invitation' } },
  '/org/invitations/accept': {
    kind: 'public',
    reason: 'Bearer invitation token in the body; covered by org-members-invites tests.',
  },
  '/org/members': { kind: 'collection' },
  '/org/members/[id]': {
    kind: 'scoped',
    params: { id: 'membership' },
    bodies: { PATCH: () => ({ role: 'AUDITOR' }) },
  },
  '/org/settings': { kind: 'collection' },
  '/portal': { kind: 'collection' },
  '/portal/audits/[id]': { kind: 'scoped', params: audit },
  '/reports/[id]': { kind: 'scoped', params: { id: 'report' } },
  '/reports/[id]/html': { kind: 'scoped', params: { id: 'report' } },
  '/reports/[id]/share-links': {
    kind: 'scoped',
    params: { id: 'report' },
    bodies: { POST: () => ({ expiresInDays: 7 }) },
  },
  '/responder': { kind: 'collection' },
  '/responder/audits/[id]': { kind: 'scoped', params: audit },
  '/retest-items/[id]': {
    kind: 'scoped',
    params: { id: 'retestItem' },
    bodies: { PATCH: () => ({ outcome: 'NOT_FIXED', notes: 'xorg' }) },
  },
  '/risks/[id]': {
    kind: 'scoped',
    params: { id: 'risk' },
    bodies: { PATCH: () => ({ title: 'xorg' }) },
  },
  '/scan-worker/claim': {
    kind: 'public',
    reason: 'Bearer token of the scan server; covered by scans.integration tests.',
  },
  '/scan-worker/runs/[id]/heartbeat': {
    kind: 'public',
    reason: 'Bearer token of the scan server plus a one-time lease; covered by scans tests.',
  },
  '/scan-worker/runs/[id]/result': {
    kind: 'public',
    reason: 'Bearer token of the scan server plus a one-time lease; covered by scans tests.',
  },
  '/scans/[id]/stop': { kind: 'scoped', params: { id: 'scanRun' } },
  '/se-campaigns/[id]': { kind: 'scoped', params: { id: 'seCampaign' } },
  '/share-links/[id]': { kind: 'scoped', params: { id: 'shareLink' } },
  '/share/[token]': {
    kind: 'public',
    reason:
      'Bearer share-link token in the path; expiry and revocation covered by viewer-and-share-links tests.',
  },
  '/targets': {
    kind: 'collection',
    bodies: {
      POST: (v) => ({ auditeeId: v.auditeeId, name: 'x', type: 'WEBSITE', environment: 'prod' }),
    },
  },
  '/targets/[id]': {
    kind: 'scoped',
    params: { id: 'target' },
    bodies: { PATCH: () => ({ name: 'x' }) },
  },
  '/templates': { kind: 'collection' },
  '/templates/[id]': { kind: 'scoped', params: { id: 'template' } },
  '/templates/[id]/clone': {
    kind: 'scoped',
    params: { id: 'template' },
    bodies: { POST: () => ({}) },
  },
  '/templates/[id]/export': { kind: 'scoped', params: { id: 'template' } },
  '/templates/[id]/versions': {
    kind: 'scoped',
    params: { id: 'template' },
    bodies: { POST: templateVersionBody },
  },
  '/templates/[id]/versions/[v]': {
    kind: 'scoped',
    params: { id: 'template', v: 'templateVersionNumber' },
    bodies: { PATCH: templateVersionBody },
  },
  '/templates/import': { kind: 'collection' },
  '/timeline/[id]': {
    kind: 'scoped',
    params: { id: 'timelineEntry' },
    bodies: { PATCH: () => ({ description: 'xorg' }) },
  },
};

export const API_V1_DIR = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  '../../src/app/api/v1',
);

/** Route paths (`/audits/[id]/items`) of every `route.ts` under `src/app/api/v1`. */
export function discoverApiV1Routes(dir: string = API_V1_DIR, prefix = ''): string[] {
  const found: string[] = [];
  for (const entry of readdirSync(dir).sort()) {
    const full = path.join(dir, entry);
    if (statSync(full).isDirectory()) {
      found.push(...discoverApiV1Routes(full, `${prefix}/${entry}`));
    } else if (entry === 'route.ts') {
      found.push(prefix === '' ? '/' : prefix);
    }
  }
  return found;
}

export function dynamicSegments(route: string): string[] {
  return [...route.matchAll(/\[([^\]]+)\]/g)].map((m) => m[1]!);
}

/** HTTP methods a route file exports, read from its source so no server module is loaded. */
export function exportedMethods(source: string): HttpMethod[] {
  return HTTP_METHODS.filter((m) => new RegExp(`^export const ${m}\\b`, 'm').test(source));
}

export function routeFilePath(route: string): string {
  return path.join(API_V1_DIR, route, 'route.ts');
}
