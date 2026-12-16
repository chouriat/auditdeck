import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  ControlStatus,
  ItemResult,
  TargetType,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as putAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { PATCH as patchAuditControlRoute } from '../src/app/api/v1/audits/[id]/controls/[controlStatusId]/route';
import { GET as listAuditControlsRoute } from '../src/app/api/v1/audits/[id]/controls/route';
import { PATCH as patchAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { POST as publishAuditReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getFrameworkControlsRoute } from '../src/app/api/v1/frameworks/[id]/controls/route';
import { POST as importFrameworkRoute } from '../src/app/api/v1/frameworks/import/route';
import { GET as listFrameworksRoute } from '../src/app/api/v1/frameworks/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { GET as getReportHtmlRoute } from '../src/app/api/v1/reports/[id]/html/route';
import { POST as createTargetRoute } from '../src/app/api/v1/targets/route';
import { GET as getTemplateRoute } from '../src/app/api/v1/templates/[id]/route';
import { GET as listTemplatesRoute } from '../src/app/api/v1/templates/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import { resetAuthForTesting } from '../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../src/server/email';
import { resetAuthRateLimitersForTesting } from '../src/server/rate-limit';
import { waitForAllInFlightReportPdfJobsForTesting } from '../src/server/services/reports';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

class TestCookieJar {
  private readonly cookies = new Map<string, string>();

  public ingest(response: Response): void {
    for (const rawSetCookie of response.headers.getSetCookie()) {
      const segments = rawSetCookie.split(';').map((part) => part.trim());
      const nameValue = segments[0];
      if (!nameValue) {
        continue;
      }
      const eqIndex = nameValue.indexOf('=');
      if (eqIndex <= 0) {
        continue;
      }
      const name = nameValue.slice(0, eqIndex);
      const value = nameValue.slice(eqIndex + 1);
      const isExpired =
        value.length === 0 ||
        segments.some(
          (seg) => seg.toLowerCase() === 'max-age=0' || seg.toLowerCase().startsWith('max-age=-'),
        );
      if (isExpired) {
        this.cookies.delete(name);
      } else {
        this.cookies.set(name, value);
      }
    }
  }

  public toHeader(): string {
    return [...this.cookies.entries()].map(([k, v]) => `${k}=${v}`).join('; ');
  }
}

function buildRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly jar?: TestCookieJar;
    readonly ip?: string;
  },
): Request {
  const method = options?.method ?? 'GET';
  const headers = new Headers({
    Origin: BASE_ORIGIN,
    'X-Forwarded-For': options?.ip ?? '198.51.100.194',
  });

  if (options?.jar) {
    const cookieStr = options.jar.toHeader();
    if (cookieStr.length > 0) {
      headers.set('Cookie', cookieStr);
    }
  }

  if (options?.body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }

  return new Request(`${BASE_ORIGIN}${path}`, {
    method,
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

function extractInviteTokenFromEmail(emailText: string): string {
  const match = /[?&]token=([^&\s"]+)/.exec(emailText);
  if (!match?.[1]) {
    throw new Error(`No invitation token found in email text:\n${emailText}`);
  }
  return decodeURIComponent(match[1]);
}

describe.skipIf(!canRun)(
  'Task 5.5 Compliance control mapping, framework catalog YAML import, coverage % & Lead-only override integration tests (FR-97 / PostgreSQL 16)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let nextIpOctet = 40;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 235 ? 40 : nextIpOctet + 1;
      return `198.51.100.${octet}`;
    }

    beforeAll(() => {
      process.env.APP_NAME = 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
      process.env.S3_REGION ??= 'us-east-1';
      process.env.S3_BUCKET ??= 'evidence';
      process.env.S3_ACCESS_KEY_ID ??= 'k'.repeat(16);
      process.env.S3_SECRET_ACCESS_KEY ??= 'p'.repeat(24);
      process.env.S3_FORCE_PATH_STYLE ??= 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      resetAuthForTesting();
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      await waitForAllInFlightReportPdfJobsForTesting();
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function enableMfaOnJar(jar: TestCookieJar, password: string): Promise<void> {
      const enableRes = await authPost(
        buildRequest('/api/auth/two-factor/enable', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: { password },
        }),
      );
      expect(enableRes.status).toBe(200);
      jar.ingest(enableRes);
      const enableJson = (await enableRes.json()) as { totpURI: string };
      const secret = extractTotpSecret(enableJson.totpURI)!;

      const code = await generateTotp({ secret });
      const verifyRes = await authPost(
        buildRequest('/api/auth/two-factor/verify-totp', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: { code },
        }),
      );
      expect(verifyRes.status).toBe(200);
      jar.ingest(verifyRes);
    }

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t55-${tag}-${suffix}@example.test`;
      const password = `StrongPass!${suffix}#2026`;
      const jar = new TestCookieJar();

      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: `Owner ${tag}`,
            email,
            password,
            organizationName: `Org T55 ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      await enableMfaOnJar(jar, password);

      const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; name: string; email: string };
        organization: { id: string; name: string };
      };

      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return {
        jar,
        userId: meJson.user.id,
        userName: meJson.user.name,
        orgId: meJson.organization.id,
        selfAuditeeId: selfAuditee.id,
      };
    }

    async function inviteAndJoinMember(
      ownerJar: TestCookieJar,
      role: 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER',
      tag: string,
    ) {
      sentEmails.length = 0;
      const suffix = randomUUID().slice(0, 8);
      const email = `${role.toLowerCase()}-t55-${tag}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;

      const inviteRes = await inviteMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: ownerJar,
          body: { email, role },
        }),
      );
      expect(inviteRes.status).toBe(201);
      const token = extractInviteTokenFromEmail(sentEmails[0]!.text);

      const memberJar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar: memberJar,
          ip: nextTestIp(),
          body: {
            name: `${role} ${tag}`,
            email,
            password,
            inviteToken: token,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      memberJar.ingest(signUpRes);

      if (role === 'LEAD_AUDITOR') {
        await enableMfaOnJar(memberJar, password);
      }

      const meRes = await getMe(buildRequest('/api/v1/me', { jar: memberJar }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { user: { id: string; name: string } };

      return {
        jar: memberJar,
        userId: meJson.user.id,
        userName: meJson.user.name,
      };
    }

    async function getSystemTemplateVersionId(jar: TestCookieJar, templateKey: string) {
      const listTplRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar }));
      expect(listTplRes.status).toBe(200);
      const summaries = (
        (await listTplRes.json()) as {
          templates: Array<{ id: string; key: string; isSystem: boolean }>;
        }
      ).templates;
      const summary = summaries.find((t) => t.key === templateKey && t.isSystem)!;

      const detailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${summary.id}`, { jar }),
        { params: Promise.resolve({ id: summary.id }) },
      );
      expect(detailRes.status).toBe(200);
      const detail = (await detailRes.json()) as {
        template: { versions: Array<{ id: string }> };
      };
      return detail.template.versions[0]!.id;
    }

    it('lists framework catalog & controls, imports org YAML frameworks with 422/403/409 validation, and enforces 404 cross-org isolation', async () => {
      const ownerA = await createOwnerWithMfa('fw-a');
      const ownerB = await createOwnerWithMfa('fw-b');
      const auditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'fw-aud');
      const viewerA = await inviteAndJoinMember(ownerA.jar, 'VIEWER', 'fw-view');

      // 1. Seeded system frameworks visible to internal team, forbidden to VIEWER
      const viewerListRes = await listFrameworksRoute(
        buildRequest('/api/v1/frameworks', { jar: viewerA.jar }),
      );
      expect(viewerListRes.status).toBe(403);

      const listRes = await listFrameworksRoute(
        buildRequest('/api/v1/frameworks', { jar: ownerA.jar }),
      );
      expect(listRes.status).toBe(200);
      const { frameworks } = (await listRes.json()) as {
        frameworks: Array<{ id: string; key: string; isSystem: boolean; controlCount: number }>;
      };
      const iso = frameworks.find((fw) => fw.key === 'ISO27001-2022' && fw.isSystem)!;
      expect(iso).toBeDefined();
      expect(iso.controlCount).toBeGreaterThan(20);

      // 2. GET /api/v1/frameworks/:id/controls
      const isoControlsRes = await getFrameworkControlsRoute(
        buildRequest(`/api/v1/frameworks/${iso.id}/controls`, { jar: auditorA.jar }),
        { params: Promise.resolve({ id: iso.id }) },
      );
      expect(isoControlsRes.status).toBe(200);
      const isoDetail = (await isoControlsRes.json()) as {
        framework: { id: string; key: string };
        controls: Array<{ id: string; controlId: string; controlRef: string; title: string }>;
      };
      expect(isoDetail.framework.key).toBe('ISO27001-2022');
      expect(isoDetail.controls.some((c) => c.controlRef === 'ISO27001-2022/A.5.1')).toBe(true);

      // 3. AUDITOR cannot import framework YAML (403)
      const customYaml = `
key: ACME-BASELINE-2026
name: Acme Security Baseline 2026
kind: CUSTOM
controls:
  - id: AB-1.1
    title: Approved security governance charter
  - id: AB-1.2
    title: Quarterly privileged access review
`;
      const auditorImportRes = await importFrameworkRoute(
        buildRequest('/api/v1/frameworks/import', {
          method: 'POST',
          jar: auditorA.jar,
          body: { yaml: customYaml },
        }),
      );
      expect(auditorImportRes.status).toBe(403);

      // 4. Malformed / duplicate control YAML returns 422 with line-numbered field error
      const invalidImportRes = await importFrameworkRoute(
        buildRequest('/api/v1/frameworks/import', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            yaml: `
key: BROKEN-FW
name: Broken Framework
kind: CUSTOM
controls:
  - id: DUP-1
    title: First
  - id: DUP-1
    title: Second
`,
          },
        }),
      );
      expect(invalidImportRes.status).toBe(422);
      const invalidBody = (await invalidImportRes.json()) as {
        error: { code: string; fields?: Record<string, string> };
      };
      expect(invalidBody.error.code).toBe('VALIDATION_ERROR');
      expect(invalidBody.error.fields?.['controls.1.id']).toContain('Duplicate control ID "DUP-1"');

      // 5. Valid YAML import succeeds (201) and rejects duplicate key+version in same org with 409
      const importRes = await importFrameworkRoute(
        buildRequest('/api/v1/frameworks/import', {
          method: 'POST',
          jar: ownerA.jar,
          body: { yaml: customYaml },
        }),
      );
      expect(importRes.status).toBe(201);
      const importedJson = (await importRes.json()) as {
        frameworks: Array<{
          framework: { id: string; key: string; isSystem: boolean; controlCount: number };
          controls: Array<{ controlRef: string }>;
        }>;
      };
      expect(importedJson.frameworks).toHaveLength(1);
      const importedFw = importedJson.frameworks[0]!.framework;
      expect(importedFw.key).toBe('ACME-BASELINE-2026');
      expect(importedFw.isSystem).toBe(false);
      expect(importedFw.controlCount).toBe(2);

      const dupImportRes = await importFrameworkRoute(
        buildRequest('/api/v1/frameworks/import', {
          method: 'POST',
          jar: ownerA.jar,
          body: { yaml: customYaml },
        }),
      );
      expect(dupImportRes.status).toBe(409);

      // 6. Cross-tenant isolation: Org B cannot see Org A's imported framework (404 on /:id/controls)
      const orgBControlsRes = await getFrameworkControlsRoute(
        buildRequest(`/api/v1/frameworks/${importedFw.id}/controls`, { jar: ownerB.jar }),
        { params: Promise.resolve({ id: importedFw.id }) },
      );
      expect(orgBControlsRes.status).toBe(404);

      const orgBListRes = await listFrameworksRoute(
        buildRequest('/api/v1/frameworks', { jar: ownerB.jar }),
      );
      const orgBFrameworks = ((await orgBListRes.json()) as { frameworks: Array<{ key: string }> })
        .frameworks;
      expect(orgBFrameworks.some((fw) => fw.key === 'ACME-BASELINE-2026')).toBe(false);
    });

    it('derives ISO27001-2022/A.5.1 and SOC2/CC5.3 as NOT_MET when GOV-01 fails, rejects override without justification (422) or by AUDITOR (403), applies Lead override, and publishes report', async () => {
      const ownerA = await createOwnerWithMfa('ctrl-a');
      const leadA = await inviteAndJoinMember(ownerA.jar, 'LEAD_AUDITOR', 'lead');
      const assignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'assigned-aud');
      const unassignedAuditorA = await inviteAndJoinMember(ownerA.jar, 'AUDITOR', 'unassigned-aud');
      const ownerB = await createOwnerWithMfa('ctrl-b');
      const auditorB = await inviteAndJoinMember(ownerB.jar, 'AUDITOR', 'other-org-aud');

      const complianceTplVersionId = await getSystemTemplateVersionId(
        ownerA.jar,
        'security-program-compliance',
      );

      // Create an ORGANIZATION target under Org A's self auditee
      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            name: 'Acme Corporate Security Program',
            type: TargetType.ORGANIZATION,
            environment: 'production',
            identifiers: { domains: ['acme.example'] },
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      // Create an INTERNAL + COMPLIANCE audit covering ISO27001-2022 and SOC2
      const createAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          body: {
            auditeeId: ownerA.selfAuditeeId,
            targetIds: [targetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.COMPLIANCE],
            partyDetails: {
              purpose: 'READINESS_FOR_EXTERNAL_AUDIT',
              independenceNote:
                'Internal GRC reviewers hold no operational duties on target systems.',
            },
            objectiveDetails: {
              COMPLIANCE: {
                frameworks: ['ISO27001-2022', 'SOC2'],
              },
            },
            templateVersionIds: [complianceTplVersionId],
            scope: {
              inScope: ['Acme Corporate Security Program'],
              outOfScope: [],
            },
            authorization: {
              name: 'Dana CISO',
              role: 'Chief Information Security Officer',
              date: '2026-12-01',
            },
          },
        }),
      );
      expect(createAuditRes.status).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      // Assign assignedAuditorA and transition DRAFT -> IN_PROGRESS
      const assignRes = await putAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          body: { assigneeIds: [assignedAuditorA.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(assignRes.status).toBe(200);

      const startRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(startRes.status).toBe(200);

      // 1. Initial GET /audits/:id/controls: ISO27001-2022/A.5.1 and SOC2/CC5.3 are NOT_ASSESSED
      const initialControlsRes = await listAuditControlsRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls`, { jar: assignedAuditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(initialControlsRes.status).toBe(200);
      const initialControls = (await initialControlsRes.json()) as {
        frameworks: Array<{
          key: string;
          coverage: { assessed: number; total: number; percent: number };
          controls: Array<{
            id: string;
            controlStatusId: string;
            frameworkControlId: string;
            controlRef: string;
            derivedStatus: string;
            overrideStatus: string | null;
            effectiveStatus: string;
            mappedItems: Array<{ id: string; itemKey: string; result: string }>;
          }>;
        }>;
      };
      const isoInitial = initialControls.frameworks.find((fw) => fw.key === 'ISO27001-2022')!;
      const soc2Initial = initialControls.frameworks.find((fw) => fw.key === 'SOC2')!;
      const isoA51Initial = isoInitial.controls.find(
        (c) => c.controlRef === 'ISO27001-2022/A.5.1',
      )!;
      const soc2Cc53Initial = soc2Initial.controls.find((c) => c.controlRef === 'SOC2/CC5.3')!;
      expect(isoA51Initial.derivedStatus).toBe(ControlStatus.NOT_ASSESSED);
      expect(soc2Cc53Initial.derivedStatus).toBe(ControlStatus.NOT_ASSESSED);
      expect(isoInitial.coverage.percent).toBe(0);
      expect(soc2Initial.coverage.percent).toBe(0);

      // Unassigned AUDITOR in Org A gets 403 on GET /audits/:id/controls
      const unassignedViewRes = await listAuditControlsRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls`, { jar: unassignedAuditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unassignedViewRes.status).toBe(403);

      // Cross-tenant Owner B and Auditor B get 404 (NEVER 403; SPEC §11 #7 & NFR-2)
      for (const crossOrgJar of [ownerB.jar, auditorB.jar]) {
        const crossGet = await listAuditControlsRoute(
          buildRequest(`/api/v1/audits/${auditId}/controls`, { jar: crossOrgJar }),
          { params: Promise.resolve({ id: auditId }) },
        );
        expect(crossGet.status).toBe(404);

        const crossPatch = await patchAuditControlRoute(
          buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51Initial.id}`, {
            method: 'PATCH',
            jar: crossOrgJar,
            body: {
              overrideStatus: ControlStatus.MET,
              overrideJustification: 'Cross-org attempt',
            },
          }),
          { params: Promise.resolve({ id: auditId, controlStatusId: isoA51Initial.id }) },
        );
        expect(crossPatch.status).toBe(404);
      }

      // 2. PLAN 5.5 Verify: failing GOV-01 sets ISO27001-2022/A.5.1 and SOC2/CC5.3 to NOT_MET
      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: assignedAuditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(itemsRes.status).toBe(200);
      const auditItems = (
        (await itemsRes.json()) as {
          items: Array<{ id: string; itemKey: string; result: string }>;
        }
      ).items;
      const gov01 = auditItems.find((item) => item.itemKey === 'GOV-01')!;
      expect(gov01).toBeDefined();

      const failGov01Res = await patchAuditItemRoute(
        buildRequest(`/api/v1/audits/${auditId}/items/${gov01.id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: { result: ItemResult.FAIL },
        }),
        { params: Promise.resolve({ id: auditId, itemId: gov01.id }) },
      );
      expect(failGov01Res.status).toBe(200);

      const afterFailControlsRes = await listAuditControlsRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls`, { jar: assignedAuditorA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(afterFailControlsRes.status).toBe(200);
      const afterFailControls = (await afterFailControlsRes.json()) as typeof initialControls;
      const isoAfterFail = afterFailControls.frameworks.find((fw) => fw.key === 'ISO27001-2022')!;
      const soc2AfterFail = afterFailControls.frameworks.find((fw) => fw.key === 'SOC2')!;
      const isoA51AfterFail = isoAfterFail.controls.find(
        (c) => c.controlRef === 'ISO27001-2022/A.5.1',
      )!;
      const soc2Cc53AfterFail = soc2AfterFail.controls.find((c) => c.controlRef === 'SOC2/CC5.3')!;
      expect(isoA51AfterFail.derivedStatus).toBe(ControlStatus.NOT_MET);
      expect(isoA51AfterFail.effectiveStatus).toBe(ControlStatus.NOT_MET);
      expect(soc2Cc53AfterFail.derivedStatus).toBe(ControlStatus.NOT_MET);
      expect(soc2Cc53AfterFail.effectiveStatus).toBe(ControlStatus.NOT_MET);
      expect(isoAfterFail.coverage.assessed).toBeGreaterThanOrEqual(1);
      expect(soc2AfterFail.coverage.assessed).toBeGreaterThanOrEqual(1);

      // 3. PLAN 5.5 Verify: override without justification -> 422
      const missingJustRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: { overrideStatus: ControlStatus.PARTIALLY_MET },
        }),
        { params: Promise.resolve({ id: auditId, controlStatusId: isoA51AfterFail.id }) },
      );
      expect(missingJustRes.status).toBe(422);

      const blankJustRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            overrideStatus: ControlStatus.PARTIALLY_MET,
            overrideJustification: '   ',
          },
        }),
        { params: Promise.resolve({ id: auditId, controlStatusId: isoA51AfterFail.id }) },
      );
      expect(blankJustRes.status).toBe(422);

      // 4. Assigned AUDITOR cannot override a control status (Lead/Owner only -> 403)
      const auditorOverrideRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.id}`, {
          method: 'PATCH',
          jar: assignedAuditorA.jar,
          body: {
            overrideStatus: ControlStatus.PARTIALLY_MET,
            overrideJustification: 'Auditor attempted override',
          },
        }),
        { params: Promise.resolve({ id: auditId, controlStatusId: isoA51AfterFail.id }) },
      );
      expect(auditorOverrideRes.status).toBe(403);

      // 5. Lead Auditor overrides ISO27001-2022/A.5.1 with written justification (200), clears it, and re-applies
      const leadOverrideRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            overrideStatus: ControlStatus.PARTIALLY_MET,
            overrideJustification:
              'ISMS policy v4.0 signed by executive committee; employee attestation 88% complete.',
          },
        }),
        { params: Promise.resolve({ id: auditId, controlStatusId: isoA51AfterFail.id }) },
      );
      expect(leadOverrideRes.status).toBe(200);
      const leadOverrideJson = (await leadOverrideRes.json()) as {
        control: {
          derivedStatus: string;
          overrideStatus: string | null;
          overrideJustification: string | null;
          overriddenBy: { id: string; name: string } | null;
          effectiveStatus: string;
        };
      };
      expect(leadOverrideJson.control.derivedStatus).toBe(ControlStatus.NOT_MET);
      expect(leadOverrideJson.control.overrideStatus).toBe(ControlStatus.PARTIALLY_MET);
      expect(leadOverrideJson.control.effectiveStatus).toBe(ControlStatus.PARTIALLY_MET);
      expect(leadOverrideJson.control.overriddenBy?.id).toBe(leadA.userId);

      // Clear override -> reverts effectiveStatus to derivedStatus (NOT_MET)
      const clearOverrideRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: { overrideStatus: null },
        }),
        { params: Promise.resolve({ id: auditId, controlStatusId: isoA51AfterFail.id }) },
      );
      expect(clearOverrideRes.status).toBe(200);
      const clearedJson = (await clearOverrideRes.json()) as typeof leadOverrideJson;
      expect(clearedJson.control.overrideStatus).toBeNull();
      expect(clearedJson.control.effectiveStatus).toBe(ControlStatus.NOT_MET);

      // Re-apply override using frameworkControlId as well to verify both ID forms resolve cleanly
      const reapplyRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.frameworkControlId}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            overrideStatus: ControlStatus.PARTIALLY_MET,
            overrideJustification:
              'ISMS policy v4.0 signed by executive committee; employee attestation 88% complete.',
          },
        }),
        {
          params: Promise.resolve({
            id: auditId,
            controlStatusId: isoA51AfterFail.frameworkControlId,
          }),
        },
      );
      expect(reapplyRes.status).toBe(200);

      // Activity feed records control.overridden without leaking ipHash
      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(activityRes.status).toBe(200);
      const activityEntries = (
        (await activityRes.json()) as {
          entries: Array<{ action: string; meta: Record<string, unknown> }>;
        }
      ).entries;
      const overrideEvents = activityEntries.filter(
        (e) => e.action === ActivityAction.CONTROL_STATUS_OVERRIDDEN,
      );
      expect(overrideEvents.length).toBeGreaterThanOrEqual(2);
      expect(Object.hasOwn(overrideEvents[0]!.meta, 'ipHash')).toBe(false);

      // 6. Assess remaining items -> transition IN_PROGRESS -> IN_REVIEW -> publish report -> post-publish override returns 409
      for (const item of auditItems) {
        if (item.id === gov01.id) {
          continue;
        }
        const passRes = await patchAuditItemRoute(
          buildRequest(`/api/v1/audits/${auditId}/items/${item.id}`, {
            method: 'PATCH',
            jar: assignedAuditorA.jar,
            body: { result: ItemResult.PASS },
          }),
          { params: Promise.resolve({ id: auditId, itemId: item.id }) },
        );
        expect(passRes.status).toBe(200);
      }

      const toReviewRes = await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: assignedAuditorA.jar,
          body: { status: 'IN_REVIEW' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(toReviewRes.status).toBe(200);

      const publishRes = await publishAuditReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: leadA.jar,
          body: {},
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);
      const publishedReportId = ((await publishRes.json()) as { snapshot: { id: string } }).snapshot
        .id;

      const htmlRes = await getReportHtmlRoute(
        buildRequest(`/api/v1/reports/${publishedReportId}/html`, { jar: ownerA.jar }),
        { params: Promise.resolve({ id: publishedReportId }) },
      );
      expect(htmlRes.status).toBe(200);
      const reportHtml = await htmlRes.text();
      expect(reportHtml).toContain('ISO/IEC 27001:2022');
      expect(reportHtml).toContain(
        'ISMS policy v4.0 signed by executive committee; employee attestation 88% complete.',
      );

      // Overriding a control on a PUBLISHED audit is rejected with 409 CONFLICT
      const postPublishOverrideRes = await patchAuditControlRoute(
        buildRequest(`/api/v1/audits/${auditId}/controls/${isoA51AfterFail.id}`, {
          method: 'PATCH',
          jar: leadA.jar,
          body: {
            overrideStatus: ControlStatus.MET,
            overrideJustification: 'Post-publish edit attempt',
          },
        }),
        { params: Promise.resolve({ id: auditId, controlStatusId: isoA51AfterFail.id }) },
      );
      expect(postPublishOverrideRes.status).toBe(409);
    });
  },
);
