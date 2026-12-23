import { createHash, randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  OrgMemberRoleSchema,
  TargetType,
  type OrgMemberRole,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as setAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { PATCH as updateAuditItemRoute } from '../src/app/api/v1/audits/[id]/items/[itemId]/route';
import { GET as listAuditItemsRoute } from '../src/app/api/v1/audits/[id]/items/route';
import { GET as previewReportRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { POST as publishReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import { PATCH as updateAuditRoute } from '../src/app/api/v1/audits/[id]/route';
import {
  GET as listTimelineRoute,
  POST as createTimelineRoute,
} from '../src/app/api/v1/audits/[id]/timeline/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { POST as confirmEvidenceRoute } from '../src/app/api/v1/evidence/confirm/route';
import { POST as presignEvidenceRoute } from '../src/app/api/v1/evidence/presign/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteOrgMemberRoute } from '../src/app/api/v1/org/members/route';
import { POST as createTargetRoute } from '../src/app/api/v1/targets/route';
import { GET as getTemplateRoute } from '../src/app/api/v1/templates/[id]/route';
import { GET as listTemplatesRoute } from '../src/app/api/v1/templates/route';
import {
  DELETE as deleteTimelineRoute,
  PATCH as updateTimelineRoute,
} from '../src/app/api/v1/timeline/[id]/route';
import { extractTotpSecret } from '../src/lib/auth-client';
import { resetAuthForTesting } from '../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../src/server/email';
import { resetAuthRateLimitersForTesting } from '../src/server/rate-limit';
import { waitForAllInFlightReportPdfJobsForTesting } from '../src/server/services/reports';
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const BASE_ORIGIN = 'http://127.0.0.1:3000';
const TEST_S3_BUCKET = 'evidence';
const TEST_S3_ACCESS_KEY = 'int_t511_s3_access';
const TEST_S3_SECRET_KEY = 'int_t511_s3_secret_value';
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
    'X-Forwarded-For': options?.ip ?? '198.51.100.230',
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
  'Task 5.11 Event-driven trigger, deadline status, root cause gate & timeline integration (FR-101 / PLAN 5.11)',
  () => {
    const sentEmails: TransactionalEmail[] = [];
    const memoryEmailSender: EmailSender = {
      async send(message) {
        sentEmails.push(message);
      },
    };

    let s3Server: RunningS3TestServer | null = null;
    let nextIpOctet = 75;
    function nextTestIp(): string {
      const octet = nextIpOctet;
      nextIpOctet = nextIpOctet >= 240 ? 75 : nextIpOctet + 1;
      return `203.0.113.${octet}`;
    }

    beforeAll(async () => {
      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 'e'.repeat(48);
      process.env.S3_REGION = 'us-east-1';
      process.env.S3_BUCKET = TEST_S3_BUCKET;
      process.env.S3_ACCESS_KEY_ID = TEST_S3_ACCESS_KEY;
      process.env.S3_SECRET_ACCESS_KEY = TEST_S3_SECRET_KEY;
      process.env.S3_FORCE_PATH_STYLE = 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      s3Server = await startS3TestServer({
        port: 0,
        host: '127.0.0.1',
        bucket: TEST_S3_BUCKET,
        region: 'us-east-1',
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        reuseExternalIfListening: false,
      });
      process.env.S3_ENDPOINT = s3Server.endpoint;
      setEvidenceStorageConfigForTesting({
        endpoint: s3Server.endpoint,
        region: 'us-east-1',
        bucket: TEST_S3_BUCKET,
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        forcePathStyle: true,
      });

      resetAuthForTesting();
      setEmailSenderForTesting(memoryEmailSender);
    });

    beforeEach(() => {
      sentEmails.length = 0;
      resetAuthRateLimitersForTesting();
    });

    afterAll(async () => {
      await waitForAllInFlightReportPdfJobsForTesting();
      setEvidenceStorageConfigForTesting(null);
      if (s3Server) {
        await s3Server.close();
        s3Server = null;
      }
      setEmailSenderForTesting(null);
      resetAuthRateLimitersForTesting();
      resetAuthForTesting();
      await disconnectDatabase();
    });

    async function createOwnerWithMfa(tag: string) {
      const suffix = randomUUID().slice(0, 8);
      const email = `owner-t511-${tag}-${suffix}@example.test`;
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
            organizationName: `Org ${tag} ${suffix}`,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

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
      const secret = extractTotpSecret(((await enableRes.json()) as { totpURI: string }).totpURI)!;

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

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as {
        user: { id: string; email: string };
        organization: { id: string; name: string };
      };
      const selfAuditee = (await getRepositories().targets.getSelfAuditee(meJson.organization.id))!;

      return { jar, email, password, me: { ...meJson, selfAuditeeId: selfAuditee.id } };
    }

    async function inviteAndSignUpMember(options: {
      readonly ownerJar: TestCookieJar;
      readonly role: OrgMemberRole;
      readonly name: string;
    }) {
      OrgMemberRoleSchema.parse(options.role);
      const suffix = randomUUID().slice(0, 8);
      const email = `member-t511-${options.role.toLowerCase()}-${suffix}@example.test`;
      const password = `MemberPass!${suffix}#2026`;

      const inviteRes = await inviteOrgMemberRoute(
        buildRequest('/api/v1/org/members', {
          method: 'POST',
          jar: options.ownerJar,
          ip: nextTestIp(),
          body: { email, role: options.role },
        }),
      );
      expect(inviteRes.status).toBe(201);

      const inviteEmail = [...sentEmails].reverse().find((m) => m.to === email)!;
      const inviteToken = extractInviteTokenFromEmail(inviteEmail.text);

      const jar = new TestCookieJar();
      const signUpRes = await authPost(
        buildRequest('/api/auth/sign-up/email', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            name: options.name,
            email,
            password,
            inviteToken,
          },
        }),
      );
      expect(signUpRes.status).toBe(200);
      jar.ingest(signUpRes);

      if (options.role === 'LEAD_AUDITOR' || options.role === 'AUDITOR') {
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
        const secret = extractTotpSecret(
          ((await enableRes.json()) as { totpURI: string }).totpURI,
        )!;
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

      const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
      expect(meRes.status).toBe(200);
      const meJson = (await meRes.json()) as { user: { id: string } };
      return { jar, userId: meJson.user.id, email };
    }

    async function uploadAuditEvidence(
      jar: TestCookieJar,
      auditId: string,
      fileName: string,
      content: string,
    ): Promise<string> {
      const bytes = Buffer.from(content, 'utf8');
      const sha256 = createHash('sha256').update(bytes).digest('hex');

      const presignRes = await presignEvidenceRoute(
        buildRequest('/api/v1/evidence/presign', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            auditId,
            fileName,
            contentType: 'text/plain',
            size: bytes.byteLength,
            sha256,
            internalOnly: false,
          },
        }),
      );
      expect(presignRes.status).toBe(200);
      const presigned = (await presignRes.json()) as {
        uploadUrl: string;
        uploadMethod: string;
        uploadHeaders: Record<string, string>;
        uploadToken: string;
      };

      const putRes = await fetch(presigned.uploadUrl, {
        method: presigned.uploadMethod,
        headers: presigned.uploadHeaders,
        body: bytes,
      });
      expect(putRes.ok).toBe(true);

      const confirmRes = await confirmEvidenceRoute(
        buildRequest('/api/v1/evidence/confirm', {
          method: 'POST',
          jar,
          ip: nextTestIp(),
          body: {
            uploadToken: presigned.uploadToken,
            internalOnly: false,
          },
        }),
      );
      expect(confirmRes.status).toBe(201);
      return ((await confirmRes.json()) as { evidence: { id: string } }).evidence.id;
    }

    it('blocks publishing SECURITY_INCIDENT audit without rootCause (422), orders timeline entries with evidence chronologically, and publishes once rootCause is recorded', async () => {
      const ownerA = await createOwnerWithMfa('ev-a');
      const ownerB = await createOwnerWithMfa('ev-b');
      const assignedAuditor = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'AUDITOR',
        name: 'Assigned Auditor Sam',
      });
      const unassignedAuditor = await inviteAndSignUpMember({
        ownerJar: ownerA.jar,
        role: 'AUDITOR',
        name: 'Unassigned Auditor Uma',
      });

      const targetRes = await createTargetRoute(
        buildRequest('/api/v1/targets', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            auditeeId: ownerA.me.selfAuditeeId,
            name: 'Production Auth Service',
            type: TargetType.WEB_API,
            identifiers: {
              apiBaseUrls: ['https://api.sentinel.example/v1'],
              domains: ['api.sentinel.example'],
            },
            environment: 'production',
          },
        }),
      );
      expect(targetRes.status).toBe(201);
      const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

      const tplListRes = await listTemplatesRoute(
        buildRequest('/api/v1/templates', { jar: ownerA.jar, ip: nextTestIp() }),
      );
      const templates = (
        (await tplListRes.json()) as { templates: Array<{ id: string; key: string }> }
      ).templates;
      const eventTpl = templates.find((t) => t.key === 'event-driven-review') ?? templates[0]!;
      const tplDetailRes = await getTemplateRoute(
        buildRequest(`/api/v1/templates/${eventTpl.id}`, { jar: ownerA.jar, ip: nextTestIp() }),
        { params: Promise.resolve({ id: eventTpl.id }) },
      );
      const templateVersionId = ((await tplDetailRes.json()) as { activeVersion: { id: string } })
        .activeVersion.id;

      // Create overdue SECURITY_INCIDENT event-driven audit (deadline 2026-01-20 is in the past relative to 2026-12-17)
      const createAuditRes = await createAuditRoute(
        buildRequest('/api/v1/audits', {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            title: 'Post-Incident Security Review INC-2026-091',
            auditeeId: ownerA.me.selfAuditeeId,
            targetIds: [targetId],
            party: AuditParty.INTERNAL,
            objectives: [AuditObjective.EVENT_DRIVEN],
            partyDetails: {
              purpose: 'ROUTINE_CONTROL_CHECK',
              independenceNote: 'Independent incident review team.',
            },
            objectiveDetails: {
              EVENT_DRIVEN: {
                trigger: 'SECURITY_INCIDENT',
                triggerDate: '2026-01-05',
                deadline: '2026-01-20',
                triggerReference: 'INC-2026-091',
              },
            },
            templateVersionIds: [templateVersionId],
            scope: {
              inScope: ['https://api.sentinel.example/v1'],
              outOfScope: [],
            },
            authorization: {
              name: 'Nora CISO',
              role: 'CISO',
              date: '2026-01-06',
            },
          },
        }),
      );
      expect(createAuditRes.status).toBe(201);
      const auditId = ((await createAuditRes.json()) as { audit: { id: string } }).audit.id;

      await setAuditAssigneesRoute(
        buildRequest(`/api/v1/audits/${auditId}/assignees`, {
          method: 'PUT',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: { assigneeIds: [assignedAuditor.userId] },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );

      // Unassigned auditor -> 403 on timeline; cross-org -> 404
      const unassignedTimelineRes = await listTimelineRoute(
        buildRequest(`/api/v1/audits/${auditId}/timeline`, {
          jar: unassignedAuditor.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(unassignedTimelineRes.status).toBe(403);

      const crossOrgTimelineRes = await listTimelineRoute(
        buildRequest(`/api/v1/audits/${auditId}/timeline`, {
          jar: ownerB.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(crossOrgTimelineRes.status).toBe(404);

      // Upload evidence and record 2 timeline entries out of order; verify chronological ordering
      const evidenceId = await uploadAuditEvidence(
        assignedAuditor.jar,
        auditId,
        'siem-alert-inc-091.txt',
        '2026-01-05T03:12:00Z anomalous OAuth token exchange burst',
      );

      const secondEntryRes = await createTimelineRoute(
        buildRequest(`/api/v1/audits/${auditId}/timeline`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            at: '2026-01-05T04:00:00.000Z',
            description: 'On-call engineer revoked compromised CI deploy token',
            source: 'PagerDuty / IAM',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(secondEntryRes.status).toBe(201);
      const secondEntryId = ((await secondEntryRes.json()) as { entry: { id: string } }).entry.id;

      const firstEntryRes = await createTimelineRoute(
        buildRequest(`/api/v1/audits/${auditId}/timeline`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            at: '2026-01-05T03:12:00.000Z',
            description: 'SIEM high-severity alert fired on anomalous token exchange',
            source: 'SIEM',
            evidenceIds: [evidenceId],
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(firstEntryRes.status).toBe(201);
      const firstEntryJson = (await firstEntryRes.json()) as {
        entries: Array<{ id: string; at: string; evidence: Array<{ fileName: string }> }>;
      };
      expect(firstEntryJson.entries).toHaveLength(2);
      expect(firstEntryJson.entries[0]?.at).toBe('2026-01-05T03:12:00.000Z');
      expect(firstEntryJson.entries[0]?.evidence[0]?.fileName).toBe('siem-alert-inc-091.txt');
      expect(firstEntryJson.entries[1]?.id).toBe(secondEntryId);

      // Update second timeline entry + temporary third entry delete test
      const patchEntryRes = await updateTimelineRoute(
        buildRequest(`/api/v1/timeline/${secondEntryId}`, {
          method: 'PATCH',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            source: 'PagerDuty Incident Bridge',
          },
        }),
        { params: Promise.resolve({ id: secondEntryId }) },
      );
      expect(patchEntryRes.status).toBe(200);

      const tempEntryRes = await createTimelineRoute(
        buildRequest(`/api/v1/audits/${auditId}/timeline`, {
          method: 'POST',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
          body: {
            at: '2026-01-05T05:00:00.000Z',
            description: 'Temporary duplicate log note',
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(tempEntryRes.status).toBe(201);
      const tempEntryId = ((await tempEntryRes.json()) as { entry: { id: string } }).entry.id;

      const deleteTempRes = await deleteTimelineRoute(
        buildRequest(`/api/v1/timeline/${tempEntryId}`, {
          method: 'DELETE',
          jar: assignedAuditor.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: tempEntryId }) },
      );
      expect(deleteTempRes.status).toBe(200);

      // Move audit DRAFT -> IN_PROGRESS -> mark all checklist items PASS -> IN_REVIEW
      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: { status: 'IN_PROGRESS' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );

      const itemsRes = await listAuditItemsRoute(
        buildRequest(`/api/v1/audits/${auditId}/items`, { jar: ownerA.jar, ip: nextTestIp() }),
        { params: Promise.resolve({ id: auditId }) },
      );
      const items = ((await itemsRes.json()) as { items: Array<{ id: string }> }).items;
      for (const item of items) {
        await updateAuditItemRoute(
          buildRequest(`/api/v1/audits/${auditId}/items/${item.id}`, {
            method: 'PATCH',
            jar: ownerA.jar,
            ip: nextTestIp(),
            body: { result: 'PASS' },
          }),
          { params: Promise.resolve({ id: auditId, itemId: item.id }) },
        );
      }

      await transitionAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}/transition`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: { status: 'IN_REVIEW' },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );

      // PLAN 5.11 Verify #1: incident audit cannot publish without root cause (422)
      const blockedPublishRes = await publishReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(blockedPublishRes.status).toBe(422);
      expect(JSON.stringify(await blockedPublishRes.json())).toContain(
        'Root cause must be recorded before publishing SECURITY_INCIDENT audits',
      );

      // Record rootCause and lessonsLearned via PATCH /api/v1/audits/:id
      const recordRootCauseRes = await updateAuditRoute(
        buildRequest(`/api/v1/audits/${auditId}`, {
          method: 'PATCH',
          jar: ownerA.jar,
          ip: nextTestIp(),
          body: {
            objectiveDetails: {
              EVENT_DRIVEN: {
                rootCause:
                  'Long-lived CI deploy token lacked IP allowlist and was exposed in build debug output.',
                lessonsLearned:
                  'Migrate all CI pipelines to short-lived OIDC workload identity federation.',
              },
            },
          },
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(recordRootCauseRes.status).toBe(200);

      // Preview report verifies Event Trigger Summary (Overdue), Timeline, and Root Cause & Lessons Learned
      const previewRes = await previewReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/preview`, {
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(previewRes.status).toBe(200);
      const previewMarkdown = ((await previewRes.json()) as { markdown: string }).markdown;
      expect(previewMarkdown).toContain('Event Trigger Summary');
      expect(previewMarkdown).toContain('**Overdue**');
      expect(previewMarkdown).not.toContain('OVERDUE');
      expect(previewMarkdown).toContain('Event & Incident Timeline');
      expect(previewMarkdown).toContain(
        'SIEM high-severity alert fired on anomalous token exchange',
      );
      expect(previewMarkdown).toContain('Root Cause & Lessons Learned');
      expect(previewMarkdown).toContain('Migrate all CI pipelines to short-lived OIDC');

      // Publish now succeeds!
      const publishRes = await publishReportRoute(
        buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
          method: 'POST',
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      expect(publishRes.status).toBe(200);

      const activityRes = await listAuditActivityRoute(
        buildRequest(`/api/v1/audits/${auditId}/activity`, {
          jar: ownerA.jar,
          ip: nextTestIp(),
        }),
        { params: Promise.resolve({ id: auditId }) },
      );
      const activityActions = (
        (await activityRes.json()) as { entries: Array<{ action: string }> }
      ).entries.map((e) => e.action);
      expect(activityActions).toContain(ActivityAction.TIMELINE_ENTRY_CREATED);
      expect(activityActions).toContain(ActivityAction.TIMELINE_ENTRY_UPDATED);
      expect(activityActions).toContain(ActivityAction.TIMELINE_ENTRY_DELETED);
    });
  },
);
