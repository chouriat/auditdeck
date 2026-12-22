import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  OrgMemberRoleSchema,
  SeCampaignType,
  TargetType,
  type OrgMemberRole,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as listAuditActivityRoute } from '../src/app/api/v1/audits/[id]/activity/route';
import { PUT as setAuditAssigneesRoute } from '../src/app/api/v1/audits/[id]/assignees/route';
import { GET as previewReportRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { POST as publishReportRoute } from '../src/app/api/v1/audits/[id]/report/publish/route';
import {
  GET as listSeCampaignsRoute,
  POST as createSeCampaignRoute,
} from '../src/app/api/v1/audits/[id]/se-campaigns/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../src/app/api/v1/audits/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteOrgMemberRoute } from '../src/app/api/v1/org/members/route';
import {
  DELETE as deleteSeCampaignRoute,
  PATCH as updateSeCampaignRoute,
} from '../src/app/api/v1/se-campaigns/[id]/route';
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
    readonly origin?: string | null;
    readonly ip?: string;
  },
): Request {
  const method = options?.method ?? 'GET';
  const headers = new Headers();
  if (options?.body !== undefined) {
    headers.set('content-type', 'application/json');
  }
  const cookieHeader = options?.jar?.toHeader();
  if (cookieHeader) {
    headers.set('cookie', cookieHeader);
  }
  const origin = options?.origin === undefined ? BASE_ORIGIN : options.origin;
  if (origin !== null && method !== 'GET' && method !== 'HEAD') {
    headers.set('origin', origin);
  }
  headers.set('x-forwarded-for', options?.ip ?? '203.0.113.95');

  return new Request(`${BASE_ORIGIN}${path}`, {
    method,
    headers,
    ...(options?.body !== undefined ? { body: JSON.stringify(options.body) } : {}),
  });
}

function extractInviteTokenFromEmails(
  emails: readonly TransactionalEmail[],
  recipientEmail: string,
): string {
  const match = [...emails].reverse().find((item) => item.to === recipientEmail.toLowerCase());
  if (!match) {
    throw new Error(`Expected invitation email to ${recipientEmail}`);
  }
  const tokenMatch = /[?&]token=([^&\s"]+)/.exec(match.text);
  if (!tokenMatch || !tokenMatch[1]) {
    throw new Error(`Could not extract token from email body: ${match.text}`);
  }
  return decodeURIComponent(tokenMatch[1]);
}

describe.skipIf(!canRun)('Social engineering campaigns integration (FR-99 / PLAN 5.9)', () => {
  const sentEmails: TransactionalEmail[] = [];
  const memoryEmailSender: EmailSender = {
    async send(msg) {
      sentEmails.push(msg);
    },
  };

  let nextIpOctet = 85;
  function nextTestIp(): string {
    const octet = nextIpOctet;
    nextIpOctet = nextIpOctet >= 240 ? 85 : nextIpOctet + 1;
    return `203.0.113.${octet}`;
  }

  beforeAll(() => {
    process.env.APP_NAME ??= 'AuditDeck';
    process.env.APP_URL = BASE_ORIGIN;
    process.env.BETTER_AUTH_URL = BASE_ORIGIN;
    process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
    process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
    process.env.S3_REGION ??= 'us-east-1';
    process.env.S3_BUCKET ??= 'evidence';
    process.env.S3_ACCESS_KEY_ID ??= 'int_t59_s3_access';
    process.env.S3_SECRET_ACCESS_KEY ??= 'int_t59_s3_secret_value';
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
    setEmailSenderForTesting(null);
    resetAuthRateLimitersForTesting();
    resetAuthForTesting();
    await disconnectDatabase();
  });

  async function createOwnerWithMfa(tag: string) {
    const suffix = randomUUID().slice(0, 8);
    const email = `owner-t59-${tag}-${suffix}@example.test`;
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
    const email = `member-t59-${options.role.toLowerCase()}-${suffix}@example.test`;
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
    const inviteToken = extractInviteTokenFromEmails(sentEmails, email);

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

    if (options.role === 'LEAD_AUDITOR' || options.role === 'AUDITOR' || options.role === 'OWNER') {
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
    }

    const meRes = await getMe(buildRequest('/api/v1/me', { jar, ip: nextTestIp() }));
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as { user: { id: string; email: string } };
    return { jar, userId: meJson.user.id, email };
  }

  async function resolveSystemTemplateVersionId(jar: TestCookieJar, templateKey: string) {
    const listRes = await listTemplatesRoute(
      buildRequest('/api/v1/templates', { jar, ip: nextTestIp() }),
    );
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      templates: Array<{ id: string; key: string }>;
    };
    const tpl = listJson.templates.find((item) => item.key === templateKey)!;
    const detailRes = await getTemplateRoute(
      buildRequest(`/api/v1/templates/${tpl.id}`, { jar, ip: nextTestIp() }),
      { params: Promise.resolve({ id: tpl.id }) },
    );
    expect(detailRes.status).toBe(200);
    const detailJson = (await detailRes.json()) as {
      activeVersion: { id: string };
    };
    return detailJson.activeVersion.id;
  }

  it('blocks metrics entry until approval, rejects clicked > delivered and individual names (422), blocks publish while unapproved, and renders rates without names in report', async () => {
    const ownerA = await createOwnerWithMfa('se-a');
    const assignedAuditor = await inviteAndSignUpMember({
      ownerJar: ownerA.jar,
      role: 'AUDITOR',
      name: 'Assigned SE Operator',
    });
    const unassignedAuditor = await inviteAndSignUpMember({
      ownerJar: ownerA.jar,
      role: 'AUDITOR',
      name: 'Unassigned Auditor',
    });
    const ownerB = await createOwnerWithMfa('se-b');

    const targetRes = await createTargetRoute(
      buildRequest('/api/v1/targets', {
        method: 'POST',
        jar: ownerA.jar,
        ip: nextTestIp(),
        body: {
          auditeeId: ownerA.me.selfAuditeeId,
          name: 'Corporate Workforce',
          type: TargetType.ORGANIZATION,
          environment: 'production',
        },
      }),
    );
    expect(targetRes.status).toBe(201);
    const targetId = ((await targetRes.json()) as { target: { id: string } }).target.id;

    const seVersionId = await resolveSystemTemplateVersionId(ownerA.jar, 'social-engineering');

    const createAuditRes = await createAuditRoute(
      buildRequest('/api/v1/audits', {
        method: 'POST',
        jar: ownerA.jar,
        ip: nextTestIp(),
        body: {
          title: 'Q4 Workforce Phishing Campaign Assessment',
          auditeeId: ownerA.me.selfAuditeeId,
          targetIds: [targetId],
          party: AuditParty.INTERNAL,
          objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
          partyDetails: {
            purpose: 'ROUTINE_CONTROL_CHECK',
            independenceNote: 'Independent red team.',
          },
          objectiveDetails: {
            PENETRATION_SOCIAL_ENGINEERING: {
              testApproach: 'BLACK_BOX',
              rulesOfEngagement: {
                allowedTechniques: ['Simulated phishing'],
                forbiddenTechniques: ['Personal email targeting'],
                emergencyStopContact: 'soc@example.test',
                dataHandling: 'Aggregate counts only.',
              },
            },
          },
          templateVersionIds: [seVersionId],
          scope: {
            inScope: ['All full-time corporate employees'],
            outOfScope: [],
            windowStart: '2026-12-12',
            windowEnd: '2026-12-20',
          },
          authorization: {
            name: 'Dana Director',
            role: 'VP Security',
            date: '2026-12-10',
          },
          toolsUsed: [],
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

    // Sign RoE evidence & move audit to IN_PROGRESS -> IN_REVIEW, completing all checklist items
    const roeEvidence = await getRepositories().evidence.create(
      ownerA.me.organization.id,
      auditId,
      {
        storageKey: `orgs/${ownerA.me.organization.id}/audits/${auditId}/evidence/roe.png`,
        fileName: 'roe.png',
        contentType: 'image/png',
        size: 512,
        sha256: 'a'.repeat(64),
        internalOnly: false,
        uploadedById: ownerA.me.user.id,
      },
    );
    await getRepositories().audits.update(ownerA.me.organization.id, auditId, {
      objectiveDetails: {
        PENETRATION_SOCIAL_ENGINEERING: {
          testApproach: 'BLACK_BOX',
          rulesOfEngagement: {
            allowedTechniques: ['Simulated phishing'],
            forbiddenTechniques: ['Personal email targeting'],
            emergencyStopContact: 'soc@example.test',
            dataHandling: 'Aggregate counts only.',
            signedBy: 'Dana Director',
            signedDate: '2026-12-10',
            documentEvidenceId: roeEvidence.id,
          },
        },
      },
    });
    await transitionAuditRoute(
      buildRequest(`/api/v1/audits/${auditId}/transition`, {
        method: 'POST',
        jar: ownerA.jar,
        ip: nextTestIp(),
        body: { status: 'IN_PROGRESS' },
      }),
      { params: Promise.resolve({ id: auditId }) },
    );

    const items = await getRepositories().items.listByAudit(ownerA.me.organization.id, auditId);
    for (const item of items) {
      await getRepositories().items.updateResult(ownerA.me.organization.id, item.id, {
        auditId,
        result: 'PASS',
        testedById: ownerA.me.user.id,
        testedAt: new Date(),
      });
    }

    // 1. RBAC & tenant isolation: unassigned auditor -> 403, cross-org -> 404
    const unassignedRes = await createSeCampaignRoute(
      buildRequest(`/api/v1/audits/${auditId}/se-campaigns`, {
        method: 'POST',
        jar: unassignedAuditor.jar,
        ip: nextTestIp(),
        body: { type: SeCampaignType.PHISHING, populationSize: 100 },
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(unassignedRes.status).toBe(403);

    const crossOrgListRes = await listSeCampaignsRoute(
      buildRequest(`/api/v1/audits/${auditId}/se-campaigns`, {
        jar: ownerB.jar,
        ip: nextTestIp(),
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(crossOrgListRes.status).toBe(404);

    // 2. Reject individual recipient names/emails (422) and POST with metrics without approval (422)
    const withRecipientsRes = await createSeCampaignRoute(
      buildRequest(`/api/v1/audits/${auditId}/se-campaigns`, {
        method: 'POST',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          type: SeCampaignType.PHISHING,
          populationSize: 200,
          recipients: ['victim.person@example.test'],
        },
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(withRecipientsRes.status).toBe(422);

    const postMetricsWithoutApprovalRes = await createSeCampaignRoute(
      buildRequest(`/api/v1/audits/${auditId}/se-campaigns`, {
        method: 'POST',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          type: SeCampaignType.PHISHING,
          populationSize: 200,
          metrics: {
            sent: 200,
            delivered: 160,
            opened: 80,
            clicked: 40,
            submitted: 8,
            reported: 64,
          },
        },
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(postMetricsWithoutApprovalRes.status).toBe(422);

    // 3. Create unapproved campaign -> PATCH metrics blocked until approval (422)
    const createUnapprovedRes = await createSeCampaignRoute(
      buildRequest(`/api/v1/audits/${auditId}/se-campaigns`, {
        method: 'POST',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          type: SeCampaignType.PHISHING,
          populationSize: 200,
          startAt: '2026-12-11',
          endAt: '2026-12-15',
          notes: 'Quarterly SSO awareness cohort.',
        },
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(createUnapprovedRes.status).toBe(201);
    const campaignId = ((await createUnapprovedRes.json()) as { campaign: { id: string } }).campaign
      .id;

    const patchMetricsBlockedRes = await updateSeCampaignRoute(
      buildRequest(`/api/v1/se-campaigns/${campaignId}`, {
        method: 'PATCH',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          metrics: {
            sent: 200,
            delivered: 160,
            opened: 80,
            clicked: 40,
            submitted: 8,
            reported: 64,
          },
        },
      }),
      { params: Promise.resolve({ id: campaignId }) },
    );
    expect(patchMetricsBlockedRes.status).toBe(422);

    // Move to IN_REVIEW -> publish is blocked by social_engineering_approved gate (422)
    await transitionAuditRoute(
      buildRequest(`/api/v1/audits/${auditId}/transition`, {
        method: 'POST',
        jar: ownerA.jar,
        ip: nextTestIp(),
        body: { status: 'IN_REVIEW' },
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    const blockedPublishRes = await publishReportRoute(
      buildRequest(`/api/v1/audits/${auditId}/report/publish`, {
        method: 'POST',
        jar: ownerA.jar,
        ip: nextTestIp(),
        body: {},
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(blockedPublishRes.status).toBe(422);

    // 4. Record written campaign approval with signed evidence -> invalid metrics (clicked > delivered) -> 422
    const seApprovalEvidence = await getRepositories().evidence.create(
      ownerA.me.organization.id,
      auditId,
      {
        storageKey: `orgs/${ownerA.me.organization.id}/audits/${auditId}/evidence/se-approval.png`,
        fileName: 'se-approval.png',
        contentType: 'image/png',
        size: 640,
        sha256: 'e'.repeat(64),
        internalOnly: false,
        uploadedById: ownerA.me.user.id,
      },
    );

    const approveRes = await updateSeCampaignRoute(
      buildRequest(`/api/v1/se-campaigns/${campaignId}`, {
        method: 'PATCH',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          approval: {
            name: 'Dana Director',
            role: 'VP Security',
            date: '2026-12-10',
            evidenceId: seApprovalEvidence.id,
          },
        },
      }),
      { params: Promise.resolve({ id: campaignId }) },
    );
    expect(approveRes.status).toBe(200);

    const clickedExceedsDeliveredRes = await updateSeCampaignRoute(
      buildRequest(`/api/v1/se-campaigns/${campaignId}`, {
        method: 'PATCH',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          metrics: {
            sent: 200,
            delivered: 160,
            opened: 80,
            clicked: 175,
            submitted: 8,
            reported: 64,
          },
        },
      }),
      { params: Promise.resolve({ id: campaignId }) },
    );
    expect(clickedExceedsDeliveredRes.status).toBe(422);

    // 5. Record valid aggregate metrics -> rates calculated & report shows rates and no names
    const validMetricsRes = await updateSeCampaignRoute(
      buildRequest(`/api/v1/se-campaigns/${campaignId}`, {
        method: 'PATCH',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: {
          metrics: {
            sent: 200,
            delivered: 160,
            opened: 80,
            clicked: 40,
            submitted: 8,
            reported: 64,
            minutesToFirstReport: 4,
          },
        },
      }),
      { params: Promise.resolve({ id: campaignId }) },
    );
    expect(validMetricsRes.status).toBe(200);
    const validMetricsJson = (await validMetricsRes.json()) as {
      campaign: {
        rates: {
          deliveryRate: number;
          openRate: number;
          clickRate: number;
          submitRate: number;
          reportRate: number;
        };
      };
    };
    expect(validMetricsJson.campaign.rates).toEqual({
      deliveryRate: 80,
      openRate: 50,
      clickRate: 25,
      submitRate: 5,
      reportRate: 40,
    });

    // Clearing approval after metrics exist -> 422
    const clearApprovalAfterMetricsRes = await updateSeCampaignRoute(
      buildRequest(`/api/v1/se-campaigns/${campaignId}`, {
        method: 'PATCH',
        jar: assignedAuditor.jar,
        ip: nextTestIp(),
        body: { approval: null },
      }),
      { params: Promise.resolve({ id: campaignId }) },
    );
    expect(clearApprovalAfterMetricsRes.status).toBe(422);

    const previewRes = await previewReportRoute(
      buildRequest(`/api/v1/audits/${auditId}/report/preview`, {
        jar: ownerA.jar,
        ip: nextTestIp(),
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(previewRes.status).toBe(200);
    const previewJson = (await previewRes.json()) as { markdown: string };
    expect(previewJson.markdown).toContain('Social Engineering Campaign Results (Aggregate Only)');
    expect(previewJson.markdown).toContain('80.0%');
    expect(previewJson.markdown).toContain('50.0%');
    expect(previewJson.markdown).toContain('25.0%');
    expect(previewJson.markdown).toContain('5.0%');
    expect(previewJson.markdown).toContain('40.0%');
    expect(previewJson.markdown).not.toContain('victim.person@example.test');

    // Second temporary campaign delete check + cross-org 404
    const crossOrgDeleteRes = await deleteSeCampaignRoute(
      buildRequest(`/api/v1/se-campaigns/${campaignId}`, {
        method: 'DELETE',
        jar: ownerB.jar,
        ip: nextTestIp(),
      }),
      { params: Promise.resolve({ id: campaignId }) },
    );
    expect(crossOrgDeleteRes.status).toBe(404);

    const activityRes = await listAuditActivityRoute(
      buildRequest(`/api/v1/audits/${auditId}/activity`, {
        jar: ownerA.jar,
        ip: nextTestIp(),
      }),
      { params: Promise.resolve({ id: auditId }) },
    );
    expect(activityRes.status).toBe(200);
    const activityJson = (await activityRes.json()) as {
      entries: Array<{ action: string }>;
    };
    expect(activityJson.entries.some((e) => e.action === ActivityAction.SE_CAMPAIGN_CREATED)).toBe(
      true,
    );
    expect(activityJson.entries.some((e) => e.action === ActivityAction.SE_CAMPAIGN_UPDATED)).toBe(
      true,
    );
  });
});
