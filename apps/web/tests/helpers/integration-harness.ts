/**
 * Shared set-up for the Milestone 8 integration suites: signed-in owners with MFA, invited
 * members, a WEBSITE audit from the system template, and an in-memory S3 server for evidence.
 */
import { createHash, randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { expect } from 'vitest';

import { AuditObjective, AuditParty, TargetType } from '@auditdeck/core';
import { getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../../e2e/helpers/s3-test-server';
import { POST as authPost } from '../../src/app/api/auth/[...all]/route';
import { POST as createAuditeeRoute } from '../../src/app/api/v1/auditees/route';
import { GET as listAuditItemsRoute } from '../../src/app/api/v1/audits/[id]/items/route';
import { PATCH as updateAuditRoute } from '../../src/app/api/v1/audits/[id]/route';
import { POST as transitionAuditRoute } from '../../src/app/api/v1/audits/[id]/transition/route';
import { POST as createAuditRoute } from '../../src/app/api/v1/audits/route';
import { GET as getMe } from '../../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../../src/app/api/v1/org/members/route';
import { POST as createTargetRoute } from '../../src/app/api/v1/targets/route';
import { GET as listTemplatesRoute } from '../../src/app/api/v1/templates/route';
import { extractTotpSecret } from '../../src/lib/auth-client';
import { resetAuthForTesting } from '../../src/server/auth';
import {
  setEmailSenderForTesting,
  type EmailSender,
  type TransactionalEmail,
} from '../../src/server/email';
import { setEvidenceStorageConfigForTesting } from '../../src/server/storage/s3';

export const BASE_ORIGIN = 'http://127.0.0.1:3000';
export const canRunIntegration = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

export class TestCookieJar {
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
      const expired = value.length === 0 || segments.some((seg) => /^max-age=(0|-)/i.test(seg));
      if (expired) {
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

let nextIpOctet = 20;
export function nextTestIp(): string {
  const octet = nextIpOctet;
  nextIpOctet = nextIpOctet >= 240 ? 20 : nextIpOctet + 1;
  return `198.51.100.${octet}`;
}

export function buildRequest(
  path: string,
  options?: {
    readonly method?: string;
    readonly body?: unknown;
    readonly rawBody?: string;
    readonly jar?: TestCookieJar;
  },
): Request {
  const headers = new Headers({ Origin: BASE_ORIGIN, 'X-Forwarded-For': nextTestIp() });
  const cookie = options?.jar?.toHeader();
  if (cookie) {
    headers.set('Cookie', cookie);
  }
  let body: string | undefined;
  if (options?.rawBody !== undefined) {
    body = options.rawBody;
  } else if (options?.body !== undefined) {
    body = JSON.stringify(options.body);
  }
  if (body !== undefined) {
    headers.set('Content-Type', 'application/json');
  }
  return new Request(`${BASE_ORIGIN}${path}`, {
    method: options?.method ?? 'GET',
    headers,
    ...(body !== undefined ? { body } : {}),
  });
}

export function params<T extends Record<string, string>>(value: T) {
  return { params: Promise.resolve(value) };
}

export async function errorCode(response: Response): Promise<string> {
  return ((await response.json()) as { error: { code: string } }).error.code;
}

export interface Harness {
  readonly sentEmails: TransactionalEmail[];
  setUp(): Promise<void>;
  tearDown(): Promise<void>;
}

/** Environment, e-mail capture and an in-memory S3 server for one suite. */
export function createHarness(options?: { readonly withS3?: boolean }): Harness {
  const sentEmails: TransactionalEmail[] = [];
  const sender: EmailSender = {
    async send(message) {
      sentEmails.push(message);
    },
  };
  let s3: RunningS3TestServer | null = null;
  return {
    sentEmails,
    async setUp() {
      process.env.APP_NAME ??= 'AuditDeck';
      process.env.APP_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_URL = BASE_ORIGIN;
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_REGION ??= 'us-east-1';
      process.env.S3_BUCKET ??= 'evidence';
      process.env.S3_ACCESS_KEY_ID ??= 'int_s3_access_key';
      process.env.S3_SECRET_ACCESS_KEY ??= 'int_s3_secret_key_value';
      process.env.S3_FORCE_PATH_STYLE ??= 'true';
      process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';
      if (options?.withS3) {
        s3 = await startS3TestServer({
          port: 0,
          region: 'us-east-1',
          bucket: 'evidence',
          accessKeyId: 'int_s3_access_key',
          secretAccessKey: 'int_s3_secret_key_value',
          reuseExternalIfListening: false,
        });
        setEvidenceStorageConfigForTesting({
          endpoint: s3.endpoint,
          region: 'us-east-1',
          bucket: 'evidence',
          accessKeyId: 'int_s3_access_key',
          secretAccessKey: 'int_s3_secret_key_value',
          forcePathStyle: true,
        });
      }
      resetAuthForTesting();
      setEmailSenderForTesting(sender);
    },
    async tearDown() {
      setEmailSenderForTesting(null);
      resetAuthForTesting();
      if (s3) {
        setEvidenceStorageConfigForTesting(null);
        await s3.close();
      }
    },
  };
}

async function enableMfa(jar: TestCookieJar, password: string): Promise<void> {
  const enableRes = await authPost(
    buildRequest('/api/auth/two-factor/enable', { method: 'POST', jar, body: { password } }),
  );
  expect(enableRes.status).toBe(200);
  jar.ingest(enableRes);
  const { totpURI } = (await enableRes.json()) as { totpURI: string };
  const code = await generateTotp({ secret: extractTotpSecret(totpURI)! });
  const verifyRes = await authPost(
    buildRequest('/api/auth/two-factor/verify-totp', { method: 'POST', jar, body: { code } }),
  );
  expect(verifyRes.status).toBe(200);
  jar.ingest(verifyRes);
}

async function whoAmI(jar: TestCookieJar) {
  const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
  expect(meRes.status).toBe(200);
  return (await meRes.json()) as {
    user: { id: string; name: string };
    organization: { id: string; name: string };
  };
}

export interface SignedInOwner {
  readonly jar: TestCookieJar;
  readonly userId: string;
  readonly orgId: string;
  readonly selfAuditeeId: string;
}

export async function createOwnerWithMfa(tag: string): Promise<SignedInOwner> {
  const suffix = randomUUID().slice(0, 8);
  const password = `StrongPass!${suffix}#2026`;
  const jar = new TestCookieJar();
  const signUpRes = await authPost(
    buildRequest('/api/auth/sign-up/email', {
      method: 'POST',
      jar,
      body: {
        name: `Owner ${tag}`,
        email: `owner-${tag}-${suffix}@example.test`,
        password,
        organizationName: `Org ${tag} ${suffix}`,
      },
    }),
  );
  expect(signUpRes.status).toBe(200);
  jar.ingest(signUpRes);
  await enableMfa(jar, password);
  const me = await whoAmI(jar);
  const selfAuditee = (await getRepositories().targets.getSelfAuditee(me.organization.id))!;
  return { jar, userId: me.user.id, orgId: me.organization.id, selfAuditeeId: selfAuditee.id };
}

export async function inviteMember(
  harness: Harness,
  owner: SignedInOwner,
  role: 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER',
  tag: string,
): Promise<{ readonly jar: TestCookieJar; readonly userId: string }> {
  harness.sentEmails.length = 0;
  const suffix = randomUUID().slice(0, 8);
  const email = `${role.toLowerCase()}-${tag}-${suffix}@example.test`;
  const password = `MemberPass!${suffix}#2026`;
  const inviteRes = await inviteMemberRoute(
    buildRequest('/api/v1/org/members', {
      method: 'POST',
      jar: owner.jar,
      body: { email, role },
    }),
  );
  expect(inviteRes.status).toBe(201);
  const match = /[?&]token=([^&\s"]+)/.exec(harness.sentEmails[0]!.text);
  const jar = new TestCookieJar();
  const signUpRes = await authPost(
    buildRequest('/api/auth/sign-up/email', {
      method: 'POST',
      jar,
      body: {
        name: `${role} ${tag}`,
        email,
        password,
        inviteToken: decodeURIComponent(match![1]!),
      },
    }),
  );
  expect(signUpRes.status).toBe(200);
  jar.ingest(signUpRes);
  if (role === 'LEAD_AUDITOR') {
    await enableMfa(jar, password);
  }
  const me = await whoAmI(jar);
  return { jar, userId: me.user.id };
}

export interface WebsiteAudit {
  readonly auditId: string;
  readonly targetId: string;
  readonly items: readonly { id: string; itemKey: string; result: string }[];
}

/** A WEBSITE target and an internal audit from the system web template. */
export async function createWebsiteAudit(
  owner: SignedInOwner,
  options?: {
    readonly urls?: readonly string[];
    readonly inScope?: readonly string[];
    readonly outOfScope?: readonly string[];
    readonly authorized?: boolean;
    readonly templateKey?: string;
  },
): Promise<WebsiteAudit> {
  const urls = options?.urls ?? ['https://portal.example.com'];
  const templateKey = options?.templateKey ?? 'web-app-security-audit';
  const targetRes = await createTargetRoute(
    buildRequest('/api/v1/targets', {
      method: 'POST',
      jar: owner.jar,
      body: {
        auditeeId: owner.selfAuditeeId,
        name: `Portal ${randomUUID().slice(0, 6)}`,
        type: TargetType.WEBSITE,
        environment: 'production',
        identifiers: { urls },
      },
    }),
  );
  expect(targetRes.status).toBe(201);
  const target = ((await targetRes.json()) as { target: { id: string } }).target;

  const tplRes = await listTemplatesRoute(buildRequest('/api/v1/templates', { jar: owner.jar }));
  const webTpl = (
    (await tplRes.json()) as {
      templates: { key: string; versions: { id: string }[] }[];
    }
  ).templates.find((t) => t.key === templateKey)!;

  const createRes = await createAuditRoute(
    buildRequest('/api/v1/audits', {
      method: 'POST',
      jar: owner.jar,
      body: {
        auditeeId: owner.selfAuditeeId,
        targetIds: [target.id],
        party: AuditParty.INTERNAL,
        objectives: [AuditObjective.VULNERABILITY_CONFIGURATION],
        partyDetails: {
          purpose: 'ROUTINE_CONTROL_CHECK',
          independenceNote: 'Independent security team.',
        },
        templateVersionIds: [webTpl.versions[0]!.id],
        scope: {
          inScope: options?.inScope ?? urls,
          outOfScope: options?.outOfScope ?? [],
        },
        authorization:
          options?.authorized === false
            ? null
            : { name: 'Dana Client', role: 'CISO', date: '2026-12-01' },
      },
    }),
  );
  expect(createRes.status).toBe(201);
  const audit = ((await createRes.json()) as { audit: { id: string } }).audit;

  const itemsRes = await listAuditItemsRoute(
    buildRequest(`/api/v1/audits/${audit.id}/items`, { jar: owner.jar }),
    params({ id: audit.id }),
  );
  const { items } = (await itemsRes.json()) as WebsiteAudit;
  return { auditId: audit.id, targetId: target.id, items };
}

export interface SignedPenTest {
  readonly auditId: string;
  readonly targetId: string;
  readonly host: string;
  readonly documentEvidenceId: string;
}

function isoDay(offsetDays: number): string {
  return new Date(Date.now() + offsetDays * 86_400_000).toISOString().slice(0, 10);
}

/** Records a signed document as evidence, without a file behind it. */
export async function createSignedDocument(owner: SignedInOwner, auditId: string): Promise<string> {
  const id = randomUUID();
  const row = await getRepositories().evidence.create(owner.orgId, auditId, {
    storageKey: `orgs/${owner.orgId}/audits/${auditId}/evidence/${id}.pdf`,
    fileName: 'signed-rules-of-engagement.pdf',
    contentType: 'application/pdf',
    size: 2048,
    sha256: createHash('sha256').update(id).digest('hex'),
    internalOnly: false,
    uploadedById: owner.userId,
  });
  return row.id;
}

/** An external pen test in progress whose signed terms allow scanning of its own unique host. */
export async function createSignedPenTest(
  owner: SignedInOwner,
  options?: {
    readonly kinds?: readonly string[];
    readonly sourceIp?: string;
    readonly inScope?: (host: string) => readonly string[];
    readonly outOfScope?: readonly string[];
    readonly urls?: (host: string) => readonly string[];
    readonly signed?: boolean;
  },
): Promise<SignedPenTest> {
  const host = `app-${randomUUID().slice(0, 8)}.scanclient.example`;
  const call = async <T>(response: Promise<Response>, status: number): Promise<T> => {
    const res = await response;
    const text = await res.text();
    expect(res.status, text).toBe(status);
    return JSON.parse(text) as T;
  };
  const { auditee } = await call<{ auditee: { id: string } }>(
    createAuditeeRoute(
      buildRequest('/api/v1/auditees', {
        method: 'POST',
        jar: owner.jar,
        body: {
          name: 'Scan Client BV',
          isSelf: false,
          contacts: [{ name: 'Nora Visser', role: 'CISO', email: 'nora@scanclient.example' }],
        },
      }),
    ),
    201,
  );
  const { target } = await call<{ target: { id: string } }>(
    createTargetRoute(
      buildRequest('/api/v1/targets', {
        method: 'POST',
        jar: owner.jar,
        body: {
          auditeeId: auditee.id,
          name: 'Customer portal',
          type: TargetType.WEBSITE,
          environment: 'staging',
          identifiers: { urls: options?.urls?.(host) ?? [`https://${host}/`] },
        },
      }),
    ),
    201,
  );
  const { templates } = await call<{ templates: { key: string; versions: { id: string }[] }[] }>(
    listTemplatesRoute(buildRequest('/api/v1/templates', { jar: owner.jar })),
    200,
  );
  const { audit } = await call<{ audit: { id: string } }>(
    createAuditRoute(
      buildRequest('/api/v1/audits', {
        method: 'POST',
        jar: owner.jar,
        body: {
          title: 'Customer portal penetration test',
          auditeeId: auditee.id,
          targetIds: [target.id],
          party: AuditParty.EXTERNAL,
          objectives: [AuditObjective.PENETRATION_SOCIAL_ENGINEERING],
          partyDetails: {
            assessorFirm: 'Example Security Labs',
            accreditation: 'OTHER_ACCREDITED',
            engagementType: 'INDEPENDENT_PENTEST',
            independenceDeclaration: 'No conflicts of interest.',
            periodUnderReview: { start: isoDay(-10), end: isoDay(20) },
          },
          objectiveDetails: { PENETRATION_SOCIAL_ENGINEERING: { testApproach: 'BLACK_BOX' } },
          templateVersionIds: [templates.find((t) => t.key === 'owasp-wstg-4-2')!.versions[0]!.id],
          scope: {
            inScope: options?.inScope?.(host) ?? [host],
            outOfScope: options?.outOfScope ?? [],
            windowStart: isoDay(-5),
            windowEnd: isoDay(20),
          },
          authorization: { name: 'Nora Visser', role: 'CISO', date: isoDay(-6) },
          toolsUsed: [],
        },
      }),
    ),
    201,
  );
  const documentEvidenceId = await createSignedDocument(owner, audit.id);
  await call(
    updateAuditRoute(
      buildRequest(`/api/v1/audits/${audit.id}`, {
        method: 'PATCH',
        jar: owner.jar,
        body: {
          objectiveDetails: {
            PENETRATION_SOCIAL_ENGINEERING: {
              rulesOfEngagement: {
                allowedTechniques: ['OWASP WSTG testing'],
                forbiddenTechniques: ['Denial of service'],
                testingWindows: 'Not during the monthly billing run.',
                stopConditions: 'Stop when the shop is slow.',
                sourceIps: [options?.sourceIp ?? '203.0.113.42'],
                emergencyStopContact: 'soc@scanclient.example',
                dataHandling: 'Destroy test logs within 14 days.',
                automatedScanning: {
                  kinds: options?.kinds ?? ['KNOWN_VULNERABILITIES'],
                  maxRequestsPerSecond: 10,
                },
                ...(options?.signed === false
                  ? {}
                  : {
                      signedBy: 'Nora Visser, CISO',
                      signedDate: isoDay(-6),
                      documentEvidenceId,
                    }),
              },
            },
          },
        },
      }),
      params({ id: audit.id }),
    ),
    200,
  );
  if (options?.signed !== false) {
    await call(
      transitionAuditRoute(
        buildRequest(`/api/v1/audits/${audit.id}/transition`, {
          method: 'POST',
          jar: owner.jar,
          body: { status: 'IN_PROGRESS' },
        }),
        params({ id: audit.id }),
      ),
      200,
    );
  }
  return { auditId: audit.id, targetId: target.id, host, documentEvidenceId };
}
