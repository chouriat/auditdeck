import { randomUUID } from 'node:crypto';

import { generate as generateTotp } from 'otplib';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import {
  ActivityAction,
  AuditObjective,
  AuditParty,
  parseAndValidateTemplateYaml,
  TargetType,
  type TemplateContent,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { POST as authPost } from '../src/app/api/auth/[...all]/route';
import { GET as getMe } from '../src/app/api/v1/me/route';
import { POST as inviteMemberRoute } from '../src/app/api/v1/org/members/route';
import { POST as cloneTemplateRoute } from '../src/app/api/v1/templates/[id]/clone/route';
import { GET as exportTemplateRoute } from '../src/app/api/v1/templates/[id]/export/route';
import { GET as getTemplateRoute } from '../src/app/api/v1/templates/[id]/route';
import {
  GET as getTemplateVersionRoute,
  PATCH as patchTemplateVersionRoute,
} from '../src/app/api/v1/templates/[id]/versions/[v]/route';
import { POST as createTemplateVersionRoute } from '../src/app/api/v1/templates/[id]/versions/route';
import { POST as importTemplateRoute } from '../src/app/api/v1/templates/import/route';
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
    readonly rawBody?: string;
    readonly contentType?: string;
    readonly jar?: TestCookieJar;
    readonly ip?: string;
  },
): Request {
  const method = options?.method ?? 'GET';
  const headers = new Headers({
    Origin: BASE_ORIGIN,
    'X-Forwarded-For': options?.ip ?? '198.51.100.88',
  });

  if (options?.jar) {
    const cookieStr = options.jar.toHeader();
    if (cookieStr.length > 0) {
      headers.set('Cookie', cookieStr);
    }
  }

  let bodyPayload: string | undefined;
  if (options?.rawBody !== undefined) {
    bodyPayload = options.rawBody;
    if (options.contentType) {
      headers.set('Content-Type', options.contentType);
    }
  } else if (options?.body !== undefined) {
    headers.set('Content-Type', options.contentType ?? 'application/json');
    bodyPayload = JSON.stringify(options.body);
  }

  return new Request(`${BASE_ORIGIN}${path}`, {
    method,
    headers,
    ...(bodyPayload !== undefined ? { body: bodyPayload } : {}),
  });
}

function extractInviteTokenFromEmail(emailText: string): string {
  const match = /[?&]token=([^&\s"]+)/.exec(emailText);
  if (!match?.[1]) {
    throw new Error(`No invitation token found in email text:\n${emailText}`);
  }
  return decodeURIComponent(match[1]);
}

function buildValidCustomYaml(tag: string): string {
  const upperTag = tag.toUpperCase().replace(/[^A-Z0-9]/g, '');
  return [
    `key: custom-audit-${tag}`,
    `name: Custom Security Audit ${tag}`,
    'version: 1',
    'description: Custom organization security checklist for round-trip verification.',
    'objectives:',
    '  - COMPLIANCE',
    '  - EVENT_DRIVEN',
    'recommendedParties:',
    '  - INTERNAL',
    '  - EXTERNAL',
    'reportTitle: "Custom Audit Report for {target}"',
    'areas:',
    '  - key: AUTHZ',
    '    number: 1',
    '    title: Authorization & Tenant Isolation',
    '    objective: Ensure strict server-side tenant isolation on every endpoint.',
    '    items:',
    `      - key: "${upperTag}-01"`,
    '        title: Enforce orgId scope on every repository call',
    '        why: Prevents horizontal privilege escalation across organizations.',
    '        howToTest:',
    '          - Replay another tenant resource ID and confirm HTTP 404.',
    '          - Inspect repository query filters.',
    '        passCriteria: Every cross-tenant request returns 404.',
    '        tools:',
    '          - Burp Suite',
    '          - Vitest',
    '        references:',
    '          - ASVS 5.0 V4.1',
    '        controls:',
    '          - ISO27001-2022/A.8.8',
    '        defaultSeverity: CRITICAL',
    '        appliesTo:',
    '          - WEBSITE',
    '          - WEB_API',
    '        remediationHint: Scope all queries by organizationId.',
    '  - key: INC',
    '    number: 2',
    '    title: Incident Readiness',
    '    objective: Confirm incident containment procedures after a security trigger.',
    '    items:',
    `      - key: "${upperTag}-02"`,
    '        title: Containment runbook executed',
    '        why: Limits blast radius during active security incidents.',
    '        howToTest:',
    '          - Review incident ticket and rotated credentials.',
    '        passCriteria: Compromised sessions revoked and keys rotated.',
    '        tools: []',
    '        references: []',
    '        controls: []',
    '        triggers:',
    '          - SECURITY_INCIDENT',
    '        defaultSeverity: HIGH',
    '        appliesTo:',
    '          - ORGANIZATION',
    '        remediationHint: Maintain an up-to-date containment playbook.',
  ].join('\n');
}

describe.skipIf(!canRun)('Task 3.2 Template library API integration tests (PostgreSQL 16)', () => {
  const sentEmails: TransactionalEmail[] = [];
  const memoryEmailSender: EmailSender = {
    async send(message) {
      sentEmails.push(message);
    },
  };

  beforeAll(() => {
    process.env.APP_NAME ??= 'AuditDeck';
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
        body: { code },
      }),
    );
    expect(verifyRes.status).toBe(200);
    jar.ingest(verifyRes);
  }

  async function createOwnerWithoutMfa(tag: string) {
    const suffix = randomUUID().slice(0, 8);
    const email = `owner-nomfa-${tag}-${suffix}@example.test`;
    const password = `StrongPass!${suffix}#2026`;
    const jar = new TestCookieJar();

    const signUpRes = await authPost(
      buildRequest('/api/auth/sign-up/email', {
        method: 'POST',
        jar,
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

    return { jar, email, password, suffix };
  }

  async function createOwnerWithMfa(tag: string) {
    const base = await createOwnerWithoutMfa(tag);
    await enableMfaOnJar(base.jar, base.password);

    const meRes = await getMe(buildRequest('/api/v1/me', { jar: base.jar }));
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as {
      user: { id: string; email: string };
      organization: { id: string; name: string };
    };

    return {
      jar: base.jar,
      email: base.email,
      password: base.password,
      userId: meJson.user.id,
      orgId: meJson.organization.id,
    };
  }

  async function inviteAndJoinMember(
    ownerJar: TestCookieJar,
    role: 'LEAD_AUDITOR' | 'AUDITOR' | 'VIEWER',
    tag: string,
  ) {
    sentEmails.length = 0;
    const suffix = randomUUID().slice(0, 8);
    const email = `${role.toLowerCase()}-${tag}-${suffix}@example.test`;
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

    const jar = new TestCookieJar();
    const signUpRes = await authPost(
      buildRequest('/api/auth/sign-up/email', {
        method: 'POST',
        jar,
        body: {
          name: `${role} ${tag}`,
          email,
          password,
          inviteToken: token,
        },
      }),
    );
    expect(signUpRes.status).toBe(200);
    jar.ingest(signUpRes);

    if (role === 'LEAD_AUDITOR') {
      await enableMfaOnJar(jar, password);
    }

    const meRes = await getMe(buildRequest('/api/v1/me', { jar }));
    expect(meRes.status).toBe(200);
    const meJson = (await meRes.json()) as { user: { id: string } };

    return { jar, userId: meJson.user.id, email };
  }

  it('returns 401 UNAUTHORIZED when unauthenticated and 403 MFA_REQUIRED when Owner lacks MFA across all template endpoints', async () => {
    const idCtx = { params: Promise.resolve({ id: 'tpl-1' }) };
    const verCtx = { params: Promise.resolve({ id: 'tpl-1', v: '1' }) };

    expect((await listTemplatesRoute(buildRequest('/api/v1/templates'))).status).toBe(401);
    expect((await getTemplateRoute(buildRequest('/api/v1/templates/tpl-1'), idCtx)).status).toBe(
      401,
    );
    expect(
      (await getTemplateVersionRoute(buildRequest('/api/v1/templates/tpl-1/versions/1'), verCtx))
        .status,
    ).toBe(401);
    expect(
      (
        await cloneTemplateRoute(
          buildRequest('/api/v1/templates/tpl-1/clone', { method: 'POST', body: {} }),
          idCtx,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await createTemplateVersionRoute(
          buildRequest('/api/v1/templates/tpl-1/versions', { method: 'POST', body: {} }),
          idCtx,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await patchTemplateVersionRoute(
          buildRequest('/api/v1/templates/tpl-1/versions/1', { method: 'PATCH', body: {} }),
          verCtx,
        )
      ).status,
    ).toBe(401);
    expect(
      (
        await importTemplateRoute(
          buildRequest('/api/v1/templates/import', { method: 'POST', body: { yaml: 'x: 1' } }),
        )
      ).status,
    ).toBe(401);
    expect(
      (await exportTemplateRoute(buildRequest('/api/v1/templates/tpl-1/export'), idCtx)).status,
    ).toBe(401);

    const unverifiedOwner = await createOwnerWithoutMfa('tpl-mfa');
    const mfaListRes = await listTemplatesRoute(
      buildRequest('/api/v1/templates', { jar: unverifiedOwner.jar }),
    );
    expect(mfaListRes.status).toBe(403);
    expect(((await mfaListRes.json()) as { error: { code: string } }).error.code).toBe(
      'MFA_REQUIRED',
    );
  });

  it('enforces RBAC (VIEWER → 403 on all, AUDITOR → 200 read / 403 edit, LEAD_AUDITOR → 200/201 read+edit)', async () => {
    const owner = await createOwnerWithMfa('tpl-rbac');
    const lead = await inviteAndJoinMember(owner.jar, 'LEAD_AUDITOR', 'tpl-rbac');
    const auditor = await inviteAndJoinMember(owner.jar, 'AUDITOR', 'tpl-rbac');
    const viewer = await inviteAndJoinMember(owner.jar, 'VIEWER', 'tpl-rbac');

    // AUDITOR can list and view system templates
    const auditorListRes = await listTemplatesRoute(
      buildRequest('/api/v1/templates', { jar: auditor.jar }),
    );
    expect(auditorListRes.status).toBe(200);
    const { templates } = (await auditorListRes.json()) as {
      templates: Array<{ id: string; key: string; isSystem: boolean }>;
    };
    expect(templates.filter((t) => t.isSystem).length).toBeGreaterThanOrEqual(6);
    const seTemplate = templates.find((t) => t.key === 'social-engineering')!;
    expect(seTemplate).toBeDefined();

    // VIEWER denied read & export (403)
    expect(
      (await listTemplatesRoute(buildRequest('/api/v1/templates', { jar: viewer.jar }))).status,
    ).toBe(403);
    expect(
      (
        await getTemplateRoute(
          buildRequest(`/api/v1/templates/${seTemplate.id}`, { jar: viewer.jar }),
          { params: Promise.resolve({ id: seTemplate.id }) },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await exportTemplateRoute(
          buildRequest(`/api/v1/templates/${seTemplate.id}/export`, { jar: viewer.jar }),
          { params: Promise.resolve({ id: seTemplate.id }) },
        )
      ).status,
    ).toBe(403);

    // AUDITOR can view & export, but cannot clone, import, or create/edit versions (403)
    expect(
      (
        await getTemplateRoute(
          buildRequest(`/api/v1/templates/${seTemplate.id}`, { jar: auditor.jar }),
          { params: Promise.resolve({ id: seTemplate.id }) },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await exportTemplateRoute(
          buildRequest(`/api/v1/templates/${seTemplate.id}/export`, { jar: auditor.jar }),
          { params: Promise.resolve({ id: seTemplate.id }) },
        )
      ).status,
    ).toBe(200);
    expect(
      (
        await cloneTemplateRoute(
          buildRequest(`/api/v1/templates/${seTemplate.id}/clone`, {
            method: 'POST',
            jar: auditor.jar,
            body: {},
          }),
          { params: Promise.resolve({ id: seTemplate.id }) },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await importTemplateRoute(
          buildRequest('/api/v1/templates/import', {
            method: 'POST',
            jar: auditor.jar,
            body: { yaml: buildValidCustomYaml('audblocked') },
          }),
        )
      ).status,
    ).toBe(403);

    // LEAD_AUDITOR can clone to org
    const leadCloneRes = await cloneTemplateRoute(
      buildRequest(`/api/v1/templates/${seTemplate.id}/clone`, {
        method: 'POST',
        jar: lead.jar,
        body: { key: 'lead-se-copy', name: 'Lead SE Copy' },
      }),
      { params: Promise.resolve({ id: seTemplate.id }) },
    );
    expect(leadCloneRes.status).toBe(201);
    const leadCloned = (await leadCloneRes.json()) as {
      template: { id: string; key: string };
      version: { content: TemplateContent };
    };

    // AUDITOR still gets 403 on POST /versions and PATCH /versions/1
    expect(
      (
        await createTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${leadCloned.template.id}/versions`, {
            method: 'POST',
            jar: auditor.jar,
            body: leadCloned.version.content,
          }),
          { params: Promise.resolve({ id: leadCloned.template.id }) },
        )
      ).status,
    ).toBe(403);
    expect(
      (
        await patchTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${leadCloned.template.id}/versions/1`, {
            method: 'PATCH',
            jar: auditor.jar,
            body: leadCloned.version.content,
          }),
          { params: Promise.resolve({ id: leadCloned.template.id, v: '1' }) },
        )
      ).status,
    ).toBe(403);
  });

  it('clones system template, edits unlocked v1, locks v1 when used by an audit, rejects editing locked v1 with 409, and saves v2 as a new unlocked version (PLAN 3.2 Verify)', async () => {
    const ownerA = await createOwnerWithMfa('tpl-lock');
    const ownerB = await createOwnerWithMfa('tpl-other-org');
    const repos = getRepositories();

    const listRes = await listTemplatesRoute(
      buildRequest('/api/v1/templates', { jar: ownerA.jar }),
    );
    expect(listRes.status).toBe(200);
    const { templates } = (await listRes.json()) as {
      templates: Array<{ id: string; key: string; isSystem: boolean }>;
    };
    const sysRisk = templates.find((t) => t.key === 'risk-assessment')!;
    expect(sysRisk).toBeDefined();

    // Modifying a system template directly -> 409 CONFLICT
    const sysDetailRes = await getTemplateRoute(
      buildRequest(`/api/v1/templates/${sysRisk.id}`, { jar: ownerA.jar }),
      { params: Promise.resolve({ id: sysRisk.id }) },
    );
    expect(sysDetailRes.status).toBe(200);
    const sysDetail = (await sysDetailRes.json()) as {
      activeVersion: { content: TemplateContent; locked: boolean };
    };
    expect(sysDetail.activeVersion.locked).toBe(true);

    expect(
      (
        await patchTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${sysRisk.id}/versions/1`, {
            method: 'PATCH',
            jar: ownerA.jar,
            body: sysDetail.activeVersion.content,
          }),
          { params: Promise.resolve({ id: sysRisk.id, v: '1' }) },
        )
      ).status,
    ).toBe(409);
    expect(
      (
        await createTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${sysRisk.id}/versions`, {
            method: 'POST',
            jar: ownerA.jar,
            body: sysDetail.activeVersion.content,
          }),
          { params: Promise.resolve({ id: sysRisk.id }) },
        )
      ).status,
    ).toBe(409);

    // Clone with empty raw body defaults to `${source.key}-custom`
    const cloneRes = await cloneTemplateRoute(
      buildRequest(`/api/v1/templates/${sysRisk.id}/clone`, {
        method: 'POST',
        jar: ownerA.jar,
        rawBody: '',
      }),
      { params: Promise.resolve({ id: sysRisk.id }) },
    );
    expect(cloneRes.status).toBe(201);
    const cloned = (await cloneRes.json()) as {
      template: { id: string; key: string; isSystem: boolean; latestVersion: number };
      version: { id: string; version: number; locked: boolean; content: TemplateContent };
    };
    expect(cloned.template.key).toBe('risk-assessment-custom');
    expect(cloned.template.isSystem).toBe(false);
    expect(cloned.version.version).toBe(1);
    expect(cloned.version.locked).toBe(false);

    // Cross-org tenant isolation (NFR-2): Org B gets 404 on every read & write against Org A's template
    expect(
      (
        await getTemplateRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}`, { jar: ownerB.jar }),
          { params: Promise.resolve({ id: cloned.template.id }) },
        )
      ).status,
    ).toBe(404);
    expect(
      (
        await getTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}/versions/1`, {
            jar: ownerB.jar,
          }),
          { params: Promise.resolve({ id: cloned.template.id, v: '1' }) },
        )
      ).status,
    ).toBe(404);
    expect(
      (
        await exportTemplateRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}/export`, { jar: ownerB.jar }),
          { params: Promise.resolve({ id: cloned.template.id }) },
        )
      ).status,
    ).toBe(404);
    expect(
      (
        await cloneTemplateRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}/clone`, {
            method: 'POST',
            jar: ownerB.jar,
            body: {},
          }),
          { params: Promise.resolve({ id: cloned.template.id }) },
        )
      ).status,
    ).toBe(404);
    expect(
      (
        await createTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}/versions`, {
            method: 'POST',
            jar: ownerB.jar,
            body: cloned.version.content,
          }),
          { params: Promise.resolve({ id: cloned.template.id }) },
        )
      ).status,
    ).toBe(404);
    expect(
      (
        await patchTemplateVersionRoute(
          buildRequest(`/api/v1/templates/${cloned.template.id}/versions/1`, {
            method: 'PATCH',
            jar: ownerB.jar,
            body: cloned.version.content,
          }),
          { params: Promise.resolve({ id: cloned.template.id, v: '1' }) },
        )
      ).status,
    ).toBe(404);

    const orgBListRes = await listTemplatesRoute(
      buildRequest('/api/v1/templates?includeSystem=false', { jar: ownerB.jar }),
    );
    expect(orgBListRes.status).toBe(200);
    expect(((await orgBListRes.json()) as { templates: unknown[] }).templates).toEqual([]);

    // While v1 is unlocked, PATCH /versions/1 succeeds (200)
    const unlockedEditContent: TemplateContent = {
      ...cloned.version.content,
      name: 'Risk Assessment v1 Draft Updated',
    };
    const unlockedPatchRes = await patchTemplateVersionRoute(
      buildRequest(`/api/v1/templates/${cloned.template.id}/versions/1`, {
        method: 'PATCH',
        jar: ownerA.jar,
        body: unlockedEditContent,
      }),
      { params: Promise.resolve({ id: cloned.template.id, v: '1' }) },
    );
    expect(unlockedPatchRes.status).toBe(200);

    // Create an audit in Org A using v1 -> locks v1 (FR-21)
    const selfAuditee = (await repos.targets.getSelfAuditee(ownerA.orgId))!;
    const target = await repos.targets.create(ownerA.orgId, {
      auditeeId: selfAuditee.id,
      name: 'Enterprise Risk Scope',
      type: TargetType.ORGANIZATION,
      environment: 'production',
    });
    await repos.audits.create(ownerA.orgId, {
      auditeeId: selfAuditee.id,
      title: 'Annual Enterprise Risk Assessment',
      leadId: ownerA.userId,
      party: AuditParty.INTERNAL,
      objectives: [AuditObjective.RISK_ASSESSMENT],
      targetIds: [target.id],
      templateVersionIds: [cloned.version.id],
    });

    // Editing a locked version MUST be rejected with 409 CONFLICT (PLAN 3.2 Verify)
    const lockedPatchRes = await patchTemplateVersionRoute(
      buildRequest(`/api/v1/templates/${cloned.template.id}/versions/1`, {
        method: 'PATCH',
        jar: ownerA.jar,
        body: {
          ...unlockedEditContent,
          name: 'Attempted Overwrite After Audit Lock',
        },
      }),
      { params: Promise.resolve({ id: cloned.template.id, v: '1' }) },
    );
    expect(lockedPatchRes.status).toBe(409);
    const lockedErr = (await lockedPatchRes.json()) as {
      error: { code: string; message: string };
    };
    expect(lockedErr.error.code).toBe('CONFLICT');
    expect(lockedErr.error.message).toContain('locked');

    // Saving a NEW version (POST /versions) creates v2 (locked: false) while v1 stays frozen!
    const v2InputContent: TemplateContent = {
      ...unlockedEditContent,
      name: 'Risk Assessment v2 Customized',
    };
    const saveV2Res = await createTemplateVersionRoute(
      buildRequest(`/api/v1/templates/${cloned.template.id}/versions`, {
        method: 'POST',
        jar: ownerA.jar,
        body: v2InputContent,
      }),
      { params: Promise.resolve({ id: cloned.template.id }) },
    );
    expect(saveV2Res.status).toBe(201);
    const savedV2 = (await saveV2Res.json()) as {
      template: { latestVersion: number; name: string };
      version: { version: number; locked: boolean; content: TemplateContent };
    };
    expect(savedV2.template.latestVersion).toBe(2);
    expect(savedV2.version.version).toBe(2);
    expect(savedV2.version.locked).toBe(false);
    expect(savedV2.version.content.name).toBe('Risk Assessment v2 Customized');

    // Historical v1 remains locked and unchanged
    const getV1Res = await getTemplateVersionRoute(
      buildRequest(`/api/v1/templates/${cloned.template.id}/versions/1`, { jar: ownerA.jar }),
      { params: Promise.resolve({ id: cloned.template.id, v: '1' }) },
    );
    expect(getV1Res.status).toBe(200);
    const v1Payload = (await getV1Res.json()) as {
      version: { version: number; locked: boolean; content: TemplateContent };
    };
    expect(v1Payload.version.locked).toBe(true);
    expect(v1Payload.version.content.name).toBe('Risk Assessment v1 Draft Updated');
  });

  it('verifies HTTP export → import YAML round-trip equals original and validates 422/409 YAML & schema errors with Zod paths + lines (FR-23 / PLAN 3.2 Verify)', async () => {
    const ownerA = await createOwnerWithMfa('tpl-roundtrip-a');
    const ownerB = await createOwnerWithMfa('tpl-roundtrip-b');
    const runTag = randomUUID().slice(0, 6).toLowerCase();

    // 1. Export seeded system template `event-driven-review` and verify it matches original content
    const listRes = await listTemplatesRoute(
      buildRequest('/api/v1/templates', { jar: ownerA.jar }),
    );
    const { templates } = (await listRes.json()) as {
      templates: Array<{ id: string; key: string }>;
    };
    const eventTemplate = templates.find((t) => t.key === 'event-driven-review')!;
    const sysDetailRes = await getTemplateRoute(
      buildRequest(`/api/v1/templates/${eventTemplate.id}`, { jar: ownerA.jar }),
      { params: Promise.resolve({ id: eventTemplate.id }) },
    );
    const sysOriginalContent = (
      (await sysDetailRes.json()) as { activeVersion: { content: TemplateContent } }
    ).activeVersion.content;

    const sysExportRes = await exportTemplateRoute(
      buildRequest(`/api/v1/templates/${eventTemplate.id}/export`, { jar: ownerA.jar }),
      { params: Promise.resolve({ id: eventTemplate.id }) },
    );
    expect(sysExportRes.status).toBe(200);
    expect(sysExportRes.headers.get('Content-Type')).toContain('application/yaml');
    expect(sysExportRes.headers.get('Content-Disposition')).toContain(
      'attachment; filename="event-driven-review-v1.yaml"',
    );
    expect(sysExportRes.headers.get('Cache-Control')).toBe('no-store');
    const exportedSysYaml = await sysExportRes.text();
    const parsedSysExport = parseAndValidateTemplateYaml(exportedSysYaml);
    expect(parsedSysExport.ok).toBe(true);
    if (parsedSysExport.ok) {
      expect(parsedSysExport.content).toEqual(sysOriginalContent);
    }

    // 2. Full HTTP export → import round-trip across tenants: Org A imports YAML -> exports -> Org B imports
    const customYaml = buildValidCustomYaml(runTag);
    const importARes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerA.jar,
        body: { yaml: customYaml },
      }),
    );
    expect(importARes.status).toBe(201);
    const importedA = (await importARes.json()) as {
      template: { id: string; key: string };
      version: { content: TemplateContent };
    };

    const exportARes = await exportTemplateRoute(
      buildRequest(`/api/v1/templates/${importedA.template.id}/export`, { jar: ownerA.jar }),
      { params: Promise.resolve({ id: importedA.template.id }) },
    );
    expect(exportARes.status).toBe(200);
    const roundTripYaml = await exportARes.text();

    // Org B imports the exact exported YAML (also exercising raw application/yaml Content-Type)
    const importBRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerB.jar,
        rawBody: roundTripYaml,
        contentType: 'application/yaml',
      }),
    );
    expect(importBRes.status).toBe(201);
    const importedB = (await importBRes.json()) as {
      version: { content: TemplateContent };
    };
    expect(importedB.version.content).toEqual(importedA.version.content);

    // 3. Re-importing the same template key in Org A -> 409 CONFLICT
    const duplicateKeyRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerA.jar,
        body: { yaml: roundTripYaml },
      }),
    );
    expect(duplicateKeyRes.status).toBe(409);

    // 4. Invalid YAML syntax -> 422 VALIDATION_ERROR with line/col on `_yaml`
    const badSyntaxRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerA.jar,
        body: { yaml: 'key: bad\nobjectives: [COMPLIANCE' },
      }),
    );
    expect(badSyntaxRes.status).toBe(422);
    const badSyntaxBody = (await badSyntaxRes.json()) as {
      error: { code: string; fields: Record<string, string> };
    };
    expect(badSyntaxBody.error.code).toBe('VALIDATION_ERROR');
    expect(badSyntaxBody.error.fields._yaml).toMatch(/Line \d+, col \d+:/);

    // 5. Zod schema violation in YAML -> 422 VALIDATION_ERROR with exact Zod path + YAML line
    const badSchemaYaml = customYaml
      .replace(`key: custom-audit-${runTag}`, `key: bad-schema-${runTag}`)
      .replace('defaultSeverity: CRITICAL', 'defaultSeverity: ULTRA');
    const badSchemaRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerA.jar,
        body: { yaml: badSchemaYaml },
      }),
    );
    expect(badSchemaRes.status).toBe(422);
    const badSchemaBody = (await badSchemaRes.json()) as {
      error: { fields: Record<string, string> };
    };
    expect(badSchemaBody.error.fields['areas.0.items.0.defaultSeverity']).toMatch(
      /^Line \d+, col \d+:/,
    );

    // 6. Unknown framework control ref -> 422 with `areas.0.items.0.controls.0`
    const badControlYaml = customYaml
      .replace(`key: custom-audit-${runTag}`, `key: bad-ctrl-${runTag}`)
      .replace(
        `- key: "${runTag.toUpperCase()}-01"`,
        `- key: "UNIQCTRL-${runTag.toUpperCase()}-01"`,
      )
      .replace(
        `- key: "${runTag.toUpperCase()}-02"`,
        `- key: "UNIQCTRL-${runTag.toUpperCase()}-02"`,
      )
      .replace('ISO27001-2022/A.8.8', 'ISO27001-2022/FAKE-999');
    const badControlRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerA.jar,
        body: { yaml: badControlYaml },
      }),
    );
    expect(badControlRes.status).toBe(422);
    const badControlBody = (await badControlRes.json()) as {
      error: { fields: Record<string, string> };
    };
    expect(badControlBody.error.fields['areas.0.items.0.controls.0']).toContain(
      'ISO27001-2022/FAKE-999',
    );

    // 7. Duplicate item key colliding with existing visible template -> 422 with `areas.0.items.0.key`
    const dupItemKeyYaml = customYaml
      .replace(`key: custom-audit-${runTag}`, `key: dup-item-${runTag}`)
      .replace(`- key: "${runTag.toUpperCase()}-01"`, '- key: "AC-03"');
    const dupItemRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: ownerA.jar,
        body: { yaml: dupItemKeyYaml },
      }),
    );
    expect(dupItemRes.status).toBe(422);
    const dupItemBody = (await dupItemRes.json()) as {
      error: { fields: Record<string, string> };
    };
    expect(dupItemBody.error.fields['areas.0.items.0.key']).toContain('web-app-security-audit');

    // 8. Fixed scientific-notation-shaped hex tag `15849e` (`15849E-01` / `15849E-02`) imports cleanly as strings
    const sciTagOwner = await createOwnerWithMfa('tpl-sci-tag');
    const sciTagRes = await importTemplateRoute(
      buildRequest('/api/v1/templates/import', {
        method: 'POST',
        jar: sciTagOwner.jar,
        body: { yaml: buildValidCustomYaml('15849e') },
      }),
    );
    expect(sciTagRes.status).toBe(201);
    const sciImported = (await sciTagRes.json()) as {
      version: { content: TemplateContent };
    };
    expect(sciImported.version.content.areas[0]?.items[0]?.key).toBe('15849E-01');
    expect(sciImported.version.content.areas[1]?.items[0]?.key).toBe('15849E-02');

    // 9. Editor save with invalid control ref or invalid clone key -> 422
    const badCloneKeyRes = await cloneTemplateRoute(
      buildRequest(`/api/v1/templates/${eventTemplate.id}/clone`, {
        method: 'POST',
        jar: ownerA.jar,
        body: { key: 'UPPERCASE NOT ALLOWED' },
      }),
      { params: Promise.resolve({ id: eventTemplate.id }) },
    );
    expect(badCloneKeyRes.status).toBe(422);

    const badEditorControlRes = await createTemplateVersionRoute(
      buildRequest(`/api/v1/templates/${importedA.template.id}/versions`, {
        method: 'POST',
        jar: ownerA.jar,
        body: {
          ...importedA.version.content,
          areas: importedA.version.content.areas.map((area, idx) =>
            idx === 0
              ? {
                  ...area,
                  items: area.items.map((item) => ({
                    ...item,
                    controls: ['SOC2/NON-EXISTENT-CTRL'],
                  })),
                }
              : area,
          ),
        },
      }),
      { params: Promise.resolve({ id: importedA.template.id }) },
    );
    expect(badEditorControlRes.status).toBe(422);

    // 9. Verify ActivityLog recorded template.imported in Org A
    const activityLogs = await getRepositories().activity.list(ownerA.orgId);
    expect(
      activityLogs.some(
        (entry) =>
          entry.action === ActivityAction.TEMPLATE_IMPORTED &&
          entry.entityId === importedA.template.id,
      ),
    ).toBe(true);
  });
});
