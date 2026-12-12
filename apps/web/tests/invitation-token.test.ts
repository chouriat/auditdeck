import { beforeAll, describe, expect, it } from 'vitest';

import { buildOrganizationInviteEmail } from '../src/server/email';
import { signInvitationToken, verifyInvitationToken } from '../src/server/invitation-token';

const TEST_SECRET = 's'.repeat(48);

describe('Organization invitation token & email helpers (FR-3 / PLAN 2.5)', () => {
  beforeAll(() => {
    process.env.APP_NAME ??= 'AuditDeck';
    process.env.APP_URL ??= 'http://127.0.0.1:3000';
    process.env.BETTER_AUTH_URL ??= 'http://127.0.0.1:3000';
    process.env.BETTER_AUTH_SECRET ??= TEST_SECRET;
    process.env.DATABASE_URL ??= 'postgresql://postgres@127.0.0.1:5432/auditdeck';
    process.env.S3_ENDPOINT ??= 'http://127.0.0.1:9000';
    process.env.S3_REGION ??= 'us-east-1';
    process.env.S3_BUCKET ??= 'evidence';
    process.env.S3_ACCESS_KEY_ID ??= 'k'.repeat(16);
    process.env.S3_SECRET_ACCESS_KEY ??= 'p'.repeat(24);
    process.env.S3_FORCE_PATH_STYLE ??= 'true';
    process.env.SMTP_HOST ??= '127.0.0.1';
    process.env.SMTP_PORT ??= '1025';
    process.env.EMAIL_FROM ??= 'noreply@example.test';
  });

  it('signs and verifies org-scoped invitation tokens and rejects tampered payloads or secrets', () => {
    const token = signInvitationToken(
      { orgId: 'org_alpha_123', invitationId: 'inv_bravo_456' },
      TEST_SECRET,
    );

    expect(verifyInvitationToken(token, TEST_SECRET)).toEqual({
      orgId: 'org_alpha_123',
      invitationId: 'inv_bravo_456',
    });

    // Swapping orgId or invitationId invalidates the HMAC signature
    const parts = token.split('.');
    expect(
      verifyInvitationToken(`v1.org_other_999.${parts[2]}.${parts[3]}`, TEST_SECRET),
    ).toBeNull();
    expect(
      verifyInvitationToken(`v1.${parts[1]}.inv_other_999.${parts[3]}`, TEST_SECRET),
    ).toBeNull();
    expect(verifyInvitationToken(token, 'x'.repeat(48))).toBeNull();
    expect(verifyInvitationToken('')).toBeNull();
    expect(verifyInvitationToken('malformed.token')).toBeNull();
  });

  it('escapes HTML entities in invitation emails while preserving the plain-text accept link', () => {
    const acceptUrl = 'http://127.0.0.1:3000/accept-invite?token=v1.org1.inv1.sig&ref=mail';
    const email = buildOrganizationInviteEmail({
      appName: 'AuditDeck <Prod>',
      recipientEmail: 'auditor@example.test',
      organizationName: 'Acme & <Partners>',
      inviterName: 'Ada "Owner" <script>',
      roleLabel: 'Auditor',
      acceptUrl,
      expiresInDays: 7,
    });

    expect(email.to).toBe('auditor@example.test');
    expect(email.text).toContain(acceptUrl);
    expect(email.text).toContain('expires in 7 days');
    expect(email.html).not.toContain('<script>');
    expect(email.html).not.toContain('<Partners>');
    expect(email.html).toContain('Acme &amp; &lt;Partners&gt;');
    expect(email.html).toContain(
      'href="http://127.0.0.1:3000/accept-invite?token=v1.org1.inv1.sig&amp;ref=mail"',
    );
  });
});
