import 'server-only';

import { betterAuth } from 'better-auth';
import { createAuthMiddleware } from 'better-auth/api';
import { nextCookies } from 'better-auth/next-js';
import { bearer } from 'better-auth/plugins/bearer';
import { organization } from 'better-auth/plugins/organization';
import { memberAc, ownerAc } from 'better-auth/plugins/organization/access';
import { twoFactor } from 'better-auth/plugins/two-factor';

import { OrgSettingsSchema } from '@auditdeck/core';
import {
  bootstrapOrganizationForNewUser,
  ensureOrganizationBootstrap,
  getBetterAuthDatabaseAdapter,
  resolveAuthenticatedActor,
  setSessionActiveOrganization,
} from '@auditdeck/db';

import { env } from '../env';
import { buildPasswordResetEmail, getEmailSender } from './email';

/** Password-reset single-use token lifetime: 30 minutes (FR-4). */
export const PASSWORD_RESET_EXPIRES_IN_SECONDS = 30 * 60;

/** Organization invite lifetime: 7 days (FR-3). */
export const INVITATION_EXPIRES_IN_SECONDS = 60 * 60 * 24 * 7;

/** Minimum password length enforced across sign-up and password reset (FR-1 / NFR-1). */
export const MIN_PASSWORD_LENGTH = 12;

function buildTrustedOrigins(appUrl: string, authUrl: string, nodeEnv: string): string[] {
  const origins = new Set<string>();

  for (const rawUrl of [appUrl, authUrl]) {
    const parsed = new URL(rawUrl);
    origins.add(parsed.origin);

    if (nodeEnv !== 'production') {
      if (parsed.hostname === 'localhost') {
        const loopback = new URL(parsed.origin);
        loopback.hostname = '127.0.0.1';
        origins.add(loopback.origin);
      } else if (parsed.hostname === '127.0.0.1') {
        const localhost = new URL(parsed.origin);
        localhost.hostname = 'localhost';
        origins.add(localhost.origin);
      }
    }
  }

  return [...origins];
}

function createAuthInstance() {
  const useSecureCookies = env.BETTER_AUTH_URL.startsWith('https://');

  return betterAuth({
    appName: env.APP_NAME,
    baseURL: env.BETTER_AUTH_URL,
    secret: env.BETTER_AUTH_SECRET,
    trustedOrigins: buildTrustedOrigins(env.APP_URL, env.BETTER_AUTH_URL, env.NODE_ENV),
    database: getBetterAuthDatabaseAdapter(),
    rateLimit: {
      // Rate limiting is enforced by AuditDeck's token-bucket RateLimiter (FR-5 / PLAN 2.3)
      // in `apps/web/src/server/auth-http.ts` so per-account + per-IP policies are explicit.
      enabled: false,
    },
    emailAndPassword: {
      enabled: true,
      minPasswordLength: MIN_PASSWORD_LENGTH,
      maxPasswordLength: 128,
      autoSignIn: true,
      resetPasswordTokenExpiresIn: PASSWORD_RESET_EXPIRES_IN_SECONDS,
      async sendResetPassword({ user, token }) {
        const baseAppUrl = env.APP_URL.replace(/\/+$/, '');
        const resetUrl = `${baseAppUrl}/reset-password?token=${encodeURIComponent(token)}`;
        const emailMessage = buildPasswordResetEmail({
          appName: env.APP_NAME,
          recipientEmail: user.email,
          recipientName: user.name,
          resetUrl,
          expiresInMinutes: PASSWORD_RESET_EXPIRES_IN_SECONDS / 60,
        });
        await getEmailSender().send(emailMessage);
      },
    },
    advanced: {
      useSecureCookies,
      defaultCookieAttributes: {
        httpOnly: true,
        sameSite: 'lax',
        secure: useSecureCookies,
        path: '/',
      },
    },
    hooks: {
      after: createAuthMiddleware(async (ctx) => {
        const newSession = ctx.context.newSession;
        if (!newSession) {
          return;
        }

        if (ctx.path === '/sign-up/email') {
          const rawBody =
            typeof ctx.body === 'object' && ctx.body !== null
              ? (ctx.body as Record<string, unknown>)
              : {};
          const rawOrgName =
            typeof rawBody['organizationName'] === 'string'
              ? rawBody['organizationName']
              : undefined;

          const bootstrapped = await bootstrapOrganizationForNewUser({
            userId: newSession.user.id,
            userName: newSession.user.name,
            organizationName: rawOrgName,
          });
          await setSessionActiveOrganization({
            sessionToken: newSession.session.token,
            userId: newSession.user.id,
            orgId: bootstrapped.organization.id,
          });
          return;
        }

        if (
          ctx.path === '/sign-in/email' ||
          ctx.path === '/two-factor/verify-totp' ||
          ctx.path === '/two-factor/verify-backup-code'
        ) {
          const currentActiveOrgId = (
            newSession.session as { readonly activeOrganizationId?: string | null }
          ).activeOrganizationId;
          await resolveAuthenticatedActor({
            userId: newSession.user.id,
            activeOrganizationId: currentActiveOrgId,
            sessionToken: newSession.session.token,
          });
        }
      }),
    },
    plugins: [
      twoFactor({
        issuer: env.APP_NAME,
        backupCodeOptions: {
          amount: 10,
          length: 10,
          storeBackupCodes: 'encrypted',
        },
        schema: {
          user: {
            fields: {
              twoFactorEnabled: 'mfaEnabled',
            },
          },
        },
      }),
      organization({
        roles: {
          OWNER: ownerAc,
          LEAD_AUDITOR: memberAc,
          AUDITOR: memberAc,
          VIEWER: memberAc,
          AUDITEE_RESPONDER: memberAc,
        },
        creatorRole: 'OWNER',
        invitationExpiresIn: INVITATION_EXPIRES_IN_SECONDS,
        schema: {
          organization: {
            modelName: 'organization',
          },
          member: {
            modelName: 'membership',
            fields: {
              organizationId: 'orgId',
            },
          },
          invitation: {
            modelName: 'invitation',
            fields: {
              organizationId: 'orgId',
            },
          },
        },
        organizationHooks: {
          async beforeCreateOrganization({ organization: orgData }) {
            return {
              data: {
                ...orgData,
                settings: OrgSettingsSchema.parse({}),
              },
            };
          },
          async afterCreateOrganization({ organization: createdOrg }) {
            await ensureOrganizationBootstrap(createdOrg.id);
          },
        },
      }),
      bearer(),
      nextCookies(),
    ],
  });
}

export type AuthInstance = ReturnType<typeof createAuthInstance>;

let cachedAuth: AuthInstance | null = null;
let cachedDatabaseUrl: string | null = null;

export function getAuth(): AuthInstance {
  const currentDbUrl = process.env.DATABASE_URL ?? '';
  if (cachedAuth === null || cachedDatabaseUrl !== currentDbUrl) {
    cachedAuth = createAuthInstance();
    cachedDatabaseUrl = currentDbUrl;
  }
  return cachedAuth;
}

export function resetAuthForTesting(): void {
  cachedAuth = null;
  cachedDatabaseUrl = null;
}
