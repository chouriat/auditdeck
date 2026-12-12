import 'server-only';

import { betterAuth } from 'better-auth';
import { createAuthMiddleware } from 'better-auth/api';
import { nextCookies } from 'better-auth/next-js';
import { bearer } from 'better-auth/plugins/bearer';
import { organization } from 'better-auth/plugins/organization';
import { memberAc, ownerAc } from 'better-auth/plugins/organization/access';
import { twoFactor } from 'better-auth/plugins/two-factor';

import { ActivityAction, OrgSettingsSchema } from '@auditdeck/core';
import {
  bootstrapOrganizationForNewUser,
  ensureOrganizationBootstrap,
  getBetterAuthDatabaseAdapter,
  resolveAuthenticatedActor,
  setSessionActiveOrganization,
} from '@auditdeck/db';

import { env } from '../env';
import { recordUserAuthActivity } from './activity-log';
import { buildPasswordResetEmail, getEmailSender } from './email';
import { extractClientIp } from './rate-limit';
import { BETTER_AUTH_COOKIE_PREFIX, buildAllowedAppOrigins } from './security-headers';

/** Password-reset single-use token lifetime: 30 minutes (FR-4). */
export const PASSWORD_RESET_EXPIRES_IN_SECONDS = 30 * 60;

/** Organization invite lifetime: 7 days (FR-3). */
export const INVITATION_EXPIRES_IN_SECONDS = 60 * 60 * 24 * 7;

/** Minimum password length enforced across sign-up and password reset (FR-1 / NFR-1). */
export const MIN_PASSWORD_LENGTH = 12;

function extractHookClientIp(ctx: {
  readonly request?: Request | undefined;
  readonly headers?: Headers | undefined;
}): string | null {
  const hdrs = ctx.request?.headers ?? ctx.headers;
  return hdrs ? extractClientIp(hdrs) : null;
}

function createAuthInstance() {
  const useSecureCookies = env.BETTER_AUTH_URL.startsWith('https://');
  const trustedOrigins = [
    ...buildAllowedAppOrigins(env.APP_URL, env.NODE_ENV, [env.BETTER_AUTH_URL]),
  ];

  return betterAuth({
    appName: env.APP_NAME,
    baseURL: env.BETTER_AUTH_URL,
    secret: env.BETTER_AUTH_SECRET,
    trustedOrigins,
    database: getBetterAuthDatabaseAdapter(),
    rateLimit: {
      // Rate limiting is enforced by AuditDeck's token-bucket RateLimiter (FR-5 / PLAN 2.3 / 2.4)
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
      async onPasswordReset({ user }, request) {
        await recordUserAuthActivity({
          userId: user.id,
          action: ActivityAction.AUTH_PASSWORD_RESET_COMPLETED,
          clientIp: request ? extractClientIp(request.headers) : null,
        });
      },
    },
    advanced: {
      cookiePrefix: BETTER_AUTH_COOKIE_PREFIX,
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

        const clientIp = extractHookClientIp(ctx);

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
          await recordUserAuthActivity({
            userId: newSession.user.id,
            orgIds: [bootstrapped.organization.id],
            action: ActivityAction.AUTH_SIGN_UP,
            clientIp,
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

          // For a user with MFA, the password step only issues a two-factor challenge (the
          // twoFactor plugin's after-hook deletes this session), so it is not a login yet. That
          // success is recorded by `/two-factor/verify-*` in auth-http.ts with mfaVerified: true.
          const sessionUser = newSession.user as {
            readonly twoFactorEnabled?: boolean | null;
            readonly mfaEnabled?: boolean | null;
          };
          const passwordStepNeedsMfa =
            sessionUser.twoFactorEnabled === true || sessionUser.mfaEnabled === true;
          if (ctx.path === '/sign-in/email' && !passwordStepNeedsMfa) {
            await recordUserAuthActivity({
              userId: newSession.user.id,
              action: ActivityAction.AUTH_LOGIN_SUCCEEDED,
              clientIp,
              meta: { mfaVerified: false },
            });
          }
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
