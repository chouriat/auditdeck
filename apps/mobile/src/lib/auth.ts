/**
 * Cookie-free sign-in against Better Auth (PLAN 9.1). The server side is
 * `apps/web/src/server/mobile-auth.ts`: requests carry `X-AuditDeck-Client: mobile`, responses
 * never set cookies, and the two-factor challenge travels in a header.
 */
export const MOBILE_CLIENT_HEADERS = Object.freeze({ 'X-AuditDeck-Client': 'mobile' });

export type SignInOutcome =
  | { readonly kind: 'signed_in'; readonly token: string }
  | { readonly kind: 'two_factor'; readonly challengeToken: string };

export class AuthError extends Error {
  public constructor(
    public readonly status: number | null,
    message: string,
  ) {
    super(message);
    this.name = 'AuthError';
  }
}

export interface AuthClientOptions {
  /** Origin of the AuditDeck server, e.g. `https://auditdeck.org`. */
  readonly serverUrl: string;
  readonly fetchImpl?: typeof fetch;
}

interface AuthJson {
  readonly token?: unknown;
  readonly twoFactorRedirect?: unknown;
  readonly challengeToken?: unknown;
  readonly message?: unknown;
  readonly error?: { readonly message?: unknown } | null;
}

function readMessage(body: AuthJson | null, status: number): string {
  const raw =
    (typeof body?.error?.message === 'string' && body.error.message) ||
    (typeof body?.message === 'string' && body.message) ||
    '';
  if (status === 429) {
    return raw || 'Too many attempts. Please wait a moment and try again.';
  }
  if (status === 401 || status === 403) {
    return raw || 'The email, password or code is not correct.';
  }
  return raw || 'Sign-in failed. Please try again.';
}

export function createAuthClient(options: AuthClientOptions) {
  const base = options.serverUrl.replace(/\/+$/, '');
  const fetchImpl = options.fetchImpl ?? ((...args: Parameters<typeof fetch>) => fetch(...args));

  async function post(
    path: string,
    body: unknown,
    extraHeaders?: Readonly<Record<string, string>>,
  ): Promise<{ status: number; body: AuthJson | null }> {
    let response: Response;
    try {
      response = await fetchImpl(`${base}/api/auth${path}`, {
        method: 'POST',
        credentials: 'omit',
        headers: {
          Accept: 'application/json',
          'Content-Type': 'application/json',
          ...MOBILE_CLIENT_HEADERS,
          ...extraHeaders,
        },
        body: JSON.stringify(body),
      });
    } catch {
      throw new AuthError(null, 'Cannot reach the server. Check your connection and try again.');
    }
    const parsed = await response.json().then(
      (value: unknown) => value as AuthJson,
      () => null,
    );
    if (!response.ok) {
      throw new AuthError(response.status, readMessage(parsed, response.status));
    }
    return { status: response.status, body: parsed };
  }

  function readToken(body: AuthJson | null): string {
    if (typeof body?.token === 'string' && body.token.length > 0) {
      return body.token;
    }
    throw new AuthError(null, 'The server did not return a session.');
  }

  return {
    async signIn(email: string, password: string): Promise<SignInOutcome> {
      const { body } = await post('/sign-in/email', { email: email.trim(), password });
      if (body?.twoFactorRedirect === true) {
        if (typeof body.challengeToken !== 'string' || body.challengeToken.length === 0) {
          throw new AuthError(null, 'The server did not return a two-factor challenge.');
        }
        return { kind: 'two_factor', challengeToken: body.challengeToken };
      }
      return { kind: 'signed_in', token: readToken(body) };
    },

    async verifyTotp(challengeToken: string, code: string): Promise<string> {
      const { body } = await post(
        '/two-factor/verify-totp',
        { code: code.replace(/\s+/g, '') },
        { 'X-AuditDeck-Two-Factor-Token': challengeToken },
      );
      return readToken(body);
    },

    async verifyBackupCode(challengeToken: string, code: string): Promise<string> {
      const { body } = await post(
        '/two-factor/verify-backup-code',
        { code: code.trim() },
        { 'X-AuditDeck-Two-Factor-Token': challengeToken },
      );
      return readToken(body);
    },

    /** Revokes the session on the server. Never throws: local sign-out proceeds regardless. */
    async signOut(token: string): Promise<void> {
      try {
        await post('/sign-out', {}, { Authorization: `Bearer ${token}` });
      } catch {
        // Offline or already revoked: the token is deleted from the device either way.
      }
    },
  };
}

export type AuthClient = ReturnType<typeof createAuthClient>;
