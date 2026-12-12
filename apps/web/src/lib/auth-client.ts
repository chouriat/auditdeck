'use client';

import { organizationClient, twoFactorClient } from 'better-auth/client/plugins';
import { createAuthClient } from 'better-auth/react';

export const authClient = createAuthClient({
  plugins: [twoFactorClient(), organizationClient()],
});

/**
 * Extracts the Base32 TOTP secret parameter from an `otpauth://totp/...` URI
 * for accessible manual entry alongside QR code scanning.
 */
export function extractTotpSecret(totpUri: string): string | null {
  try {
    const parsed = new URL(totpUri);
    if (parsed.protocol !== 'otpauth:') {
      return null;
    }
    const secret = parsed.searchParams.get('secret')?.trim();
    return secret && secret.length > 0 ? secret : null;
  } catch {
    return null;
  }
}
