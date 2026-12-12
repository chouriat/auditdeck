import { redirect } from 'next/navigation';

import { AuthShell } from '../../../components/auth/AuthShell';
import { MfaVerifyForm } from '../../../components/auth/MfaVerifyForm';
import { env } from '../../../env';
import { getPageSession, isMfaSetupRequired } from '../../../server/session';

function sanitizeRelativeRedirectPath(raw: string | undefined): string {
  if (!raw) {
    return '/';
  }
  const trimmed = raw.trim();
  if (!trimmed.startsWith('/') || trimmed.startsWith('//') || trimmed.startsWith('/\\')) {
    return '/';
  }
  return trimmed;
}

export default async function MfaVerifyPage({
  searchParams,
}: {
  readonly searchParams?: Promise<Record<string, string | string[] | undefined>>;
}) {
  const resolvedSearch = searchParams ? await searchParams : {};
  const rawNext = typeof resolvedSearch['next'] === 'string' ? resolvedSearch['next'] : undefined;
  const redirectTo = sanitizeRelativeRedirectPath(rawNext);

  const actor = await getPageSession();
  if (actor) {
    redirect(isMfaSetupRequired(actor) ? '/mfa/setup' : redirectTo);
  }

  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Two-factor verification"
      description="Enter a 6-digit code from your authenticator app or a single-use recovery code."
    >
      <MfaVerifyForm redirectTo={redirectTo} />
    </AuthShell>
  );
}
