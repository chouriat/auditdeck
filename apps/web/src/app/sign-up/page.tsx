import { redirect } from 'next/navigation';

import { AuthShell } from '../../components/auth/AuthShell';
import { SignUpForm } from '../../components/auth/SignUpForm';
import { env } from '../../env';
import { getPageSession, isMfaSetupRequired } from '../../server/session';

export default async function SignUpPage() {
  const actor = await getPageSession();
  if (actor) {
    redirect(isMfaSetupRequired(actor) ? '/mfa/setup' : '/');
  }

  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Create your workspace"
      description="Start a multi-tenant security audit workspace with TOTP multi-factor protection."
    >
      <SignUpForm />
    </AuthShell>
  );
}
