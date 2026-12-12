import { redirect } from 'next/navigation';

import { AuthShell } from '../../../components/auth/AuthShell';
import { MfaVerifyForm } from '../../../components/auth/MfaVerifyForm';
import { env } from '../../../env';
import { getPageSession, isMfaSetupRequired } from '../../../server/session';

export default async function MfaVerifyPage() {
  const actor = await getPageSession();
  if (actor) {
    redirect(isMfaSetupRequired(actor) ? '/mfa/setup' : '/');
  }

  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Two-factor verification"
      description="Enter a 6-digit code from your authenticator app or a single-use recovery code."
    >
      <MfaVerifyForm />
    </AuthShell>
  );
}
