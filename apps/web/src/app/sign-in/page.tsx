import { redirect } from 'next/navigation';

import { AuthShell } from '../../components/auth/AuthShell';
import { SignInForm } from '../../components/auth/SignInForm';
import { env } from '../../env';
import { getPageSession, isMfaSetupRequired } from '../../server/session';

export default async function SignInPage() {
  const actor = await getPageSession();
  if (actor) {
    redirect(isMfaSetupRequired(actor) ? '/mfa/setup' : '/');
  }

  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Sign in"
      description={`Sign in to your ${env.APP_NAME} organization workspace.`}
    >
      <SignInForm />
    </AuthShell>
  );
}
