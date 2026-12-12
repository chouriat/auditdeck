import { AuthShell } from '../../../components/auth/AuthShell';
import { MfaSetupPanel } from '../../../components/auth/MfaSetupPanel';
import { SignOutButton } from '../../../components/auth/SignOutButton';
import { env } from '../../../env';
import { isRoleRequiringMfa, requirePageSession } from '../../../server/session';

export default async function MfaSetupPage() {
  const actor = await requirePageSession({ allowWithoutMfa: true });
  const mfaRequired = isRoleRequiringMfa(actor.membership.role);

  return (
    <AuthShell
      appName={env.APP_NAME}
      title="Multi-factor authentication"
      description="Protect vulnerability and audit data with a TOTP authenticator app and 10 single-use recovery codes."
      headerAction={<SignOutButton variant="subtle" />}
    >
      <MfaSetupPanel
        userEmail={actor.user.email}
        organizationName={actor.organization.name}
        role={actor.membership.role}
        initialMfaEnabled={actor.user.mfaEnabled}
        mfaRequired={mfaRequired}
      />
    </AuthShell>
  );
}
