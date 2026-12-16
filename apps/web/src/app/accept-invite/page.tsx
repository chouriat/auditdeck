import Link from 'next/link';

import { AuthShell } from '../../components/auth/AuthShell';
import { AcceptInviteCard } from '../../components/org/AcceptInviteCard';
import { env } from '../../env';
import { formatRoleLabel, inspectInvitationByToken } from '../../server/services/org';
import { getPageSession } from '../../server/session';

export default async function AcceptInvitePage({
  searchParams,
}: {
  readonly searchParams?: Promise<Record<string, string | string[] | undefined>>;
}) {
  const resolvedSearch = searchParams ? await searchParams : {};
  const rawToken =
    typeof resolvedSearch['token'] === 'string' ? resolvedSearch['token'].trim() : '';

  const [inspected, actor] = await Promise.all([
    inspectInvitationByToken(rawToken),
    getPageSession(),
  ]);

  if (!inspected.valid) {
    const statusMessage =
      inspected.reason === 'expired'
        ? 'This invitation has expired (invitations are valid for 7 days). Ask your organization owner to send a new invite.'
        : inspected.reason === 'already_used'
          ? 'This invitation has already been accepted. Sign in to access your workspace.'
          : 'This invitation link is invalid or has been revoked.';

    return (
      <AuthShell
        appName={env.APP_NAME}
        title="Organization invitation"
        description="Join an existing audit workspace."
      >
        <div className="space-y-4">
          <div
            role="alert"
            className="flex items-start gap-2 rounded-lg border border-red-300 bg-red-50 px-3.5 py-2.5 text-sm text-red-900"
          >
            <span aria-hidden="true" className="font-bold">
              !
            </span>
            <span>{statusMessage}</span>
          </div>
          <p className="text-center text-sm text-slate-600">
            <Link
              href="/sign-in"
              className="font-medium text-slate-900 underline underline-offset-2 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Go to sign in
            </Link>
          </p>
        </div>
      </AuthShell>
    );
  }

  return (
    <AuthShell
      appName={env.APP_NAME}
      title={`Join ${inspected.invitation.organizationName}`}
      description="Accept your organization invitation to access the workspace."
    >
      <AcceptInviteCard
        token={rawToken}
        organizationName={inspected.invitation.organizationName}
        email={inspected.invitation.email}
        role={inspected.invitation.role}
        roleLabel={formatRoleLabel(inspected.invitation.role)}
        inviterName={inspected.invitation.inviterName}
        mfaRequiredOnJoin={inspected.invitation.mfaRequiredOnJoin}
        signedInEmail={actor?.user.email ?? null}
        auditTitle={inspected.invitation.auditTitle}
      />
    </AuthShell>
  );
}
