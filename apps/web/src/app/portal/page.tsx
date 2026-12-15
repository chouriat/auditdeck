import { notFound } from 'next/navigation';

import { ViewerPortalOverviewClient } from '../../components/portal/ViewerPortalOverviewClient';
import { WorkspaceHeader } from '../../components/workspace/WorkspaceHeader';
import { env } from '../../env';
import { getViewerPortalOverviewForOrg } from '../../server/services/portal';
import { requirePageSession } from '../../server/session';

export default async function ViewerPortalPage() {
  const actor = await requirePageSession();

  if (actor.membership.role === 'AUDITEE_RESPONDER') {
    notFound();
  }

  const overview = await getViewerPortalOverviewForOrg({
    orgId: actor.organization.id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="portal"
      />

      <ViewerPortalOverviewClient
        userName={actor.user.name}
        role={actor.membership.role}
        initialOverview={overview}
      />
    </div>
  );
}
