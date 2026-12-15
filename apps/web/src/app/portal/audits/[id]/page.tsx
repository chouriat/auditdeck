import { notFound } from 'next/navigation';

import { ViewerPortalAuditDetailClient } from '../../../../components/portal/ViewerPortalAuditDetailClient';
import { WorkspaceHeader } from '../../../../components/workspace/WorkspaceHeader';
import { env } from '../../../../env';
import { getViewerPortalAuditDetailOrNullForOrg } from '../../../../server/services/portal';
import { requirePageSession } from '../../../../server/session';

export interface ViewerPortalAuditDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

export default async function ViewerPortalAuditDetailPage({
  params,
}: ViewerPortalAuditDetailPageProps) {
  const actor = await requirePageSession();
  const { id } = await params;

  const detail = await getViewerPortalAuditDetailOrNullForOrg({
    orgId: actor.organization.id,
    auditId: id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  if (!detail) {
    notFound();
  }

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

      <ViewerPortalAuditDetailClient initialDetail={detail} />
    </div>
  );
}
