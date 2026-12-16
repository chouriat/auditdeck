import { notFound, redirect } from 'next/navigation';

import { ResponderAuditDetailClient } from '../../../../components/responder/ResponderAuditDetailClient';
import { WorkspaceHeader } from '../../../../components/workspace/WorkspaceHeader';
import { env } from '../../../../env';
import { getResponderPortalAuditDetailOrNullForOrg } from '../../../../server/services/evidence-requests';
import { requirePageSession } from '../../../../server/session';

export interface ResponderAuditDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

export default async function ResponderAuditDetailPage({ params }: ResponderAuditDetailPageProps) {
  const actor = await requirePageSession();
  const { id } = await params;

  if (actor.membership.role === 'VIEWER') {
    notFound();
  }

  if (actor.membership.role !== 'AUDITEE_RESPONDER') {
    redirect(`/audits/${encodeURIComponent(id)}`);
  }

  const detail = await getResponderPortalAuditDetailOrNullForOrg({
    orgId: actor.organization.id,
    auditId: id,
    actor,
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

      <ResponderAuditDetailClient initialData={detail} />
    </div>
  );
}
