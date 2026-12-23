import { notFound } from 'next/navigation';

import { can } from '@auditdeck/core';
import { formatDisplayReportTitle } from '@auditdeck/report';

import { ReportWorkspacePanel } from '../../../../components/audits/workspace/ReportWorkspacePanel';
import { WorkspaceHeader } from '../../../../components/workspace/WorkspaceHeader';
import { env } from '../../../../env';
import { previewAuditReportOrNullForOrg } from '../../../../server/services/reports';
import { requirePageSession } from '../../../../server/session';

export interface AuditReportPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

export default async function AuditReportPage({ params }: AuditReportPageProps) {
  const actor = await requirePageSession();
  const { id } = await params;

  const initialPreview = await previewAuditReportOrNullForOrg({
    orgId: actor.organization.id,
    auditId: id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  if (!initialPreview) {
    notFound();
  }

  const canPublishRole = can(actor.membership.role, 'audit.publish');
  const canManageSharing = can(actor.membership.role, 'shareLink.manage');
  const canManageFollowUps = can(actor.membership.role, 'followUp.manage');
  const canCreateAudit = can(actor.membership.role, 'audit.create');

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="audits"
      />

      <main className="mx-auto max-w-7xl space-y-4 px-4 py-8 sm:px-6">
        <header className="space-y-1">
          <h1 className="text-3xl text-slate-900 sm:text-4xl">
            {formatDisplayReportTitle(initialPreview.model.title)}
          </h1>
          <p className="text-xs text-slate-700">
            Standalone report preview, publish readiness, and snapshot export center.
          </p>
        </header>

        <ReportWorkspacePanel
          auditId={initialPreview.auditId}
          auditStatus={initialPreview.auditStatus}
          canPublishRole={canPublishRole}
          canManageSharing={canManageSharing}
          canManageFollowUps={canManageFollowUps}
          canCreateAudit={canCreateAudit}
          initialPreview={initialPreview}
          standalonePage
        />
      </main>
    </div>
  );
}
