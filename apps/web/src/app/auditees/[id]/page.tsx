import { notFound, redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { AuditeeDetailClient } from '../../../components/targets/AuditeeDetailClient';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import { getAuditeeDetailOrNullForOrg } from '../../../server/services/targets';
import { requirePageSession } from '../../../server/session';

export interface AuditeeDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

export default async function AuditeeDetailPage({ params }: AuditeeDetailPageProps) {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'auditee.view')) {
    redirect('/');
  }

  const { id } = await params;
  const detail = await getAuditeeDetailOrNullForOrg(
    actor.organization.id,
    id,
    actor.membership.role,
    actor.user.id,
  );
  if (!detail) {
    notFound();
  }

  const canManageAuditee = can(actor.membership.role, 'auditee.manage');
  const canManageTargets = can(actor.membership.role, 'target.manage');

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="auditees"
      />

      <main className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
        <AuditeeDetailClient
          initialAuditee={detail.auditee}
          initialTargets={detail.targets}
          initialAudits={detail.audits}
          canManageAuditee={canManageAuditee}
          canManageTargets={canManageTargets}
        />
      </main>
    </div>
  );
}
