import { redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { AuditeesDirectoryClient } from '../../components/targets/AuditeesDirectoryClient';
import { WorkspaceHeader } from '../../components/workspace/WorkspaceHeader';
import { env } from '../../env';
import { listAuditeesForOrg, listTargetsForOrg } from '../../server/services/targets';
import { requirePageSession } from '../../server/session';

export default async function AuditeesPage() {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'auditee.view')) {
    redirect('/');
  }

  const [{ auditees }, { targets }] = await Promise.all([
    listAuditeesForOrg(actor.organization.id),
    listTargetsForOrg(actor.organization.id),
  ]);

  const canManageAuditees = can(actor.membership.role, 'auditee.manage');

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

      <main className="mx-auto max-w-5xl space-y-8 px-6 py-10">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Auditees &amp; targets
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Manage your own organization, suppliers, clients, and the systems or scopes you audit.
          </p>
        </div>

        <AuditeesDirectoryClient
          initialAuditees={auditees}
          initialTargets={targets}
          canManageAuditees={canManageAuditees}
        />
      </main>
    </div>
  );
}
