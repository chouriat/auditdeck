import { redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { NewAuditWizardClient } from '../../../components/audits/NewAuditWizardClient';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import {
  getAuditProfilesConfig,
  listVisibleFrameworksForOrg,
  listWizardTemplatesForOrg,
} from '../../../server/services/audits';
import { listAuditeesForOrg, listTargetsForOrg } from '../../../server/services/targets';
import { requirePageSession } from '../../../server/session';

export default async function NewAuditPage() {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'audit.create')) {
    redirect('/');
  }

  const [{ config }, { auditees }, { targets }, templates, { frameworks }] = await Promise.all([
    getAuditProfilesConfig(),
    listAuditeesForOrg(actor.organization.id),
    listTargetsForOrg(actor.organization.id),
    listWizardTemplatesForOrg(actor.organization.id),
    listVisibleFrameworksForOrg(actor.organization.id),
  ]);

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="new-audit"
      />

      <main className="mx-auto max-w-5xl space-y-6 px-6 py-10">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">New audit</h1>
          <p className="mt-1 text-sm text-slate-600">
            Configure audit type, auditee and targets, engagement details, checklist templates, and
            authorized scope.
          </p>
        </div>

        <NewAuditWizardClient
          profilesConfig={config}
          initialAuditees={auditees}
          initialTargets={targets}
          templates={templates}
          frameworks={frameworks}
        />
      </main>
    </div>
  );
}
