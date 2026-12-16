import { redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { FrameworkCatalogPanel } from '../../components/templates/FrameworkCatalogPanel';
import { TemplateLibraryClient } from '../../components/templates/TemplateLibraryClient';
import { WorkspaceHeader } from '../../components/workspace/WorkspaceHeader';
import { env } from '../../env';
import { listVisibleFrameworksForOrg } from '../../server/services/audits';
import { listTemplatesForOrg } from '../../server/services/templates';
import { requirePageSession } from '../../server/session';

export default async function TemplatesPage() {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'template.view')) {
    redirect('/');
  }

  const [{ templates }, { frameworks }] = await Promise.all([
    listTemplatesForOrg(actor.organization.id),
    listVisibleFrameworksForOrg(actor.organization.id),
  ]);
  const canEditTemplates = can(actor.membership.role, 'template.edit');
  const canImportFrameworks = can(actor.membership.role, 'framework.import');

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="templates"
      />

      <main className="mx-auto max-w-5xl space-y-8 px-6 py-10">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">Template library</h1>
          <p className="mt-1 text-sm text-slate-600">
            Browse built-in security checklists, clone and customize organization versions, or
            import and export YAML templates.
          </p>
        </div>

        <TemplateLibraryClient initialTemplates={templates} canEditTemplates={canEditTemplates} />

        <FrameworkCatalogPanel
          initialFrameworks={frameworks}
          canImportFrameworks={canImportFrameworks}
        />
      </main>
    </div>
  );
}
