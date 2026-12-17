import { notFound, redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { TemplateDetailClient } from '../../../components/templates/TemplateDetailClient';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import {
  getTemplateDetailOrNullForOrg,
  listTemplatesForOrg,
  listVisibleFrameworkCatalogSummaryForOrg,
} from '../../../server/services/templates';
import { requirePageSession } from '../../../server/session';

export interface TemplateDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
  readonly searchParams?: Promise<{ readonly version?: string | string[] }>;
}

function parseOptionalVersionQuery(raw: string | string[] | undefined): number | undefined {
  const value = Array.isArray(raw) ? raw[0] : raw;
  if (!value) {
    return undefined;
  }
  const num = Number(value);
  return Number.isInteger(num) && num >= 1 ? num : undefined;
}

export default async function TemplateDetailPage({
  params,
  searchParams,
}: TemplateDetailPageProps) {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'template.view')) {
    redirect('/');
  }

  const [{ id }, resolvedSearch] = await Promise.all([
    params,
    searchParams ?? Promise.resolve<{ readonly version?: string | string[] }>({}),
  ]);
  const requestedVersion = parseOptionalVersionQuery(resolvedSearch.version);

  const [detail, { templates }, frameworks] = await Promise.all([
    getTemplateDetailOrNullForOrg(actor.organization.id, id, requestedVersion),
    listTemplatesForOrg(actor.organization.id),
    listVisibleFrameworkCatalogSummaryForOrg(actor.organization.id),
  ]);

  if (!detail) {
    notFound();
  }

  const canEditTemplates = can(actor.membership.role, 'template.edit');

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

      <main className="mx-auto max-w-7xl px-4 py-10 sm:px-6 lg:px-8">
        <TemplateDetailClient
          initialTemplate={detail.template}
          initialActiveVersion={detail.activeVersion}
          allTemplateKeys={templates.map((tpl) => tpl.key)}
          availableFrameworks={frameworks}
          canEditTemplates={canEditTemplates}
        />
      </main>
    </div>
  );
}
