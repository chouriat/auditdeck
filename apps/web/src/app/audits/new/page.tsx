import { notFound, redirect } from 'next/navigation';

import { AuditObjectiveSchema, can, type AuditObjective } from '@auditdeck/core';

import { NewAuditWizardClient } from '../../../components/audits/NewAuditWizardClient';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import {
  getAuditProfilesConfig,
  listVisibleFrameworksForOrg,
  listWizardTemplatesForOrg,
} from '../../../server/services/audits';
import { getFollowUpDetailOrNullForOrg } from '../../../server/services/follow-ups';
import { listAuditeesForOrg, listTargetsForOrg } from '../../../server/services/targets';
import { requirePageSession } from '../../../server/session';

export interface NewAuditPageProps {
  readonly searchParams?: Promise<{
    readonly followUpId?: string | readonly string[] | undefined;
    readonly objective?: string | readonly string[] | undefined;
  }>;
}

export default async function NewAuditPage({ searchParams }: NewAuditPageProps) {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'audit.create')) {
    redirect('/');
  }

  const resolvedSearchParams = searchParams ? await searchParams : undefined;
  const rawFollowUpId = resolvedSearchParams?.followUpId;
  const followUpId =
    typeof rawFollowUpId === 'string' && rawFollowUpId.trim().length > 0
      ? rawFollowUpId.trim()
      : null;

  const rawObjective = resolvedSearchParams?.objective;
  const parsedObjective =
    typeof rawObjective === 'string' ? AuditObjectiveSchema.safeParse(rawObjective.trim()) : null;
  const initialObjective: AuditObjective | undefined =
    parsedObjective && parsedObjective.success ? parsedObjective.data : undefined;

  const [{ config }, { auditees }, { targets }, templates, { frameworks }, followUpDetail] =
    await Promise.all([
      getAuditProfilesConfig(),
      listAuditeesForOrg(actor.organization.id),
      listTargetsForOrg(actor.organization.id),
      listWizardTemplatesForOrg(actor.organization.id),
      listVisibleFrameworksForOrg(actor.organization.id),
      followUpId
        ? getFollowUpDetailOrNullForOrg({
            orgId: actor.organization.id,
            followUpId,
            actorRole: actor.membership.role,
            actorUserId: actor.user.id,
          })
        : Promise.resolve(null),
    ]);

  if (followUpId !== null && followUpDetail === null) {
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
        activeNav="new-audit"
      />

      <main className="mx-auto max-w-7xl space-y-6 px-4 py-10 sm:px-6 lg:px-8">
        <div>
          <h1 className="text-3xl text-slate-900 sm:text-4xl">
            {followUpDetail ? 'Start follow-up audit' : 'New audit'}
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            {followUpDetail
              ? 'Pre-filled from your scheduled follow-up with the same target(s) and failed items from the prior audit highlighted.'
              : 'Configure audit type, auditee and targets, engagement details, checklist templates, and authorized scope.'}
          </p>
        </div>

        <NewAuditWizardClient
          profilesConfig={config}
          initialAuditees={auditees}
          initialTargets={targets}
          templates={templates}
          frameworks={frameworks}
          followUpDetail={followUpDetail ?? undefined}
          initialObjective={initialObjective}
          scanSourceIp={env.SCAN_SOURCE_IP ?? null}
        />
      </main>
    </div>
  );
}
