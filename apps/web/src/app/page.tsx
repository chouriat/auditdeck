import Link from 'next/link';
import { redirect } from 'next/navigation';

import {
  AuditObjectiveSchema,
  AuditPartySchema,
  AuditStatusSchema,
  can,
  type DashboardQuery,
} from '@auditdeck/core';

import { DashboardOverviewClient } from '../components/dashboard/DashboardOverviewClient';
import { ViewerPortalOverviewClient } from '../components/portal/ViewerPortalOverviewClient';
import { ResponderPortalOverviewClient } from '../components/responder/ResponderPortalOverviewClient';
import { WorkspaceHeader } from '../components/workspace/WorkspaceHeader';
import { env } from '../env';
import { getDashboardForOrg } from '../server/services/dashboard';
import { getResponderPortalOverviewForOrg } from '../server/services/evidence-requests';
import { getViewerPortalOverviewForOrg } from '../server/services/portal';
import { getPageSession, isMfaSetupRequired } from '../server/session';

export interface HomePageProps {
  readonly searchParams?: Promise<{
    readonly party?: string | readonly string[] | undefined;
    readonly objective?: string | readonly string[] | undefined;
    readonly status?: string | readonly string[] | undefined;
    readonly q?: string | readonly string[] | undefined;
  }>;
}

function firstStringParam(value: string | readonly string[] | undefined): string | undefined {
  if (typeof value === 'string') {
    return value;
  }
  return undefined;
}

function parseSafeDashboardSearchParams(
  raw:
    | {
        readonly party?: string | readonly string[] | undefined;
        readonly objective?: string | readonly string[] | undefined;
        readonly status?: string | readonly string[] | undefined;
        readonly q?: string | readonly string[] | undefined;
      }
    | undefined,
): DashboardQuery {
  if (!raw) {
    return {};
  }
  const partyParsed = AuditPartySchema.safeParse(firstStringParam(raw.party));
  const objectiveParsed = AuditObjectiveSchema.safeParse(firstStringParam(raw.objective));
  const statusParsed = AuditStatusSchema.safeParse(firstStringParam(raw.status));
  const rawQ = firstStringParam(raw.q)?.trim();
  const q = rawQ && rawQ.length > 0 && rawQ.length <= 200 ? rawQ : undefined;

  return {
    ...(partyParsed.success ? { party: partyParsed.data } : {}),
    ...(objectiveParsed.success ? { objective: objectiveParsed.data } : {}),
    ...(statusParsed.success ? { status: statusParsed.data } : {}),
    ...(q !== undefined ? { q } : {}),
  };
}

export default async function HomePage({ searchParams }: HomePageProps) {
  const actor = await getPageSession();
  if (actor && isMfaSetupRequired(actor)) {
    redirect('/mfa/setup');
  }

  if (!actor) {
    return (
      <main className="mx-auto flex min-h-screen max-w-3xl flex-col justify-center px-6 py-16">
        <div className="flex flex-wrap items-center justify-between gap-4">
          <div>
            <h1 className="text-3xl font-semibold tracking-tight">{env.APP_NAME}</h1>
            <p className="mt-2 text-base text-slate-600">
              Security audit workspace for websites, web APIs, and mobile applications.
            </p>
          </div>

          <div className="flex items-center gap-3">
            <Link
              href="/sign-in"
              className="inline-flex items-center justify-center rounded-lg border border-slate-300 bg-white px-4 py-2 text-sm font-medium text-slate-800 hover:bg-slate-50 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Sign in
            </Link>
            <Link
              href="/sign-up"
              className="inline-flex items-center justify-center rounded-lg bg-slate-900 px-4 py-2 text-sm font-semibold text-white hover:bg-slate-800 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
            >
              Create account
            </Link>
          </div>
        </div>
      </main>
    );
  }

  if (actor.membership.role === 'VIEWER') {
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

  if (actor.membership.role === 'AUDITEE_RESPONDER') {
    const responderOverview = await getResponderPortalOverviewForOrg({
      orgId: actor.organization.id,
      actor,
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

        <ResponderPortalOverviewClient initialOverview={responderOverview} />
      </div>
    );
  }

  if (!can(actor.membership.role, 'dashboard.view')) {
    return (
      <div className="min-h-screen bg-slate-50">
        <WorkspaceHeader
          appName={env.APP_NAME}
          organizationName={actor.organization.name}
          userName={actor.user.name}
          userEmail={actor.user.email}
          role={actor.membership.role}
          mfaEnabled={actor.user.mfaEnabled}
          activeNav="dashboard"
        />
        <main className="mx-auto max-w-3xl px-6 py-16">
          <section className="rounded-xl border border-slate-200 bg-white p-8 text-center shadow-xs">
            <h1 className="text-xl font-semibold text-slate-900">Responder portal</h1>
            <p className="mt-2 text-sm text-slate-700">
              Your account is scoped to assigned audit responses rather than the organization
              dashboard.
            </p>
          </section>
        </main>
      </div>
    );
  }

  const resolvedSearchParams = searchParams ? await searchParams : undefined;
  const dashboardQuery = parseSafeDashboardSearchParams(resolvedSearchParams);
  const initialDashboard = await getDashboardForOrg({
    orgId: actor.organization.id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
    query: dashboardQuery,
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
        activeNav="dashboard"
      />

      <DashboardOverviewClient
        userName={actor.user.name}
        role={actor.membership.role}
        canCreateAudit={can(actor.membership.role, 'audit.create')}
        canViewAuditees={can(actor.membership.role, 'auditee.view')}
        canViewTemplates={can(actor.membership.role, 'template.view')}
        canViewOrgSettings={can(actor.membership.role, 'org.settings.view')}
        initialDashboard={initialDashboard}
      />
    </div>
  );
}
