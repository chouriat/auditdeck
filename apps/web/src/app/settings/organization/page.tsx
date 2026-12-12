import { redirect } from 'next/navigation';

import { can } from '@auditdeck/core';

import { OrgMembersPanel } from '../../../components/org/OrgMembersPanel';
import { OrgSettingsForm } from '../../../components/org/OrgSettingsForm';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import {
  getOrganizationSettings,
  listOrganizationMembersAndInvitations,
} from '../../../server/services/org';
import { requirePageSession } from '../../../server/session';

export default async function OrganizationSettingsPage() {
  const actor = await requirePageSession();
  if (!can(actor.membership.role, 'org.settings.view')) {
    redirect('/');
  }

  const [orgData, membersData] = await Promise.all([
    getOrganizationSettings(actor.organization.id),
    listOrganizationMembersAndInvitations(actor.organization.id),
  ]);

  const canEditSettings = can(actor.membership.role, 'org.settings.update');
  const canManageMembers = can(actor.membership.role, 'member.manage');

  return (
    <div className="min-h-screen bg-slate-50">
      <WorkspaceHeader
        appName={env.APP_NAME}
        organizationName={actor.organization.name}
        userName={actor.user.name}
        userEmail={actor.user.email}
        role={actor.membership.role}
        mfaEnabled={actor.user.mfaEnabled}
        activeNav="organization-settings"
      />

      <main className="mx-auto max-w-5xl space-y-8 px-6 py-10">
        <div>
          <h1 className="text-2xl font-semibold tracking-tight text-slate-900">
            Organization settings
          </h1>
          <p className="mt-1 text-sm text-slate-600">
            Workspace slug: <code className="font-mono text-xs">{orgData.organization.slug}</code>
          </p>
        </div>

        <OrgSettingsForm initialSettings={orgData.settings} canEdit={canEditSettings} />

        <OrgMembersPanel
          initialMembers={membersData.members}
          initialInvitations={membersData.invitations}
          currentUserId={actor.user.id}
          canManage={canManageMembers}
        />
      </main>
    </div>
  );
}
