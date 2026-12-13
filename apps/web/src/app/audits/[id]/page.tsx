import { notFound } from 'next/navigation';

import { can } from '@auditdeck/core';

import { AuditWorkspaceClient } from '../../../components/audits/workspace/AuditWorkspaceClient';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import { getAuditDetailOrNullForOrg, listAuditItemsForOrg } from '../../../server/services/audits';
import { requirePageSession } from '../../../server/session';

export interface AuditDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

export default async function AuditDetailPage({ params }: AuditDetailPageProps) {
  const actor = await requirePageSession();
  const { id } = await params;

  const detail = await getAuditDetailOrNullForOrg({
    orgId: actor.organization.id,
    auditId: id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  if (!detail) {
    notFound();
  }

  const { items } = await listAuditItemsForOrg({
    orgId: actor.organization.id,
    auditId: detail.audit.id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  const isAssignedInAssignees = detail.audit.assignees.some((u) => u.id === actor.user.id);
  const isLeadOrAssigned = detail.audit.lead.id === actor.user.id || isAssignedInAssignees;
  const canUpdateItems = can(actor.membership.role, 'item.update', {
    isAssignedToAudit: isAssignedInAssignees,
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
        activeNav="audits"
      />

      <main className="mx-auto max-w-7xl px-4 py-8 sm:px-6">
        <AuditWorkspaceClient
          audit={detail.audit}
          profile={detail.profile}
          initialItems={items}
          currentUser={{
            id: actor.user.id,
            name: actor.user.name,
          }}
          isAssignedToAudit={isLeadOrAssigned}
          canUpdateItems={canUpdateItems}
        />
      </main>
    </div>
  );
}
