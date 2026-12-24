import Link from 'next/link';
import { notFound } from 'next/navigation';

import { can, isAuditChecklistEditable } from '@auditdeck/core';

import { AiDraftsPanel } from '../../../../components/audits/automation/AiDraftsPanel';
import { PassiveChecksPanel } from '../../../../components/audits/automation/PassiveChecksPanel';
import { ScannerImportPanel } from '../../../../components/audits/automation/ScannerImportPanel';
import { ScansPanel } from '../../../../components/audits/automation/ScansPanel';
import { WorkspaceHeader } from '../../../../components/workspace/WorkspaceHeader';
import { env } from '../../../../env';
import { getAiDraftStateForOrg } from '../../../../server/services/ai-drafts';
import {
  getAuditDetailOrNullForOrg,
  listAuditItemsForOrg,
} from '../../../../server/services/audits';
import { getPassiveCheckReadinessForOrg } from '../../../../server/services/passive-checks';
import { getAuditScansForOrg } from '../../../../server/services/scans';
import { requirePageSession } from '../../../../server/session';

export interface AuditAutomationPageProps {
  readonly params: Promise<{ readonly id: string }>;
}

/** Phase 2 automation for one audit (PLAN 8.1–8.3, SCANNING-SPEC 11.4). */
export default async function AuditAutomationPage({ params }: AuditAutomationPageProps) {
  const actor = await requirePageSession();
  const { id } = await params;
  const session = {
    orgId: actor.organization.id,
    auditId: id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  };

  const detail = await getAuditDetailOrNullForOrg(session);
  if (!detail) {
    notFound();
  }
  const [{ items }, passiveReadiness, aiDrafts, scans] = await Promise.all([
    listAuditItemsForOrg(session),
    getPassiveCheckReadinessForOrg(session),
    // Hidden from people who can't see the checklist (Viewers on a shared report).
    getAiDraftStateForOrg(session).then(
      (result) => result.aiDrafts,
      () => null,
    ),
    can(actor.membership.role, 'scan.view', {
      isAssignedToAudit: detail.audit.assignees.some((a) => a.id === actor.user.id),
    })
      ? getAuditScansForOrg(session)
      : null,
  ]);
  const itemTitles = Object.fromEntries(items.map((item) => [item.itemKey, item.title]));
  const isAssignedToAudit = detail.audit.assignees.some((a) => a.id === actor.user.id);
  const editable = isAuditChecklistEditable(detail.audit.status);
  const canCreateFindings = can(actor.membership.role, 'finding.create', { isAssignedToAudit });
  const auditHref = `/audits/${encodeURIComponent(detail.audit.id)}`;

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

      <main className="mx-auto max-w-5xl space-y-6 px-4 py-8 sm:px-6">
        <header className="space-y-3">
          <Link
            href={auditHref}
            className="inline-flex items-center gap-1 text-sm font-medium text-slate-700 hover:text-slate-900 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-slate-900"
          >
            Back to the audit
          </Link>
          <div className="space-y-1">
            <p className="text-sm font-medium text-slate-700">{detail.audit.title}</p>
            <h1 className="text-3xl text-slate-900 sm:text-4xl">Automation</h1>
            <p className="max-w-3xl text-sm text-slate-700">
              Collect evidence faster. Every result lands as a draft or as Needs review, so an
              auditor still decides each check and each finding.
            </p>
          </div>
        </header>

        <PassiveChecksPanel
          auditId={detail.audit.id}
          readiness={passiveReadiness}
          itemTitles={itemTitles}
        />

        {scans?.enabled ? <ScansPanel initialScans={scans} /> : null}

        <ScannerImportPanel
          auditId={detail.audit.id}
          canImport={canCreateFindings}
          editable={editable}
        />

        {aiDrafts ? (
          <AiDraftsPanel
            auditId={detail.audit.id}
            initialState={aiDrafts}
            canManageSettings={can(actor.membership.role, 'org.settings.update')}
          />
        ) : null}
      </main>
    </div>
  );
}
