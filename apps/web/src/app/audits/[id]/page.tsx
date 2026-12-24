import { notFound, redirect } from 'next/navigation';

import {
  can,
  doesProfileIncludeAssetRegister,
  doesProfileIncludeAttackNarrative,
  doesProfileIncludeAuditeeResponses,
  doesProfileIncludeEvidenceRequests,
  doesProfileIncludeRiskRegister,
  doesProfileIncludeSeCampaigns,
  doesProfileIncludeTimeline,
  doesProfileSupportAuditResponders,
  isScannerName,
} from '@auditdeck/core';

import { AuditWorkspaceClient } from '../../../components/audits/workspace/AuditWorkspaceClient';
import { WorkspaceHeader } from '../../../components/workspace/WorkspaceHeader';
import { env } from '../../../env';
import {
  listActionOwnerMembersForOrg,
  listAuditActionsForOrg,
} from '../../../server/services/actions';
import { listAuditAttackStepsForOrg } from '../../../server/services/attack-steps';
import {
  getAuditDetailOrNullForOrg,
  listAssignableMembersForOrg,
  listAuditActivityForOrg,
  listAuditCommentsForOrg,
  listAuditItemsForOrg,
} from '../../../server/services/audits';
import { listAuditControlsForOrg } from '../../../server/services/controls';
import { listAuditCorrectiveActionPlansForOrg } from '../../../server/services/corrective-action-plans';
import { listAuditEvidenceForOrg } from '../../../server/services/evidence';
import {
  getResponderPortalAuditDetailOrNullForOrg,
  listAuditEvidenceRequestsForOrg,
  listAuditRespondersForOrg,
} from '../../../server/services/evidence-requests';
import { listAuditFindingsForOrg } from '../../../server/services/findings';
import { listAuditFollowUpsForOrg } from '../../../server/services/follow-ups';
import { getOrganizationSettings } from '../../../server/services/org';
import { getViewerPortalAuditDetailOrNullForOrg } from '../../../server/services/portal';
import { listAuditRetestItemsForOrg } from '../../../server/services/retest-items';
import { listAuditeeAssetsForOrg, listAuditRisksForOrg } from '../../../server/services/risks';
import { listAuditSeCampaignsForOrg } from '../../../server/services/se-campaigns';
import { listAuditTimelineForOrg } from '../../../server/services/timeline';
import { requirePageSession } from '../../../server/session';

export interface AuditDetailPageProps {
  readonly params: Promise<{ readonly id: string }>;
  readonly searchParams: Promise<Readonly<Record<string, string | string[] | undefined>>>;
}

/** `?view=` opens one part of the workspace, for links from the Automation page. */
const LINKED_VIEWS = ['findings', 'rules', 'scope'] as const;

export default async function AuditDetailPage({ params, searchParams }: AuditDetailPageProps) {
  const actor = await requirePageSession();
  const [{ id }, query] = await Promise.all([params, searchParams]);
  const linkedView = LINKED_VIEWS.find((view) => view === query['view']);
  const linkedScanner =
    typeof query['scanner'] === 'string' && isScannerName(query['scanner'])
      ? query['scanner']
      : null;

  if (actor.membership.role === 'VIEWER') {
    const sharedDetail = await getViewerPortalAuditDetailOrNullForOrg({
      orgId: actor.organization.id,
      auditId: id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
    });
    if (!sharedDetail) {
      notFound();
    }
    redirect(`/portal/audits/${encodeURIComponent(sharedDetail.audit.id)}`);
  }

  if (actor.membership.role === 'AUDITEE_RESPONDER') {
    const responderDetail = await getResponderPortalAuditDetailOrNullForOrg({
      orgId: actor.organization.id,
      auditId: id,
      actor,
    });
    if (!responderDetail) {
      notFound();
    }
    redirect(`/responder/audits/${encodeURIComponent(responderDetail.audit.id)}`);
  }

  const detail = await getAuditDetailOrNullForOrg({
    orgId: actor.organization.id,
    auditId: id,
    actorRole: actor.membership.role,
    actorUserId: actor.user.id,
  });

  if (!detail) {
    notFound();
  }

  const isAssignedInAssignees = detail.audit.assignees.some((u) => u.id === actor.user.id);
  const isLeadOrAssigned = detail.audit.lead.id === actor.user.id || isAssignedInAssignees;
  const permCtx = { isAssignedToAudit: isAssignedInAssignees };

  const canUpdateItems = can(actor.membership.role, 'item.update', permCtx);
  const canCreateCustomItems = can(actor.membership.role, 'item.createCustom', permCtx);
  const canCreateComments = can(actor.membership.role, 'comment.create', permCtx);
  const canUploadEvidence = can(actor.membership.role, 'evidence.upload', permCtx);
  const canCreateFindings = can(actor.membership.role, 'finding.create', permCtx);
  const canUpdateFindings = can(actor.membership.role, 'finding.update', permCtx);
  const canDeleteFindings = can(actor.membership.role, 'finding.delete', permCtx);
  const canVerifyFindings = can(actor.membership.role, 'finding.verify', {
    ...permCtx,
    hasVerificationNote: true,
  });
  const canViewActions = can(actor.membership.role, 'action.view', permCtx);
  const canManageActions = can(actor.membership.role, 'action.manage');
  const canUpdateActionStatus = can(actor.membership.role, 'action.updateStatus', permCtx);
  const canManageFollowUps = can(actor.membership.role, 'followUp.manage');
  const canCreateAudit = can(actor.membership.role, 'audit.create');
  const canAssignAuditors = can(actor.membership.role, 'audit.assign');
  const canUpdateAudit = can(actor.membership.role, 'audit.update');
  const canRecordOpinion = can(actor.membership.role, 'audit.opinion');
  const canViewControls = can(actor.membership.role, 'control.view', permCtx);
  const canOverrideControls = can(actor.membership.role, 'control.override', permCtx);
  const hasControlMappingModule = detail.profile.modules.includes('control_mapping');
  const hasEvidenceRequestsModule = doesProfileIncludeEvidenceRequests(detail.profile);
  const hasAuditeeResponsesModule = doesProfileIncludeAuditeeResponses(detail.profile);
  const hasAttackNarrativeModule = doesProfileIncludeAttackNarrative(detail.profile);
  const hasSeCampaignsModule = doesProfileIncludeSeCampaigns(detail.profile);
  const hasRespondersSupport = doesProfileSupportAuditResponders(detail.profile);
  const canViewEvidenceRequests = can(actor.membership.role, 'evidenceRequest.view', permCtx);
  const canManageEvidenceRequests = can(actor.membership.role, 'evidenceRequest.manage', permCtx);
  const canViewCaps = can(actor.membership.role, 'cap.view', permCtx);
  const canShareFindingsWithAuditee = can(actor.membership.role, 'finding.shareWithAuditee');
  const canDecideCaps = can(actor.membership.role, 'cap.decide');
  const canManageAttackSteps = can(actor.membership.role, 'attackStep.manage', permCtx);
  const canManageSeCampaigns = can(actor.membership.role, 'seCampaign.manage', permCtx);
  const hasAssetRegisterModule = doesProfileIncludeAssetRegister(detail.profile);
  const hasRiskRegisterModule = doesProfileIncludeRiskRegister(detail.profile);
  const canViewAssets = can(actor.membership.role, 'asset.view', permCtx);
  const canManageAssets = can(actor.membership.role, 'asset.manage', permCtx);
  const canViewRisks = can(actor.membership.role, 'risk.view', permCtx);
  const canManageRisks = can(actor.membership.role, 'risk.manage', permCtx);
  const canAcceptRisks = can(actor.membership.role, 'risk.accept');
  const hasTimelineModule = doesProfileIncludeTimeline(detail.profile);
  const canManageTimeline = can(actor.membership.role, 'timeline.manage', permCtx);
  const canManageRetest = can(actor.membership.role, 'retest.manage', permCtx);
  const canTransitionAudit = can(actor.membership.role, 'audit.transition', permCtx);

  const [
    { items },
    { findings },
    { actions },
    { followUps },
    { comments },
    { evidence },
    { entries: activityEntries },
    controlsEnvelope,
    evidenceRequestsEnvelope,
    capsEnvelope,
    attackStepsEnvelope,
    seCampaignsEnvelope,
    retestItemsEnvelope,
    assetsEnvelope,
    risksEnvelope,
    timelineEnvelope,
    respondersEnvelope,
    assignableMembers,
    actionOwnerMembers,
    orgSettingsEnvelope,
  ] = await Promise.all([
    listAuditItemsForOrg({
      orgId: actor.organization.id,
      auditId: detail.audit.id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
    }),
    listAuditFindingsForOrg({
      orgId: actor.organization.id,
      auditId: detail.audit.id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
    }),
    canViewActions
      ? listAuditActionsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve({ actions: [] }),
    canViewActions
      ? listAuditFollowUpsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve({ followUps: [] }),
    listAuditCommentsForOrg({
      orgId: actor.organization.id,
      auditId: detail.audit.id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
    }),
    listAuditEvidenceForOrg({
      orgId: actor.organization.id,
      auditId: detail.audit.id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
    }),
    listAuditActivityForOrg({
      orgId: actor.organization.id,
      auditId: detail.audit.id,
      actorRole: actor.membership.role,
      actorUserId: actor.user.id,
      query: { limit: 100 },
    }),
    hasControlMappingModule && canViewControls
      ? listAuditControlsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasEvidenceRequestsModule && canViewEvidenceRequests
      ? listAuditEvidenceRequestsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasAuditeeResponsesModule && canViewCaps
      ? listAuditCorrectiveActionPlansForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasAttackNarrativeModule
      ? listAuditAttackStepsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasSeCampaignsModule
      ? listAuditSeCampaignsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    canManageRetest
      ? listAuditRetestItemsForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasAssetRegisterModule && canViewAssets
      ? listAuditeeAssetsForOrg({
          orgId: actor.organization.id,
          auditeeId: detail.audit.auditee.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasRiskRegisterModule && canViewRisks
      ? listAuditRisksForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasTimelineModule
      ? listAuditTimelineForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    hasRespondersSupport
      ? listAuditRespondersForOrg({
          orgId: actor.organization.id,
          auditId: detail.audit.id,
          actorRole: actor.membership.role,
          actorUserId: actor.user.id,
        })
      : Promise.resolve(null),
    canAssignAuditors ? listAssignableMembersForOrg(actor.organization.id) : Promise.resolve([]),
    canManageActions ? listActionOwnerMembersForOrg(actor.organization.id) : Promise.resolve([]),
    getOrganizationSettings(actor.organization.id),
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
        activeNav="audits"
      />

      <main>
        <AuditWorkspaceClient
          audit={detail.audit}
          profile={detail.profile}
          initialGateSnapshot={detail.gateSnapshot}
          linkedView={linkedView}
          linkedScanner={linkedScanner}
          initialItems={items}
          initialFindings={findings}
          initialActions={actions}
          initialFollowUps={followUps}
          initialComments={comments}
          initialEvidence={evidence}
          initialActivity={activityEntries}
          initialControlsEnvelope={controlsEnvelope}
          initialEvidenceRequests={evidenceRequestsEnvelope?.evidenceRequests ?? []}
          initialCorrectiveActionPlans={capsEnvelope?.correctiveActionPlans ?? []}
          initialAttackSteps={attackStepsEnvelope?.steps ?? []}
          initialSeCampaigns={seCampaignsEnvelope?.campaigns ?? []}
          initialRetestItems={retestItemsEnvelope?.items ?? []}
          initialAssets={assetsEnvelope?.assets ?? []}
          initialRisks={risksEnvelope?.risks ?? []}
          initialTimeline={timelineEnvelope?.entries ?? []}
          initialResponders={respondersEnvelope?.responders ?? []}
          initialPendingResponderInvitations={respondersEnvelope?.pendingInvitations ?? []}
          assignableMembers={assignableMembers}
          actionOwnerMembers={actionOwnerMembers}
          slaDays={orgSettingsEnvelope.settings.slaDays}
          reauditMonths={orgSettingsEnvelope.settings.reauditMonths}
          scanSourceIp={env.SCAN_SOURCE_IP ?? null}
          currentUser={{
            id: actor.user.id,
            name: actor.user.name,
          }}
          actorRole={actor.membership.role}
          isAssignedToAudit={isLeadOrAssigned}
          canUpdateItems={canUpdateItems}
          canCreateCustomItems={canCreateCustomItems}
          canCreateComments={canCreateComments}
          canUploadEvidence={canUploadEvidence}
          canCreateFindings={canCreateFindings}
          canUpdateFindings={canUpdateFindings}
          canDeleteFindings={canDeleteFindings}
          canVerifyFindings={canVerifyFindings}
          canManageActions={canManageActions}
          canUpdateActionStatus={canUpdateActionStatus}
          canManageFollowUps={canManageFollowUps}
          canCreateAudit={canCreateAudit}
          canAssignAuditors={canAssignAuditors}
          canUpdateAudit={canUpdateAudit}
          canRecordOpinion={canRecordOpinion}
          canOverrideControls={canOverrideControls}
          canManageEvidenceRequests={canManageEvidenceRequests}
          canShareFindingsWithAuditee={canShareFindingsWithAuditee}
          canDecideCaps={canDecideCaps}
          canManageAttackSteps={canManageAttackSteps}
          canManageSeCampaigns={canManageSeCampaigns}
          canManageAssets={canManageAssets}
          canManageRisks={canManageRisks}
          canAcceptRisks={canAcceptRisks}
          canManageTimeline={canManageTimeline}
          canManageRetest={canManageRetest}
          canTransitionAudit={canTransitionAudit}
        />
      </main>
    </div>
  );
}
