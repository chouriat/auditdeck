/**
 * Generated from apps/web/openapi/openapi.json by openapi-typescript (PLAN 8.4).
 * Do not edit: run `pnpm --filter @auditdeck/web openapi:generate`.
 */

export interface paths {
    "/actions/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteActionsById"];
        options?: never;
        head?: never;
        patch: operations["patchActionsById"];
        trace?: never;
    };
    "/assets/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteAssetsById"];
        options?: never;
        head?: never;
        patch: operations["patchAssetsById"];
        trace?: never;
    };
    "/attack-steps/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteAttackStepsById"];
        options?: never;
        head?: never;
        patch: operations["patchAttackStepsById"];
        trace?: never;
    };
    "/audit-profiles": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditProfiles"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audit-profiles/resolve": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditProfilesResolve"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/auditees": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditees"];
        put?: never;
        post: operations["postAuditees"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/auditees/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditeesById"];
        put?: never;
        post?: never;
        delete: operations["deleteAuditeesById"];
        options?: never;
        head?: never;
        patch: operations["patchAuditeesById"];
        trace?: never;
    };
    "/auditees/{id}/assets": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditeesByIdAssets"];
        put?: never;
        post: operations["postAuditeesByIdAssets"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAudits"];
        put?: never;
        post: operations["postAudits"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchAuditsById"];
        trace?: never;
    };
    "/audits/{id}/actions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdActions"];
        put?: never;
        post: operations["postAuditsByIdActions"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/actions/generate": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditsByIdActionsGenerate"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/activity": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdActivity"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/ai-drafts": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdAiDrafts"];
        put?: never;
        post: operations["postAuditsByIdAiDrafts"];
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchAuditsByIdAiDrafts"];
        trace?: never;
    };
    "/audits/{id}/assignees": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put: operations["putAuditsByIdAssignees"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/attack-steps": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdAttackSteps"];
        put?: never;
        post: operations["postAuditsByIdAttackSteps"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/comments": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdComments"];
        put?: never;
        post: operations["postAuditsByIdComments"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/controls": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdControls"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/controls/{controlStatusId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchAuditsByIdControlsByControlStatusId"];
        trace?: never;
    };
    "/audits/{id}/corrective-action-plans": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdCorrectiveActionPlans"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/evidence": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdEvidence"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/evidence-requests": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdEvidenceRequests"];
        put?: never;
        post: operations["postAuditsByIdEvidenceRequests"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/findings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdFindings"];
        put?: never;
        post: operations["postAuditsByIdFindings"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/follow-ups": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdFollowUps"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/items": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdItems"];
        put?: never;
        post: operations["postAuditsByIdItems"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/items/{itemId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchAuditsByIdItemsByItemId"];
        trace?: never;
    };
    "/audits/{id}/opinion": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put: operations["putAuditsByIdOpinion"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/passive-checks": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditsByIdPassiveChecks"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/report/preview": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdReportPreview"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/report/publish": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditsByIdReportPublish"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/responders": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdResponders"];
        put?: never;
        post: operations["postAuditsByIdResponders"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/responders/{userId}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteAuditsByIdRespondersByUserId"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/retest-items": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdRetestItems"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/risk-matrix": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdRiskMatrix"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/risks": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdRisks"];
        put?: never;
        post: operations["postAuditsByIdRisks"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/risks/actions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditsByIdRisksActions"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/rules-of-engagement/html": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdRulesOfEngagementHtml"];
        put?: never;
        post: operations["postAuditsByIdRulesOfEngagementHtml"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/scanner-imports": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditsByIdScannerImports"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/scans": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdScans"];
        put?: never;
        post: operations["postAuditsByIdScans"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/se-campaigns": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdSeCampaigns"];
        put?: never;
        post: operations["postAuditsByIdSeCampaigns"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/timeline": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdTimeline"];
        put?: never;
        post: operations["postAuditsByIdTimeline"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/transition": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postAuditsByIdTransition"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/audits/{id}/viewers": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getAuditsByIdViewers"];
        put: operations["putAuditsByIdViewers"];
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/corrective-action-plans/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchCorrectiveActionPlansById"];
        trace?: never;
    };
    "/dashboard": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getDashboard"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/evidence-requests/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchEvidenceRequestsById"];
        trace?: never;
    };
    "/evidence/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchEvidenceById"];
        trace?: never;
    };
    "/evidence/{id}/download": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getEvidenceByIdDownload"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/evidence/confirm": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postEvidenceConfirm"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/evidence/presign": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postEvidencePresign"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getFindingsById"];
        put?: never;
        post?: never;
        delete: operations["deleteFindingsById"];
        options?: never;
        head?: never;
        patch: operations["patchFindingsById"];
        trace?: never;
    };
    "/findings/{id}/corrective-action-plans": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getFindingsByIdCorrectiveActionPlans"];
        put?: never;
        post: operations["postFindingsByIdCorrectiveActionPlans"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/findings/{id}/verify": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postFindingsByIdVerify"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/follow-ups": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getFollowUps"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/follow-ups/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getFollowUpsById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchFollowUpsById"];
        trace?: never;
    };
    "/frameworks": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getFrameworks"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/frameworks/{id}/controls": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getFrameworksByIdControls"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/frameworks/import": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postFrameworksImport"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/me": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getMe"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchMe"];
        trace?: never;
    };
    "/openapi.json": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getOpenapiJson"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/org/invitations/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteOrgInvitationsById"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/org/invitations/accept": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postOrgInvitationsAccept"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/org/members": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getOrgMembers"];
        put?: never;
        post: operations["postOrgMembers"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/org/members/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteOrgMembersById"];
        options?: never;
        head?: never;
        patch: operations["patchOrgMembersById"];
        trace?: never;
    };
    "/org/settings": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getOrgSettings"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchOrgSettings"];
        trace?: never;
    };
    "/portal": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getPortal"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/portal/audits/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getPortalAuditsById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/reports/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getReportsById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/reports/{id}/html": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getReportsByIdHtml"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/reports/{id}/share-links": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getReportsByIdShareLinks"];
        put?: never;
        post: operations["postReportsByIdShareLinks"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/responder": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getResponder"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/responder/audits/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getResponderAuditsById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/retest-items/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchRetestItemsById"];
        trace?: never;
    };
    "/risks/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteRisksById"];
        options?: never;
        head?: never;
        patch: operations["patchRisksById"];
        trace?: never;
    };
    "/scans/{id}/stop": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postScansByIdStop"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/se-campaigns/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteSeCampaignsById"];
        options?: never;
        head?: never;
        patch: operations["patchSeCampaignsById"];
        trace?: never;
    };
    "/share-links/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteShareLinksById"];
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/share/{token}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getShareByToken"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/targets": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getTargets"];
        put?: never;
        post: operations["postTargets"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/targets/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getTargetsById"];
        put?: never;
        post?: never;
        delete: operations["deleteTargetsById"];
        options?: never;
        head?: never;
        patch: operations["patchTargetsById"];
        trace?: never;
    };
    "/templates": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getTemplates"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/templates/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getTemplatesById"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/templates/{id}/clone": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postTemplatesByIdClone"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/templates/{id}/export": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getTemplatesByIdExport"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/templates/{id}/versions": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postTemplatesByIdVersions"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/templates/{id}/versions/{v}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get: operations["getTemplatesByIdVersionsByV"];
        put?: never;
        post?: never;
        delete?: never;
        options?: never;
        head?: never;
        patch: operations["patchTemplatesByIdVersionsByV"];
        trace?: never;
    };
    "/templates/import": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post: operations["postTemplatesImport"];
        delete?: never;
        options?: never;
        head?: never;
        patch?: never;
        trace?: never;
    };
    "/timeline/{id}": {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        get?: never;
        put?: never;
        post?: never;
        delete: operations["deleteTimelineById"];
        options?: never;
        head?: never;
        patch: operations["patchTimelineById"];
        trace?: never;
    };
}
export type webhooks = Record<string, never>;
export interface components {
    schemas: {
        Error: {
            error: {
                code: string;
                message: string;
                fields?: {
                    [key: string]: string;
                };
            };
        };
    };
    responses: {
        /** @description Not signed in (`UNAUTHORIZED`). */
        Error401: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
        Error403: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Not found in your organization (`NOT_FOUND`). */
        Error404: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
        Error409: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
        Error422: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
        /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
        Error429: {
            headers: {
                [name: string]: unknown;
            };
            content: {
                "application/json": components["schemas"]["Error"];
            };
        };
    };
    parameters: never;
    requestBodies: never;
    headers: never;
    pathItems: never;
}
export type $defs = Record<string, never>;
export interface operations {
    deleteActionsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchActionsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title?: string;
                    description?: string | null;
                    linkedFindingIds?: string[];
                    ownerUserId?: string | null;
                    ownerExternal?: {
                        name: string;
                        /** Format: email */
                        email?: string;
                    } | null;
                    dueDate?: string;
                    resources?: string | null;
                    /** @enum {string} */
                    status?: "TODO" | "IN_PROGRESS" | "DONE" | "BLOCKED";
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteAssetsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAssetsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    name?: string;
                    type?: string;
                    owner?: string | null;
                    confidentiality?: number;
                    integrity?: number;
                    availability?: number;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteAttackStepsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAttackStepsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    description?: string;
                    at?: (string) | null;
                    order?: number;
                    findingIds?: string[];
                    evidenceIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditProfiles: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditProfilesResolve: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    party: "INTERNAL" | "SECOND_PARTY" | "EXTERNAL";
                    objectives: ("COMPLIANCE" | "VULNERABILITY_CONFIGURATION" | "PENETRATION_SOCIAL_ENGINEERING" | "RISK_ASSESSMENT" | "EVENT_DRIVEN")[];
                    context?: {
                        target?: string;
                        targets?: string[];
                        targetKind?: string;
                        targetTypes?: ("WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER")[];
                        auditee?: string;
                        frameworks?: string | string[];
                        /** @enum {string} */
                        trigger?: "SECURITY_INCIDENT" | "DATA_BREACH" | "MAJOR_CHANGE_OR_RELEASE" | "MERGER_OR_ACQUISITION" | "NEW_REGULATION" | "NEW_CRITICAL_VENDOR" | "REGULATOR_OR_CUSTOMER_REQUEST" | "OTHER";
                        triggerLabel?: string;
                    };
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditees: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditees: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    name: string;
                    /** @default false */
                    isSelf?: boolean;
                    contacts?: {
                        name: string;
                        /** Format: email */
                        email?: string;
                        role?: string;
                    }[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditeesById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteAuditeesById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAuditeesById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    name?: string;
                    contacts?: {
                        name: string;
                        /** Format: email */
                        email?: string;
                        role?: string;
                    }[] | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditeesByIdAssets: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditeesByIdAssets: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    name: string;
                    type: string;
                    owner?: string | null;
                    confidentiality: number;
                    integrity: number;
                    availability: number;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAudits: {
        parameters: {
            query?: {
                status?: "DRAFT" | "IN_PROGRESS" | "IN_REVIEW" | "PUBLISHED" | "CLOSED" | "ARCHIVED";
                party?: "INTERNAL" | "SECOND_PARTY" | "EXTERNAL";
                objective?: "COMPLIANCE" | "VULNERABILITY_CONFIGURATION" | "PENETRATION_SOCIAL_ENGINEERING" | "RISK_ASSESSMENT" | "EVENT_DRIVEN";
                auditeeId?: string;
                q?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAudits: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title?: string;
                    auditeeId: string;
                    targetIds: string[];
                    /** @enum {string} */
                    party: "INTERNAL" | "SECOND_PARTY" | "EXTERNAL";
                    objectives: ("COMPLIANCE" | "VULNERABILITY_CONFIGURATION" | "PENETRATION_SOCIAL_ENGINEERING" | "RISK_ASSESSMENT" | "EVENT_DRIVEN")[];
                    /** @default {} */
                    partyDetails?: {
                        [key: string]: unknown;
                    };
                    /** @default {} */
                    objectiveDetails?: {
                        [key: string]: unknown;
                    };
                    templateVersionIds: string[];
                    scope: {
                        inScope: string[];
                        /** @default [] */
                        outOfScope?: string[];
                        windowStart?: string;
                        windowEnd?: string;
                    };
                    authorization?: {
                        name: string;
                        role: string;
                        date: string;
                        documentEvidenceId?: string;
                    } | null;
                    methodology?: string | null;
                    /** @default [] */
                    toolsUsed?: string[];
                    scheduledAuditId?: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAuditsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title?: string;
                    leadId?: string;
                    partyDetails?: {
                        [key: string]: unknown;
                    };
                    objectiveDetails?: {
                        [key: string]: unknown;
                    };
                    scope?: {
                        inScope: string[];
                        /** @default [] */
                        outOfScope?: string[];
                        windowStart?: string;
                        windowEnd?: string;
                    };
                    authorization?: {
                        name: string;
                        role: string;
                        date: string;
                        documentEvidenceId?: string;
                    } | null;
                    methodology?: string | null;
                    toolsUsed?: string[];
                    assigneeIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdActions: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdActions: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title: string;
                    description?: string;
                    /** @default [] */
                    linkedFindingIds?: string[];
                    ownerUserId?: string;
                    ownerExternal?: {
                        name: string;
                        /** Format: email */
                        email?: string;
                    };
                    dueDate?: string;
                    resources?: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdActionsGenerate: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdActivity: {
        parameters: {
            query?: {
                limit?: number;
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdAiDrafts: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdAiDrafts: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @constant */
                    target: "summary_overview";
                } | {
                    /** @constant */
                    target: "remediation";
                    findingId: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAuditsByIdAiDrafts: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    action: "approve" | "discard";
                    /** @constant */
                    target: "summary_overview";
                } | {
                    /** @enum {string} */
                    action: "approve" | "discard";
                    /** @constant */
                    target: "remediation";
                    findingId: string;
                } | {
                    /** @constant */
                    action: "edit";
                    /** @constant */
                    target: "summary_overview";
                    text: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    putAuditsByIdAssignees: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    assigneeIds: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdAttackSteps: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdAttackSteps: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    description: string;
                    at?: (string) | null;
                    order?: number;
                    /** @default [] */
                    findingIds?: string[];
                    /** @default [] */
                    evidenceIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdComments: {
        parameters: {
            query?: {
                auditItemId?: string;
                findingId?: string;
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdComments: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    body: string;
                    auditItemId?: string | null;
                    findingId?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdControls: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAuditsByIdControlsByControlStatusId: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
                controlStatusId: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    overrideStatus: ("MET" | "PARTIALLY_MET" | "NOT_MET" | "NOT_ASSESSED" | "NOT_COVERED") | null;
                    overrideJustification?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdCorrectiveActionPlans: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdEvidence: {
        parameters: {
            query?: {
                auditItemId?: string;
                findingId?: string;
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdEvidenceRequests: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdEvidenceRequests: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title: string;
                    description?: string | null;
                    /** @default [] */
                    controlRefs?: string[];
                    /** @default [] */
                    auditItemIds?: string[];
                    requestedFromUserId?: string | null;
                    requestedFromName?: string | null;
                    dueDate?: (string) | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdFindings: {
        parameters: {
            query?: {
                riskLevel?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
                status?: "OPEN" | "IN_REMEDIATION" | "FIXED" | "VERIFIED" | "ACCEPTED_RISK" | "FALSE_POSITIVE";
                areaKey?: string;
                linkedItemId?: string;
                likelihood?: number;
                impact?: number;
                openOnly?: "true" | "false";
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdFindings: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title: string;
                    description: string;
                    affectedAsset?: string;
                    areaKey: string;
                    /** @default [] */
                    linkedItemIds?: string[];
                    likelihood: number;
                    impact: number;
                    cvssVector?: string;
                    cweId?: string;
                    /** @default [] */
                    affectedLocations?: {
                        url: string;
                        /** @enum {string} */
                        method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS";
                        parameter?: string;
                    }[];
                    proofRequest?: string;
                    proofResponse?: string;
                    /** @enum {string} */
                    classification?: "MAJOR_NONCONFORMITY" | "MINOR_NONCONFORMITY" | "OBSERVATION" | "OPPORTUNITY_FOR_IMPROVEMENT";
                    /** @default false */
                    sharedWithAuditee?: boolean;
                    stepsToReproduce?: string;
                    remediation?: string;
                    /** @default [] */
                    references?: string[];
                    /** @default false */
                    internalOnly?: boolean;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdFollowUps: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdItems: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdItems: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    templateKey?: string | null;
                    areaKey: string;
                    title: string;
                    /** @default Target-specific custom check added for this audit. */
                    why?: string;
                    /**
                     * @default [
                     *       "Perform and document the target-specific verification steps."
                     *     ]
                     */
                    howToTest?: string[];
                    /** @default Control verified and evidenced for the in-scope target. */
                    passCriteria?: string;
                    /** @default [] */
                    tools?: string[];
                    /** @default [] */
                    references?: string[];
                    /**
                     * @default MEDIUM
                     * @enum {string}
                     */
                    defaultSeverity?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
                    /**
                     * @default [
                     *       "OTHER"
                     *     ]
                     */
                    appliesTo?: ("WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER")[];
                    /** @default Remediate the identified weakness and re-verify. */
                    remediationHint?: string;
                    /** @default [] */
                    controls?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchAuditsByIdItemsByItemId: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
                itemId: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    result?: "NOT_STARTED" | "PASS" | "FAIL" | "PARTIAL" | "NA" | "NEEDS_REVIEW";
                    notes?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    putAuditsByIdOpinion: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    value: "CONFORMS" | "CONFORMS_WITH_EXCEPTIONS" | "DOES_NOT_CONFORM" | "NO_OPINION";
                    statement: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdPassiveChecks: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    targetId?: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdReportPreview: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdReportPublish: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdResponders: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdResponders: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    email: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteAuditsByIdRespondersByUserId: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
                userId: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdRetestItems: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdRiskMatrix: {
        parameters: {
            query?: {
                kind?: "findings" | "inherent" | "residual";
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdRisks: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdRisks: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title: string;
                    /** @default [] */
                    assetIds?: string[];
                    threat: string;
                    vulnerability: string;
                    existingControls?: string | null;
                    inherentLikelihood: number;
                    inherentImpact: number;
                    residualLikelihood: number;
                    residualImpact: number;
                    treatment?: ("MITIGATE" | "TRANSFER" | "AVOID" | "ACCEPT") | null;
                    treatmentDetails?: string | null;
                    ownerName?: string | null;
                    dueDate?: (string) | null;
                    acceptedById?: string | null;
                    acceptedByExternal?: string | null;
                    acceptedAt?: (string) | null;
                    /**
                     * @default OPEN
                     * @enum {string}
                     */
                    status?: "OPEN" | "TREATING" | "CLOSED";
                    /** @default [] */
                    findingIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdRisksActions: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdRulesOfEngagementHtml: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdRulesOfEngagementHtml: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    scope: {
                        inScope: string[];
                        /** @default [] */
                        outOfScope?: string[];
                        windowStart?: string;
                        windowEnd?: string;
                    };
                    rulesOfEngagement: {
                        allowedTechniques: string[];
                        /** @default [] */
                        forbiddenTechniques?: string[];
                        testingWindows?: string;
                        /** @default [] */
                        sourceIps?: string[];
                        emergencyStopContact: string;
                        dataHandling: string;
                        thirdPartyPermission?: string;
                        stopConditions?: string;
                        automatedScanning?: {
                            kinds: ("KNOWN_VULNERABILITIES" | "WEBSITE_PASSIVE" | "WEBSITE_ACTIVE" | "OPEN_PORTS" | "SIGNED_IN")[];
                            /** @default 10 */
                            maxRequestsPerSecond?: number;
                            hours?: {
                                timeZone: string;
                                days: ("MON" | "TUE" | "WED" | "THU" | "FRI" | "SAT" | "SUN")[];
                                from: string;
                                to: string;
                            };
                        };
                        signedBy?: string;
                        signedDate?: string;
                        documentEvidenceId?: string;
                    };
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdScannerImports: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    fileName: string;
                    content: string;
                    /** @enum {string} */
                    format?: "zap_json" | "zap_xml" | "nuclei_jsonl" | "trivy_json" | "naabu_jsonl";
                    /** @default false */
                    dryRun?: boolean;
                    /** @default false */
                    includeInformational?: boolean;
                    fingerprints?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdScans: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdScans: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    targetId: string;
                    /** @enum {string} */
                    kind: "KNOWN_VULNERABILITIES" | "WEBSITE_PASSIVE" | "WEBSITE_ACTIVE" | "OPEN_PORTS";
                    /** @constant */
                    confirmedTerms: true;
                    /** @constant */
                    confirmedFormSubmission?: true;
                    signedIn?: {
                        headerName: string;
                        headerValue: string;
                        /** Format: uri */
                        checkUrl: string;
                        checkText: string;
                    };
                    /** @constant */
                    confirmedTestAccount?: true;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdSeCampaigns: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdSeCampaigns: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    type: "PHISHING" | "VISHING" | "SMISHING" | "PHYSICAL" | "PRETEXTING";
                    populationSize: number;
                    approval?: {
                        name: string;
                        role: string;
                        date: string;
                        evidenceId?: string;
                        documentEvidenceId?: string;
                    } | null;
                    startAt?: (string) | null;
                    endAt?: (string) | null;
                    metrics?: {
                        populationSize?: number;
                        sent: number;
                        delivered: number;
                        opened: number;
                        clicked: number;
                        submitted: number;
                        reported: number;
                        minutesToFirstReport?: number | null;
                    } | null;
                    notes?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdTimeline: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdTimeline: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    at: string;
                    description: string;
                    source?: string | null;
                    /** @default [] */
                    evidenceIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postAuditsByIdTransition: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    status: "DRAFT" | "IN_PROGRESS" | "IN_REVIEW" | "PUBLISHED" | "CLOSED" | "ARCHIVED";
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getAuditsByIdViewers: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    putAuditsByIdViewers: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    viewerUserIds: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchCorrectiveActionPlansById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    decision: "ACCEPTED" | "REJECTED";
                    decisionComment?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getDashboard: {
        parameters: {
            query?: {
                party?: "INTERNAL" | "SECOND_PARTY" | "EXTERNAL";
                objective?: "COMPLIANCE" | "VULNERABILITY_CONFIGURATION" | "PENETRATION_SOCIAL_ENGINEERING" | "RISK_ASSESSMENT" | "EVENT_DRIVEN";
                status?: "DRAFT" | "IN_PROGRESS" | "IN_REVIEW" | "PUBLISHED" | "CLOSED" | "ARCHIVED";
                q?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchEvidenceRequestsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title?: string;
                    description?: string | null;
                    controlRefs?: string[];
                    auditItemIds?: string[];
                    requestedFromUserId?: string | null;
                    requestedFromName?: string | null;
                    dueDate?: (string) | null;
                    /** @enum {string} */
                    status?: "REQUESTED" | "PROVIDED" | "ACCEPTED" | "REJECTED";
                    evidenceIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchEvidenceById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    internalOnly: boolean;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getEvidenceByIdDownload: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postEvidenceConfirm: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    uploadToken: string;
                    internalOnly?: boolean;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postEvidencePresign: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    auditId: string;
                    auditItemId?: string | null;
                    findingId?: string | null;
                    evidenceRequestId?: string | null;
                    fileName: string;
                    contentType?: string;
                    size: number;
                    sha256: string;
                    /** @default false */
                    internalOnly?: boolean;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getFindingsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteFindingsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchFindingsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title?: string;
                    description?: string;
                    affectedAsset?: string | null;
                    areaKey?: string;
                    linkedItemIds?: string[];
                    likelihood?: number;
                    impact?: number;
                    cvssVector?: string | null;
                    cweId?: string | null;
                    affectedLocations?: {
                        url: string;
                        /** @enum {string} */
                        method?: "GET" | "POST" | "PUT" | "PATCH" | "DELETE" | "HEAD" | "OPTIONS";
                        parameter?: string;
                    }[];
                    proofRequest?: string | null;
                    proofResponse?: string | null;
                    classification?: ("MAJOR_NONCONFORMITY" | "MINOR_NONCONFORMITY" | "OBSERVATION" | "OPPORTUNITY_FOR_IMPROVEMENT") | null;
                    sharedWithAuditee?: boolean;
                    stepsToReproduce?: string | null;
                    remediation?: string | null;
                    references?: string[];
                    internalOnly?: boolean;
                    /** @enum {string} */
                    status?: "OPEN" | "IN_REMEDIATION" | "FIXED" | "VERIFIED" | "ACCEPTED_RISK" | "FALSE_POSITIVE";
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getFindingsByIdCorrectiveActionPlans: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postFindingsByIdCorrectiveActionPlans: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    plannedAction: string;
                    ownerName: string;
                    targetDate: string;
                    comment?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postFindingsByIdVerify: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    note?: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getFollowUps: {
        parameters: {
            query?: {
                pendingOnly?: "true" | "false";
                sourceAuditId?: string;
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getFollowUpsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchFollowUpsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    dueDate: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getFrameworks: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getFrameworksByIdControls: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postFrameworksImport: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    yaml: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getMe: {
        parameters: {
            query?: {
                orgId?: string;
                includeOrgSettings?: "true" | "false";
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchMe: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    name?: string;
                    activeOrgId?: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getOpenapiJson: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteOrgInvitationsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postOrgInvitationsAccept: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    token: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getOrgMembers: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postOrgMembers: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    email: string;
                    /** @enum {string} */
                    role: "OWNER" | "LEAD_AUDITOR" | "AUDITOR" | "VIEWER";
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteOrgMembersById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchOrgMembersById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    role: "OWNER" | "LEAD_AUDITOR" | "AUDITOR" | "VIEWER";
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getOrgSettings: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchOrgSettings: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    slaDays?: {
                        CRITICAL?: number;
                        HIGH?: number;
                        MEDIUM?: number;
                        LOW?: number;
                    };
                    reauditMonths?: number;
                    evidenceRetentionDays?: number | null;
                    requireMfaForAllMembers?: boolean;
                    aiAssistEnabled?: boolean;
                    allowIndividualSeMetrics?: boolean;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getPortal: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getPortalAuditsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getReportsById: {
        parameters: {
            query?: {
                format?: "md" | "pdf" | "json";
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getReportsByIdHtml: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getReportsByIdShareLinks: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postReportsByIdShareLinks: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    expiresInDays?: number;
                    /** Format: date-time */
                    expiresAt?: string;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getResponder: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getResponderAuditsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchRetestItemsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    outcome?: "PENDING" | "FIXED" | "PARTIALLY_FIXED" | "NOT_FIXED" | "NOT_TESTED";
                    notes?: string | null;
                    evidenceIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteRisksById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchRisksById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    title?: string;
                    assetIds?: string[];
                    threat?: string;
                    vulnerability?: string;
                    existingControls?: string | null;
                    inherentLikelihood?: number;
                    inherentImpact?: number;
                    residualLikelihood?: number;
                    residualImpact?: number;
                    treatment?: ("MITIGATE" | "TRANSFER" | "AVOID" | "ACCEPT") | null;
                    treatmentDetails?: string | null;
                    ownerName?: string | null;
                    dueDate?: (string) | null;
                    acceptedById?: string | null;
                    acceptedByExternal?: string | null;
                    acceptedAt?: (string) | null;
                    /** @enum {string} */
                    status?: "OPEN" | "TREATING" | "CLOSED";
                    findingIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postScansByIdStop: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteSeCampaignsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchSeCampaignsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    /** @enum {string} */
                    type?: "PHISHING" | "VISHING" | "SMISHING" | "PHYSICAL" | "PRETEXTING";
                    populationSize?: number;
                    approval?: {
                        name: string;
                        role: string;
                        date: string;
                        evidenceId?: string;
                        documentEvidenceId?: string;
                    } | null;
                    startAt?: (string) | null;
                    endAt?: (string) | null;
                    metrics?: {
                        populationSize?: number;
                        sent: number;
                        delivered: number;
                        opened: number;
                        clicked: number;
                        submitted: number;
                        reported: number;
                        minutesToFirstReport?: number | null;
                    } | null;
                    notes?: string | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteShareLinksById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getShareByToken: {
        parameters: {
            query?: {
                format?: "md" | "pdf" | "json";
            };
            header?: never;
            path: {
                token: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getTargets: {
        parameters: {
            query?: {
                auditeeId?: string;
                type?: "WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER";
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postTargets: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    auditeeId: string;
                    name: string;
                    /** @enum {string} */
                    type: "WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER";
                    /**
                     * @default {
                     *       "urls": [],
                     *       "domains": [],
                     *       "bundleIds": [],
                     *       "apiBaseUrls": [],
                     *       "ipRanges": [],
                     *       "cloudAccounts": []
                     *     }
                     */
                    identifiers?: {
                        /** @default [] */
                        urls?: string[];
                        /** @default [] */
                        domains?: string[];
                        /** @default [] */
                        bundleIds?: string[];
                        /** @default [] */
                        apiBaseUrls?: string[];
                        /** @default [] */
                        ipRanges?: string[];
                        /** @default [] */
                        cloudAccounts?: string[];
                    };
                    environment: string;
                    techStack?: {
                        notes?: string;
                        /** @default [] */
                        technologies?: string[];
                    };
                    ownerContact?: {
                        name: string;
                        /** Format: email */
                        email?: string;
                        role?: string;
                    };
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getTargetsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteTargetsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchTargetsById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    auditeeId?: string;
                    name?: string;
                    /** @enum {string} */
                    type?: "WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER";
                    identifiers?: {
                        /** @default [] */
                        urls?: string[];
                        /** @default [] */
                        domains?: string[];
                        /** @default [] */
                        bundleIds?: string[];
                        /** @default [] */
                        apiBaseUrls?: string[];
                        /** @default [] */
                        ipRanges?: string[];
                        /** @default [] */
                        cloudAccounts?: string[];
                    };
                    environment?: string;
                    techStack?: {
                        notes?: string;
                        /** @default [] */
                        technologies?: string[];
                    } | null;
                    ownerContact?: {
                        name: string;
                        /** Format: email */
                        email?: string;
                        role?: string;
                    } | null;
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getTemplates: {
        parameters: {
            query?: {
                includeSystem?: "true" | "false";
            };
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getTemplatesById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postTemplatesByIdClone: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getTemplatesByIdExport: {
        parameters: {
            query?: {
                version?: number;
            };
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postTemplatesByIdVersions: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    key?: string;
                    version?: number;
                    name: string;
                    description?: string;
                    objectives: ("COMPLIANCE" | "VULNERABILITY_CONFIGURATION" | "PENETRATION_SOCIAL_ENGINEERING" | "RISK_ASSESSMENT" | "EVENT_DRIVEN")[];
                    recommendedParties: ("INTERNAL" | "SECOND_PARTY" | "EXTERNAL")[];
                    reportTitle?: string;
                    areas: {
                        key: string;
                        number: number;
                        title: string;
                        objective: string;
                        items: {
                            key: string;
                            title: string;
                            why: string;
                            howToTest: string[];
                            passCriteria: string;
                            tools: string[];
                            references: string[];
                            /** @enum {string} */
                            defaultSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
                            appliesTo: ("WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER")[];
                            remediationHint: string;
                            controls?: string[];
                            triggers?: ("SECURITY_INCIDENT" | "DATA_BREACH" | "MAJOR_CHANGE_OR_RELEASE" | "MERGER_OR_ACQUISITION" | "NEW_REGULATION" | "NEW_CRITICAL_VENDOR" | "REGULATOR_OR_CUSTOMER_REQUEST" | "OTHER")[];
                        }[];
                    }[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    getTemplatesByIdVersionsByV: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
                v: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchTemplatesByIdVersionsByV: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
                v: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    key?: string;
                    version?: number;
                    name: string;
                    description?: string;
                    objectives: ("COMPLIANCE" | "VULNERABILITY_CONFIGURATION" | "PENETRATION_SOCIAL_ENGINEERING" | "RISK_ASSESSMENT" | "EVENT_DRIVEN")[];
                    recommendedParties: ("INTERNAL" | "SECOND_PARTY" | "EXTERNAL")[];
                    reportTitle?: string;
                    areas: {
                        key: string;
                        number: number;
                        title: string;
                        objective: string;
                        items: {
                            key: string;
                            title: string;
                            why: string;
                            howToTest: string[];
                            passCriteria: string;
                            tools: string[];
                            references: string[];
                            /** @enum {string} */
                            defaultSeverity: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
                            appliesTo: ("WEBSITE" | "WEB_API" | "MOBILE_IOS" | "MOBILE_ANDROID" | "INFRASTRUCTURE" | "ORGANIZATION" | "OTHER")[];
                            remediationHint: string;
                            controls?: string[];
                            triggers?: ("SECURITY_INCIDENT" | "DATA_BREACH" | "MAJOR_CHANGE_OR_RELEASE" | "MERGER_OR_ACQUISITION" | "NEW_REGULATION" | "NEW_CRITICAL_VENDOR" | "REGULATOR_OR_CUSTOMER_REQUEST" | "OTHER")[];
                        }[];
                    }[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    postTemplatesImport: {
        parameters: {
            query?: never;
            header?: never;
            path?: never;
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    deleteTimelineById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody?: never;
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
    patchTimelineById: {
        parameters: {
            query?: never;
            header?: never;
            path: {
                id: string;
            };
            cookie?: never;
        };
        requestBody: {
            content: {
                "application/json": {
                    at?: string;
                    description?: string;
                    source?: string | null;
                    evidenceIds?: string[];
                };
            };
        };
        responses: {
            /** @description Success. */
            200: {
                headers: {
                    [name: string]: unknown;
                };
                content: {
                    "application/json": Record<string, never>;
                };
            };
            /** @description Not signed in (`UNAUTHORIZED`). */
            401: components["responses"]["Error401"];
            /** @description Signed in without permission, or MFA is required (`FORBIDDEN`, `MFA_REQUIRED`). */
            403: components["responses"]["Error403"];
            /** @description Not found in your organization (`NOT_FOUND`). */
            404: components["responses"]["Error404"];
            /** @description Conflicts with the current state, e.g. a locked audit (`CONFLICT`). */
            409: components["responses"]["Error409"];
            /** @description Input failed validation (`VALIDATION_ERROR`, with `fields`). */
            422: components["responses"]["Error422"];
            /** @description Rate limited (`RATE_LIMITED`, with `Retry-After`). */
            429: components["responses"]["Error429"];
        };
    };
}
