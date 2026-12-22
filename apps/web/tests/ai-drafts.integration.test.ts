import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';

import { ActivityAction, publishBlockers } from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import {
  GET as getAiDrafts,
  PATCH as reviewAiDraft,
  POST as generateAiDraft,
} from '../src/app/api/v1/audits/[id]/ai-drafts/route';
import {
  AiProviderError,
  setAiProviderForTesting,
  type AiDraftRequest,
} from '../src/server/ai/provider';
import { setAiDraftRateLimiterForTesting } from '../src/server/services/ai-drafts';
import {
  buildRequest,
  canRunIntegration,
  createHarness,
  createOwnerWithMfa,
  createWebsiteAudit,
  errorCode,
  inviteMember,
  params,
  type TestCookieJar,
} from './helpers/integration-harness';

interface StateResponse {
  aiDrafts: {
    available: boolean;
    unavailableReason: string | null;
    summaryOverview: string | null;
    summaryOverviewIsAiDraft: boolean;
    findings: {
      id: string;
      code: string;
      remediation: string | null;
      remediationIsAiDraft: boolean;
    }[];
  };
}

const SECRET = 'steps-secret-token-7731';
const CANARY_CWE = 'CWE-798';
const CANARY_LOC_URL = 'https://example.test/secret-loc-9912';
const CANARY_LOC_PARAM = 'secretParam9912';
const CANARY_PROOF_REQ = 'req-body-canary-9912';
const CANARY_PROOF_RESP = 'resp-body-canary-9912';

describe.skipIf(!canRunIntegration)('PLAN 8.3 AI drafts API (FR-82)', () => {
  const harness = createHarness();
  const requests: AiDraftRequest[] = [];

  beforeAll(async () => {
    await harness.setUp();
  });

  afterEach(() => {
    requests.length = 0;
    setAiProviderForTesting(undefined);
    setAiDraftRateLimiterForTesting(null);
  });

  afterAll(async () => {
    await harness.tearDown();
    await disconnectDatabase();
  });

  function useFakeProvider(text = '## Overview\n\n**Fix** F-001 first.') {
    setAiProviderForTesting({
      name: 'fake',
      generate: async (request) => {
        requests.push(request);
        return { text, model: 'fake-model' };
      },
    });
  }

  const url = (auditId: string) => `/api/v1/audits/${auditId}/ai-drafts`;
  const get = (auditId: string, jar: TestCookieJar | undefined) =>
    getAiDrafts(buildRequest(url(auditId), { jar }), params({ id: auditId }));
  const post = (auditId: string, jar: TestCookieJar | undefined, body: unknown) =>
    generateAiDraft(
      buildRequest(url(auditId), { method: 'POST', jar, body }),
      params({ id: auditId }),
    );
  const patch = (auditId: string, jar: TestCookieJar | undefined, body: unknown) =>
    reviewAiDraft(
      buildRequest(url(auditId), { method: 'PATCH', jar, body }),
      params({ id: auditId }),
    );

  async function enableAiAssist(orgId: string) {
    await getRepositories().members.updateOrgSettings(orgId, { aiAssistEnabled: true });
  }

  async function addFinding(orgId: string, auditId: string, title: string, remediation?: string) {
    return getRepositories().findings.create(orgId, auditId, {
      title,
      description: `${title} was observed on the public site.`,
      areaKey: 'SC',
      likelihood: 3,
      impact: 3,
      cweId: CANARY_CWE,
      affectedLocations: [
        {
          method: 'POST',
          url: CANARY_LOC_URL,
          parameter: CANARY_LOC_PARAM,
        },
      ],
      proofRequest: `POST /login HTTP/1.1\r\nHost: example.test\r\n\r\n${CANARY_PROOF_REQ}`,
      proofResponse: `HTTP/1.1 200 OK\r\n\r\n${CANARY_PROOF_RESP}`,
      stepsToReproduce: `curl -H "Authorization: ${SECRET}" https://example.test`,
      ...(remediation ? { remediation } : {}),
    });
  }

  it('drafts the overview and remediation, sends no evidence or steps, and blocks publishing until reviewed', async () => {
    const owner = await createOwnerWithMfa('ai-happy');
    const audit = await createWebsiteAudit(owner);
    await enableAiAssist(owner.orgId);
    useFakeProvider();
    const missing = await addFinding(owner.orgId, audit.auditId, 'Missing HSTS header');
    const written = await addFinding(
      owner.orgId,
      audit.auditId,
      'Weak TLS ciphers',
      'Disable CBC suites.',
    );

    const initial = (await (await get(audit.auditId, owner.jar)).json()) as StateResponse;
    expect(initial.aiDrafts).toMatchObject({ available: true, summaryOverview: null });

    const summary = await post(audit.auditId, owner.jar, { target: 'summary_overview' });
    expect(summary.status).toBe(200);
    const summaryJson = (await summary.json()) as StateResponse;
    expect(summaryJson.aiDrafts).toMatchObject({
      summaryOverview: 'Overview\n\nFix F-001 first.',
      summaryOverviewIsAiDraft: true,
    });
    expect(requests).toHaveLength(1);
    expect(requests[0]!.prompt).toContain('Missing HSTS header');
    expect(requests[0]!.prompt).toContain('Disable CBC suites.');
    for (const canary of [
      SECRET,
      CANARY_CWE,
      CANARY_LOC_URL,
      CANARY_LOC_PARAM,
      CANARY_PROOF_REQ,
      CANARY_PROOF_RESP,
    ]) {
      expect(requests[0]!.prompt).not.toContain(canary);
    }

    const remediation = await post(audit.auditId, owner.jar, {
      target: 'remediation',
      findingId: missing.id,
    });
    expect(remediation.status).toBe(200);
    for (const canary of [
      SECRET,
      CANARY_CWE,
      CANARY_LOC_URL,
      CANARY_LOC_PARAM,
      CANARY_PROOF_REQ,
      CANARY_PROOF_RESP,
    ]) {
      expect(requests[1]!.prompt).not.toContain(canary);
    }
    const stored = await getRepositories().findings.getById(owner.orgId, missing.id);
    expect(stored).toMatchObject({ remediationIsAiDraft: true });
    // Re-saving the finding form without touching the draft keeps the mark.
    await getRepositories().findings.update(owner.orgId, missing.id, {
      remediation: stored.remediation,
      title: 'Missing HSTS header on the portal',
    });
    expect(await getRepositories().findings.getById(owner.orgId, missing.id)).toMatchObject({
      remediationIsAiDraft: true,
    });

    // A person's text is never overwritten.
    const overwrite = await post(audit.auditId, owner.jar, {
      target: 'remediation',
      findingId: written.id,
    });
    expect(overwrite.status).toBe(409);

    const blocked = publishBlockers(
      { authorization: { name: 'Dana Client', role: 'CISO', date: '2026-12-01' } },
      { requiredFields: [], optionalFields: [], publishGates: [], findingScheme: 'RISK_LEVEL' },
      await getRepositories().audits.loadPublishGateData(owner.orgId, audit.auditId),
    );
    expect(blocked.filter((b) => b.code === 'unreviewed_ai_draft')).toHaveLength(2);

    // Approve the overview; edit the remediation through the finding itself.
    expect(
      (await patch(audit.auditId, owner.jar, { action: 'approve', target: 'summary_overview' }))
        .status,
    ).toBe(200);
    await getRepositories().findings.update(owner.orgId, missing.id, {
      remediation: 'Send Strict-Transport-Security with a one-year max-age.',
    });
    const after = await getRepositories().audits.loadPublishGateData(owner.orgId, audit.auditId);
    expect(after.summaryOverviewIsAiDraft).toBe(false);
    expect(after.findings?.every((f) => f.remediationIsAiDraft === false)).toBe(true);

    const activity = await getRepositories().activity.list(owner.orgId, { limit: 50 });
    expect(activity.filter((a) => a.action === ActivityAction.AI_DRAFT_GENERATED)).toHaveLength(2);
  });

  it('edits and clears the overview, and discards a remediation draft', async () => {
    const owner = await createOwnerWithMfa('ai-review');
    const audit = await createWebsiteAudit(owner);
    await enableAiAssist(owner.orgId);
    useFakeProvider('Draft text.');
    const finding = await addFinding(owner.orgId, audit.auditId, 'Open redirect');

    await post(audit.auditId, owner.jar, { target: 'remediation', findingId: finding.id });
    const discarded = (await (
      await patch(audit.auditId, owner.jar, {
        action: 'discard',
        target: 'remediation',
        findingId: finding.id,
      })
    ).json()) as StateResponse;
    expect(discarded.aiDrafts.findings[0]).toMatchObject({
      remediation: null,
      remediationIsAiDraft: false,
    });

    const edited = (await (
      await patch(audit.auditId, owner.jar, {
        action: 'edit',
        target: 'summary_overview',
        text: '  Written by the lead.  ',
      })
    ).json()) as StateResponse;
    expect(edited.aiDrafts).toMatchObject({
      summaryOverview: 'Written by the lead.',
      summaryOverviewIsAiDraft: false,
    });
    expect((await post(audit.auditId, owner.jar, { target: 'summary_overview' })).status).toBe(409);
    expect(
      (await patch(audit.auditId, owner.jar, { action: 'approve', target: 'summary_overview' }))
        .status,
    ).toBe(409);

    const cleared = (await (
      await patch(audit.auditId, owner.jar, { action: 'discard', target: 'summary_overview' })
    ).json()) as StateResponse;
    expect(cleared.aiDrafts.summaryOverview).toBeNull();
  });

  it('refuses when the org setting is off, the server has no provider, or the provider fails', async () => {
    const owner = await createOwnerWithMfa('ai-off');
    const audit = await createWebsiteAudit(owner);
    useFakeProvider();

    const off = (await (await get(audit.auditId, owner.jar)).json()) as StateResponse;
    expect(off.aiDrafts).toMatchObject({ available: false, unavailableReason: 'org_setting_off' });
    expect((await post(audit.auditId, owner.jar, { target: 'summary_overview' })).status).toBe(409);
    expect(requests).toHaveLength(0);

    await enableAiAssist(owner.orgId);
    setAiProviderForTesting(null);
    const notConfigured = (await (await get(audit.auditId, owner.jar)).json()) as StateResponse;
    expect(notConfigured.aiDrafts.unavailableReason).toBe('not_configured');
    expect((await post(audit.auditId, owner.jar, { target: 'summary_overview' })).status).toBe(409);

    setAiProviderForTesting({
      name: 'fake',
      generate: async () => {
        throw new AiProviderError('The AI service declined to draft this text.', 'refused');
      },
    });
    const refused = await post(audit.auditId, owner.jar, { target: 'summary_overview' });
    expect(refused.status).toBe(503);
    expect(
      (await getRepositories().audits.getById(owner.orgId, audit.auditId)).summaryOverview,
    ).toBeNull();
  });

  it('returns 401, 403, 404 and 422 per the API contract', async () => {
    const owner = await createOwnerWithMfa('ai-authz');
    const other = await createOwnerWithMfa('ai-other');
    const audit = await createWebsiteAudit(owner);
    await enableAiAssist(owner.orgId);
    useFakeProvider();
    const viewer = await inviteMember(harness, owner, 'VIEWER', 'ai-viewer');
    const auditor = await inviteMember(harness, owner, 'AUDITOR', 'ai-auditor');
    const body = { target: 'summary_overview' };

    expect((await post(audit.auditId, undefined, body)).status).toBe(401);
    expect((await get(audit.auditId, viewer.jar)).status).toBe(403);
    expect((await post(audit.auditId, viewer.jar, body)).status).toBe(403);
    expect((await post(audit.auditId, auditor.jar, body)).status).toBe(403);
    expect((await post(audit.auditId, other.jar, body)).status).toBe(404);
    expect((await get(audit.auditId, other.jar)).status).toBe(404);

    const missingId = await post(audit.auditId, owner.jar, { target: 'remediation' });
    expect(missingId.status).toBe(422);
    expect(await errorCode(missingId)).toBe('VALIDATION_ERROR');
    expect(
      (await post(audit.auditId, owner.jar, { target: 'summary_overview', evidenceIds: ['x'] }))
        .status,
    ).toBe(422);
    expect(
      (await post(audit.auditId, owner.jar, { target: 'remediation', findingId: 'nope' })).status,
    ).toBe(404);
    expect(requests).toHaveLength(0);
  });
});
