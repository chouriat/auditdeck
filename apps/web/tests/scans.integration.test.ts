/**
 * Built-in scanning, with a fake scan server (SCANNING-SPEC 11.2 and later). All tests that queue a
 * scan live in this one file: `claim` works across every organization in the shared database.
 */
import {
  constants,
  createDecipheriv,
  generateKeyPairSync,
  privateDecrypt,
  randomUUID,
} from 'node:crypto';
import { readFileSync } from 'node:fs';

import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from 'vitest';

import {
  SCAN_LEASE_HEADER,
  ScanClaimResponseSchema,
  sealedScanHeaderContext,
  type ScanJob,
  type ScanResultRequestInput,
} from '@auditdeck/core';
import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { GET as reportPreviewRoute } from '../src/app/api/v1/audits/[id]/report/preview/route';
import { PATCH as updateAuditRoute } from '../src/app/api/v1/audits/[id]/route';
import { POST as scannerImportRoute } from '../src/app/api/v1/audits/[id]/scanner-imports/route';
import {
  GET as listScansRoute,
  POST as startScanRoute,
} from '../src/app/api/v1/audits/[id]/scans/route';
import { POST as transitionAuditRoute } from '../src/app/api/v1/audits/[id]/transition/route';
import { POST as claimRoute } from '../src/app/api/v1/scan-worker/claim/route';
import { POST as heartbeatRoute } from '../src/app/api/v1/scan-worker/runs/[id]/heartbeat/route';
import { POST as resultRoute } from '../src/app/api/v1/scan-worker/runs/[id]/result/route';
import { POST as stopScanRoute } from '../src/app/api/v1/scans/[id]/stop/route';
import { resetEnvCacheForTesting } from '../src/env';
import {
  buildRequest,
  canRunIntegration,
  createHarness,
  createOwnerWithMfa,
  createSignedDocument,
  createSignedPenTest,
  errorCode,
  inviteMember,
  params,
  type SignedInOwner,
  type SignedPenTest,
  type TestCookieJar,
} from './helpers/integration-harness';

import type { AuditScansDto, ScanRunDto } from '../src/server/services/scans';

const TOKEN = 'c3'.repeat(32);
const SOURCE_IP = '203.0.113.42';
const zapReport = readFileSync(
  new URL('../../../packages/core/tests/fixtures/scanners/zap-2.17.1.json', import.meta.url),
  'utf8',
);

describe.skipIf(!canRunIntegration)('Built-in scanning (FR-121 to FR-126)', () => {
  const harness = createHarness({ withS3: true });
  let db: pg.Pool;
  let owner: SignedInOwner;

  function configure(orgIds: readonly string[], token: string | null = TOKEN): void {
    process.env.SCAN_ORG_IDS = orgIds.join(',');
    process.env.SCAN_SOURCE_IP = SOURCE_IP;
    if (token === null) {
      delete process.env.SCAN_WORKER_TOKEN;
    } else {
      process.env.SCAN_WORKER_TOKEN = token;
    }
    resetEnvCacheForTesting();
  }

  beforeAll(async () => {
    await harness.setUp();
    db = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
    owner = await createOwnerWithMfa('scan');
  }, 60_000);

  beforeEach(async () => {
    // Left over from an earlier test or an aborted test run.
    await db.query(
      `UPDATE "ScanRun" SET status='FAILED', "endReason"='scanner_error', "endedAt"=now(), "leaseHash"=NULL, "sealedHeader"=NULL
       WHERE status IN ('QUEUED','RUNNING')`,
    );
    delete process.env.SCAN_WORKER_PUBLIC_KEY;
    configure([owner.orgId]);
  });

  afterAll(async () => {
    delete process.env.SCAN_ORG_IDS;
    delete process.env.SCAN_WORKER_TOKEN;
    delete process.env.SCAN_WORKER_PUBLIC_KEY;
    delete process.env.SCAN_SOURCE_IP;
    resetEnvCacheForTesting();
    await db?.end();
    await harness.tearDown();
    await disconnectDatabase();
  });

  // ------------------------------------------------------------- people
  const start = (audit: SignedPenTest, jar: TestCookieJar | undefined = owner.jar, body = {}) =>
    startScanRoute(
      buildRequest(`/api/v1/audits/${audit.auditId}/scans`, {
        method: 'POST',
        ...(jar ? { jar } : {}),
        body: {
          targetId: audit.targetId,
          kind: 'KNOWN_VULNERABILITIES',
          confirmedTerms: true,
          ...body,
        },
      }),
      params({ id: audit.auditId }),
    );
  const list = (audit: SignedPenTest, jar?: TestCookieJar) =>
    listScansRoute(
      buildRequest(`/api/v1/audits/${audit.auditId}/scans`, jar ? { jar } : {}),
      params({ id: audit.auditId }),
    );
  const stop = (runId: string, jar?: TestCookieJar) =>
    stopScanRoute(
      buildRequest(`/api/v1/scans/${runId}/stop`, { method: 'POST', ...(jar ? { jar } : {}) }),
      params({ id: runId }),
    );
  async function queue(audit: SignedPenTest, body = {}): Promise<ScanRunDto> {
    const res = await start(audit, owner.jar, body);
    const text = await res.text();
    expect(res.status, text).toBe(200);
    return (JSON.parse(text) as { scan: ScanRunDto }).scan;
  }
  async function overview(audit: SignedPenTest): Promise<AuditScansDto> {
    const res = await list(audit, owner.jar);
    expect(res.status).toBe(200);
    return (await res.json()) as AuditScansDto;
  }
  async function latest(audit: SignedPenTest): Promise<ScanRunDto> {
    return (await overview(audit)).runs[0]!;
  }

  // ------------------------------------------------------------- the fake scan server
  function workerRequest(
    path: string,
    options: { lease?: string; body?: unknown; token?: string },
  ) {
    const token = options.token ?? TOKEN;
    return new Request(`http://127.0.0.1:3000/api/v1/scan-worker${path}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        ...(token ? { Authorization: `Bearer ${token}` } : {}),
        ...(options.lease ? { [SCAN_LEASE_HEADER]: options.lease } : {}),
      },
      body: typeof options.body === 'string' ? options.body : JSON.stringify(options.body ?? {}),
    });
  }
  async function claim(): Promise<ScanJob | null> {
    const res = await claimRoute(workerRequest('/claim', {}));
    expect(res.status).toBe(200);
    return ScanClaimResponseSchema.parse(await res.json()).job;
  }
  const heartbeat = (job: Pick<ScanJob, 'runId' | 'lease'>, body: unknown = {}) =>
    heartbeatRoute(
      workerRequest(`/runs/${job.runId}/heartbeat`, { lease: job.lease, body }),
      params({ id: job.runId }),
    );
  const send = (
    job: Pick<ScanJob, 'runId' | 'lease'>,
    body: ScanResultRequestInput | string = { reason: 'finished', output: '' },
  ) =>
    resultRoute(
      workerRequest(`/runs/${job.runId}/result`, { lease: job.lease, body }),
      params({ id: job.runId }),
    );
  async function expectStop(job: ScanJob, reason: string): Promise<void> {
    expect(await (await heartbeat(job)).json()).toEqual({ action: 'stop', reason });
  }
  async function patchAudit(audit: SignedPenTest, body: unknown): Promise<void> {
    const res = await updateAuditRoute(
      buildRequest(`/api/v1/audits/${audit.auditId}`, { method: 'PATCH', jar: owner.jar, body }),
      params({ id: audit.auditId }),
    );
    expect(res.status, await res.clone().text()).toBe(200);
  }

  describe('Task 11.2: the life of a run', () => {
    it('queues, starts, beats, finishes and logs every step', async () => {
      const audit = await createSignedPenTest(owner, {
        outOfScope: ['payment system, ask bob@scanclient.example'],
      });
      const before = await overview(audit);
      expect(before).toMatchObject({ enabled: true, canStart: true, canStop: true, runs: [] });

      const run = await queue(audit);
      expect(run).toMatchObject({
        status: 'QUEUED',
        kind: 'KNOWN_VULNERABILITIES',
        requestsPerSecond: 10,
        hosts: [{ host: audit.host, ports: [80, 443] }],
        startedBy: { id: owner.userId },
      });

      const job = (await claim())!;
      expect(job).toMatchObject({
        runId: run.id,
        kind: 'KNOWN_VULNERABILITIES',
        plan: { requestsPerSecond: 10, hosts: [{ host: audit.host, ports: [80, 443] }] },
        terms: { sourceIps: [SOURCE_IP], scope: { inScope: [audit.host], outOfScope: [] } },
        signedIn: null,
      });
      // One scan at a time on the whole server.
      expect(await claim()).toBeNull();

      const beat = await heartbeat(job, { requestCount: 120 });
      expect(await beat.json()).toEqual({ action: 'continue' });
      expect(await latest(audit)).toMatchObject({ status: 'RUNNING', requestCount: 120 });

      const done = await send(job, {
        reason: 'finished',
        toolVersions: { nuclei: '3.11.1' },
        resolvedAddresses: { [audit.host]: ['198.51.100.20'] },
        requestCount: 400,
        output: '',
      });
      expect(await done.json()).toEqual({ status: 'COMPLETED', endReason: 'finished' });
      expect(await latest(audit)).toMatchObject({
        status: 'COMPLETED',
        endReason: 'finished',
        endMessage: 'The scan finished.',
        partial: false,
        requestCount: 400,
        toolVersions: { nuclei: '3.11.1' },
        resolvedAddresses: { [audit.host]: ['198.51.100.20'] },
      });

      const log = (await getRepositories().activity.list(owner.orgId, { limit: 100 })).filter(
        (entry) => entry.entityId === run.id,
      );
      expect(log.map((entry) => entry.action).sort()).toEqual([
        'scan.ended',
        'scan.queued',
        'scan.started',
      ]);
      for (const entry of log) {
        expect(entry.meta).toMatchObject({
          auditId: audit.auditId,
          targetId: audit.targetId,
          kind: 'KNOWN_VULNERABILITIES',
          hosts: [audit.host],
          requestsPerSecond: 10,
          startedById: owner.userId,
        });
      }
      expect(log.find((e) => e.action === 'scan.ended')?.meta).toMatchObject({
        endReason: 'finished',
      });
    });

    it('never sends names, contacts or e-mail addresses to the scan server', async () => {
      const audit = await createSignedPenTest(owner, {
        inScope: (host) => [host, 'portal of Nora Visser'],
        outOfScope: ['ask bob@scanclient.example'],
      });
      await queue(audit);
      const res = await claimRoute(workerRequest('/claim', {}));
      const text = await res.text();
      expect(text).toContain(audit.host);
      expect(text).not.toMatch(/visser|@|soc|Client BV|portal|billing|WSTG/i);
      const job = ScanClaimResponseSchema.parse(JSON.parse(text)).job!;
      expect(await (await heartbeat(job)).text()).toBe('{"action":"continue"}');
    });

    it('gives a run to only one of two callers at the same moment', async () => {
      const audit = await createSignedPenTest(owner);
      await queue(audit);
      const jobs = await Promise.all([claim(), claim(), claim()]);
      expect(jobs.filter((job) => job !== null)).toHaveLength(1);
    });

    it('refuses the wrong token, the wrong lease and a reused lease', async () => {
      const audit = await createSignedPenTest(owner);
      await queue(audit);
      for (const token of ['', 'wrong', `${TOKEN}x`]) {
        const res = await claimRoute(workerRequest('/claim', { token: token || ' ' }));
        expect(res.status).toBe(401);
      }
      const job = (await claim())!;
      expect((await heartbeat({ runId: job.runId, lease: 'x'.repeat(43) })).status).toBe(404);
      expect((await send({ runId: randomUUID(), lease: job.lease })).status).toBe(404);
      expect((await heartbeat(job, { extra: true })).status).toBe(422);
      expect((await send(job, 'not json')).status).toBe(400);

      expect((await send(job)).status).toBe(200);
      expect((await send(job)).status).toBe(404);
      expect((await heartbeat(job)).status).toBe(404);

      configure([owner.orgId], null);
      expect((await claimRoute(workerRequest('/claim', {}))).status).toBe(404);
      expect((await send(job)).status).toBe(404);
    });

    it('stops a queued run at once and a running one at the next heartbeat', async () => {
      const audit = await createSignedPenTest(owner);
      const queued = await queue(audit);
      const res = await stop(queued.id, owner.jar);
      expect(await res.json()).toMatchObject({
        scan: { status: 'STOPPED', endMessage: 'A person cancelled the scan before it started.' },
      });
      expect(await claim()).toBeNull();

      const running = await queue(audit);
      const job = (await claim())!;
      expect((await stop(running.id, owner.jar)).status).toBe(200);
      expect(await latest(audit)).toMatchObject({
        status: 'RUNNING',
        stopRequestedBy: { id: owner.userId },
      });
      await expectStop(job, 'stopped_by_person');
      // The stop wins over whatever the scan server reports.
      expect(await (await send(job, { reason: 'finished', output: '{}' })).json()).toEqual({
        status: 'STOPPED',
        endReason: 'stopped_by_person',
      });
      const ended = await latest(audit);
      expect((await stop(running.id, owner.jar)).status).toBe(200);
      expect(await latest(audit)).toEqual(ended);
    });

    it('stops when the scope, the signed document, the target or the audit status changes', async () => {
      const roe = (change: object) => ({
        objectiveDetails: { PENETRATION_SOCIAL_ENGINEERING: { rulesOfEngagement: change } },
      });
      const changes: ((audit: SignedPenTest) => Promise<unknown>)[] = [
        async (audit) => {
          const row = await getRepositories().audits.getById(owner.orgId, audit.auditId);
          await db.query(`UPDATE "Audit" SET scope=$1 WHERE id=$2`, [
            JSON.stringify({ ...(row.scope as object), inScope: [audit.host, 'extra.example'] }),
            audit.auditId,
          ]);
        },
        async (audit) => {
          const doc = await createSignedDocument(owner, audit.auditId);
          await patchAudit(
            audit,
            roe({ documentEvidenceId: doc, signedDate: '2026-12-01', signedBy: 'Nora Visser' }),
          );
        },
        async (audit) => {
          await db.query(`UPDATE "Target" SET identifiers=$1 WHERE id=$2`, [
            JSON.stringify({ urls: [`https://${audit.host}:8443/`] }),
            audit.targetId,
          ]);
        },
        async (audit) => {
          const res = await transitionAuditRoute(
            buildRequest(`/api/v1/audits/${audit.auditId}/transition`, {
              method: 'POST',
              jar: owner.jar,
              body: { status: 'IN_REVIEW' },
            }),
            params({ id: audit.auditId }),
          );
          if (res.status !== 200) {
            // The checklist is unfinished; the status is what this test is about.
            await db.query(`UPDATE "Audit" SET status='IN_REVIEW' WHERE id=$1`, [audit.auditId]);
          }
        },
        async () => configure([randomUUID()]),
        async (audit) =>
          db.query(`UPDATE "Audit" SET "deletedAt"=now() WHERE id=$1`, [audit.auditId]),
      ];
      for (const change of changes) {
        configure([owner.orgId]);
        const audit = await createSignedPenTest(owner);
        await queue(audit);
        const job = (await claim())!;
        expect(await (await heartbeat(job)).json()).toEqual({ action: 'continue' });
        await change(audit);
        await expectStop(job, 'terms_changed');
        expect(await (await send(job, { reason: 'finished', output: '{}' })).json()).toEqual({
          status: 'STOPPED',
          endReason: 'terms_changed',
        });
      }
    }, 60_000);

    it('ends the run when the agreed dates or the four hours are over, and keeps it as partial', async () => {
      const audit = await createSignedPenTest(owner);
      await queue(audit);
      const job = (await claim())!;
      await db.query(
        `UPDATE "ScanRun" SET "startedAt"=now() - interval '4 hours 1 second' WHERE id=$1`,
        [job.runId],
      );
      await expectStop(job, 'time_limit');
      expect((await send(job, { reason: 'time_limit', output: '' })).status).toBe(200);
      const run = await latest(audit);
      expect(run).toMatchObject({ status: 'COMPLETED', partial: true });
      expect(run.endMessage).toContain('The results cover only part of the site.');
      expect(run.evidenceId).not.toBeNull();

      // Cut off before the scanner wrote anything: nothing to label as partial.
      await queue(audit);
      expect((await send((await claim())!, { reason: 'time_limit' })).status).toBe(200);
      const empty = await latest(audit);
      expect(empty).toMatchObject({ status: 'COMPLETED', partial: false, evidenceId: null });
      expect(empty.endMessage).toBe(
        'The scan reached its time limit before it had results to keep.',
      );
    });

    it('does not start a queued run whose terms changed while it waited', async () => {
      const audit = await createSignedPenTest(owner);
      const run = await queue(audit);
      await db.query(`UPDATE "Audit" SET status='IN_REVIEW' WHERE id=$1`, [audit.auditId]);
      expect(await claim()).toBeNull();
      expect(await latest(audit)).toMatchObject({
        id: run.id,
        status: 'STOPPED',
        endReason: 'terms_changed',
        startedAt: null,
      });
    });

    it('settles a lost scan server after 90 seconds and an unclaimed run after an hour', async () => {
      const audit = await createSignedPenTest(owner);
      await queue(audit);
      const job = (await claim())!;
      await db.query(
        `UPDATE "ScanRun" SET "heartbeatAt"=now() - interval '91 seconds' WHERE id=$1`,
        [job.runId],
      );
      expect(await latest(audit)).toMatchObject({ status: 'FAILED', endReason: 'worker_lost' });
      expect((await send(job)).status).toBe(404);

      const waiting = await queue(audit);
      await db.query(`UPDATE "ScanRun" SET "queuedAt"=now() - interval '61 minutes' WHERE id=$1`, [
        waiting.id,
      ]);
      expect(await claim()).toBeNull();
      expect((await overview(audit)).runs.find((r) => r.id === waiting.id)).toMatchObject({
        status: 'FAILED',
        endReason: 'not_started_in_time',
      });
    });
  });

  describe('Task 11.4: results', () => {
    const nuclei = readFileSync(
      new URL('../../../packages/core/tests/fixtures/scanners/nuclei.jsonl', import.meta.url),
      'utf8',
    );
    const versions = { nuclei: '3.11.1', 'nuclei-templates': '10.5.4' };
    async function runScan(audit: SignedPenTest, output: string | null) {
      await queue(audit);
      const job = (await claim())!;
      const res = await send(job, { reason: 'finished', output, toolVersions: versions });
      expect(res.status, await res.clone().text()).toBe(200);
      return latest(audit);
    }
    async function drafts(audit: SignedPenTest) {
      const rows = await getRepositories().findings.listByAudit(owner.orgId, audit.auditId);
      return rows
        .map((row) => ({
          title: row.title,
          description: row.description,
          areaKey: row.areaKey,
          likelihood: row.likelihood,
          impact: row.impact,
          cweId: row.cweId,
          affectedLocations: row.affectedLocations,
          remediation: row.remediation,
          references: row.references,
          internalOnly: row.internalOnly,
          sharedWithAuditee: row.sharedWithAuditee,
          manuallyVerified: row.manuallyVerified,
          proofRequest: row.proofRequest,
          proofResponse: row.proofResponse,
        }))
        .sort((a, b) => a.title.localeCompare(b.title));
    }

    it('creates the same internal drafts as the file import, and nothing new the second time', async () => {
      const scanned = await createSignedPenTest(owner);
      const imported = await createSignedPenTest(owner);
      const res = await scannerImportRoute(
        buildRequest(`/api/v1/audits/${imported.auditId}/scanner-imports`, {
          method: 'POST',
          jar: owner.jar,
          body: { fileName: 'nuclei.jsonl', content: nuclei },
        }),
        params({ id: imported.auditId }),
      );
      expect(res.status).toBe(200);

      const run = await runScan(scanned, nuclei);
      const created = await drafts(scanned);
      expect(created.length).toBeGreaterThan(0);
      expect(created).toEqual(await drafts(imported));
      for (const draft of created) {
        expect(draft).toMatchObject({
          internalOnly: true,
          sharedWithAuditee: false,
          manuallyVerified: false,
          proofRequest: null,
          proofResponse: null,
        });
      }
      expect(run).toMatchObject({
        status: 'COMPLETED',
        scanner: 'nuclei',
        counts: { created: created.length, alreadyRecorded: 0, found: created.length },
      });

      const again = await runScan(scanned, nuclei);
      expect(again.countsMessage).toContain(
        `${created.length} found, 0 new, ${created.length} already recorded.`,
      );
      expect(await drafts(scanned)).toEqual(created);

      const audit = await getRepositories().audits.getById(owner.orgId, scanned.auditId);
      expect(audit.toolsUsed.filter((tool) => tool === 'nuclei 3.11.1')).toHaveLength(1);
      const log = await getRepositories().activity.list(owner.orgId, { limit: 200 });
      const fromScan = log.filter(
        (e) => e.action === 'finding.created' && (e.meta as { scanRunId?: string }).scanRunId,
      );
      expect(fromScan).toHaveLength(created.length);
      expect(fromScan[0]).toMatchObject({
        actorId: owner.userId,
        meta: { source: 'scan', scanRunId: run.id, scanner: 'nuclei' },
      });
    });

    it('starts an active website scan only with the second confirmation, and reads its report', async () => {
      const audit = await createSignedPenTest(owner, { kinds: ['WEBSITE_ACTIVE'] });
      expect((await start(audit, owner.jar, { kind: 'WEBSITE_ACTIVE' })).status).toBe(422);
      await queue(audit, { kind: 'WEBSITE_ACTIVE', confirmedFormSubmission: true });
      const job = (await claim())!;
      expect(job.kind).toBe('WEBSITE_ACTIVE');
      const res = await send(job, {
        reason: 'time_limit',
        output: zapReport,
        toolVersions: { zap: '2.17.1' },
      });
      expect(res.status).toBe(200);
      const run = await latest(audit);
      expect(run).toMatchObject({
        status: 'COMPLETED',
        partial: true,
        scanner: 'zap',
        endMessage: 'The scan reached its time limit. The results cover only part of the site.',
        counts: { found: 7, created: 7, informational: 1 },
      });
      const titles = (await drafts(audit)).map((draft) => draft.title);
      expect(titles).toContain('Cross Site Scripting (Reflected)');
      const log = await getRepositories().activity.list(owner.orgId, { limit: 50 });
      expect(log.find((e) => e.action === 'scan.queued')?.meta).toMatchObject({
        confirmedFormSubmission: true,
      });
    });

    it('keeps the list of open ports on the run, and drafts only the unusual ones', async () => {
      const audit = await createSignedPenTest(owner, { kinds: ['OPEN_PORTS'] });
      await queue(audit, { kind: 'OPEN_PORTS' });
      const job = (await claim())!;
      const host = job.plan.hosts[0]!.host;
      const output = [443, 6379, 80]
        .map((port) => JSON.stringify({ hosts: [host], ip: '198.51.100.20', port }))
        .join('\n');
      expect((await send(job, { reason: 'finished', output })).status).toBe(200);
      expect(await latest(audit)).toMatchObject({
        scanner: 'naabu',
        counts: { created: 1, openPorts: [{ hosts: [host], ports: [80, 443, 6379] }] },
        countsMessage:
          '3 open ports. 1 should not be open to the internet: 1 new, 0 already recorded.',
      });
      expect((await drafts(audit)).map((draft) => draft.title)).toEqual([
        `Port 6379 (Redis) is open to the internet on ${host}`,
      ]);
    });

    it('stores internal evidence for an empty result, and creates no findings', async () => {
      const audit = await createSignedPenTest(owner);
      const run = await runScan(audit, '');
      expect(run).toMatchObject({
        status: 'COMPLETED',
        countsMessage: 'No findings.',
        counts: { found: 0, created: 0 },
      });
      expect(await drafts(audit)).toEqual([]);
      const evidence = await getRepositories().evidence.getById(owner.orgId, run.evidenceId!);
      expect(evidence).toMatchObject({
        internalOnly: true,
        contentType: 'application/json',
        uploadedBy: { id: owner.userId },
      });
    });

    it('creates each finding once when the same result arrives twice at the same moment', async () => {
      const audit = await createSignedPenTest(owner);
      await queue(audit);
      const job = (await claim())!;
      const body = { reason: 'finished' as const, output: nuclei, toolVersions: versions };
      const statuses = (await Promise.all([send(job, body), send(job, body)])).map((r) => r.status);
      expect(statuses.sort()).toEqual([200, 404]);
      const created = await drafts(audit);
      expect(new Set(created.map((d) => d.title)).size).toBe(created.length);
    });

    it('fails cleanly on output that is missing, broken or too large', async () => {
      const audit = await createSignedPenTest(owner);
      expect(await runScan(audit, null)).toMatchObject({ endReason: 'scanner_error' });
      expect(await runScan(audit, '{"template-id":')).toMatchObject({
        status: 'FAILED',
        endReason: 'scanner_error',
      });
      expect(await runScan(audit, 'x'.repeat(5_000_001))).toMatchObject({
        status: 'FAILED',
        endReason: 'result_too_large',
        evidenceId: null,
      });
      await queue(audit);
      const job = (await claim())!;
      const res = await send(job, { reason: 'finished', output: 'x'.repeat(9_500_000) });
      expect(await res.json()).toEqual({ status: 'FAILED', endReason: 'result_too_large' });
      expect(await drafts(audit)).toEqual([]);
    });

    it('creates nothing for an audit that has left the testing phase, or after a stop', async () => {
      const audit = await createSignedPenTest(owner);
      const run = await queue(audit);
      const job = (await claim())!;
      expect((await stop(run.id, owner.jar)).status).toBe(200);
      await send(job, { reason: 'finished', output: nuclei });
      expect(await latest(audit)).toMatchObject({ status: 'STOPPED', evidenceId: null });

      await queue(audit);
      const second = (await claim())!;
      await db.query(`UPDATE "Audit" SET status='IN_REVIEW' WHERE id=$1`, [audit.auditId]);
      await send(second, { reason: 'finished', output: nuclei });
      expect(await latest(audit)).toMatchObject({
        status: 'STOPPED',
        endReason: 'terms_changed',
        evidenceId: null,
      });
      expect(await drafts(audit)).toEqual([]);
    });

    it('keeps hostile text as text, and out of the report', async () => {
      const audit = await createSignedPenTest(owner);
      const script = '<script>alert(1)</script>';
      const run = await runScan(
        audit,
        [
          'null',
          JSON.stringify({
            'template-id': `x${script}`,
            info: {
              name: `Planted ${script}\u0000`,
              severity: 'critical',
              description: `See ${script}`,
              reference: [`https://ref.example/${script}`],
              classification: { 'cwe-id': ['cwe-79'] },
            },
            'matched-at': `https://${audit.host}/?q=${script}`,
          }),
        ].join('\n'),
      );
      expect(run.counts).toMatchObject({ found: 1, created: 1 });
      const [draft] = await drafts(audit);
      expect(draft).toMatchObject({ internalOnly: true, cweId: 'CWE-79' });
      expect(draft!.title).toContain(script);

      const report = await reportPreviewRoute(
        buildRequest(`/api/v1/audits/${audit.auditId}/report/preview`, { jar: owner.jar }),
        params({ id: audit.auditId }),
      );
      const text = await report.text();
      expect(text).not.toContain('Planted');
    });

    it('names the audit lead as the author when the person who started has left', async () => {
      const audit = await createSignedPenTest(owner);
      await queue(audit);
      const job = (await claim())!;
      await db.query(`UPDATE "ScanRun" SET "startedById"=NULL WHERE id=$1`, [job.runId]);
      await send(job, { reason: 'finished', output: nuclei, toolVersions: versions });
      const run = await latest(audit);
      const evidence = await getRepositories().evidence.getById(owner.orgId, run.evidenceId!);
      const row = await getRepositories().audits.getById(owner.orgId, audit.auditId);
      expect(evidence.uploadedBy.id).toBe(row.leadId);
    });
  });

  describe('Task 11.7: scans behind a login', () => {
    const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
    const secret = 'session=s3cr3t-c00kie-v4lue';
    const kinds = ['KNOWN_VULNERABILITIES', 'WEBSITE_PASSIVE', 'WEBSITE_ACTIVE', 'SIGNED_IN'];
    const login = (host: string, change = {}) => ({
      kind: 'WEBSITE_PASSIVE',
      signedIn: {
        headerName: 'Cookie',
        headerValue: secret,
        checkUrl: `https://${host}/account`,
        checkText: 'Sign out',
        ...change,
      },
    });
    /** What the scan server does (apps/scan-worker/src/signed-in.ts). */
    const open = (job: ScanJob): string => {
      const { headerName, sealedHeader } = job.signedIn!;
      const bytes = (text: string) => Buffer.from(text, 'base64');
      const key = privateDecrypt(
        { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
        bytes(sealedHeader.wrappedKey),
      );
      const decipher = createDecipheriv('aes-256-gcm', key, bytes(sealedHeader.iv));
      const context = { runId: job.runId, headerName, hosts: job.plan.hosts };
      decipher.setAAD(Buffer.from(sealedScanHeaderContext(context), 'utf8'));
      decipher.setAuthTag(bytes(sealedHeader.tag));
      const value = decipher.update(bytes(sealedHeader.ciphertext));
      return Buffer.concat([value, decipher.final()]).toString('utf8');
    };
    const sealed = async (runId: string): Promise<unknown> =>
      (
        await db.query<{ sealedHeader: unknown }>(
          `SELECT "sealedHeader" FROM "ScanRun" WHERE id=$1`,
          [runId],
        )
      ).rows[0]!.sealedHeader;

    beforeEach(() => {
      process.env.SCAN_WORKER_PUBLIC_KEY = publicKey
        .export({ type: 'spki', format: 'der' })
        .toString('base64');
      resetEnvCacheForTesting();
    });

    it('seals the header so that only the scan server can open it, and never shows it', async () => {
      const lines: unknown[] = [];
      const spies = (['log', 'info', 'warn', 'error'] as const).map((level) =>
        vi.spyOn(console, level).mockImplementation((...args) => void lines.push(args)),
      );
      try {
        const audit = await createSignedPenTest(owner, { kinds });
        const started = await start(audit, owner.jar, login(audit.host));
        const startedText = await started.text();
        expect(started.status, startedText).toBe(200);
        const { scan } = JSON.parse(startedText) as { scan: ScanRunDto };
        expect(scan).toMatchObject({ kind: 'WEBSITE_PASSIVE', signedIn: true });
        expect(await sealed(scan.id)).toMatchObject({ wrappedKey: expect.any(String) });

        const claimed = await claimRoute(workerRequest('/claim', {}));
        const claimedText = await claimed.text();
        const job = ScanClaimResponseSchema.parse(JSON.parse(claimedText)).job!;
        expect(job.signedIn).toMatchObject({
          headerName: 'Cookie',
          checkUrl: `https://${audit.host}/account`,
          checkText: 'Sign out',
        });
        expect(open(job)).toBe(secret);
        expect(() => open({ ...job, runId: 'another-run' })).toThrow();
        // Handed out once, and gone from the database at that moment.
        expect(await sealed(scan.id)).toBeNull();
        expect(await (await heartbeat(job)).json()).toEqual({ action: 'continue' });
        expect(await (await send(job, { reason: 'signed_out' })).json()).toEqual({
          status: 'STOPPED',
          endReason: 'signed_out',
        });

        const { rows } = await db.query<{ row: string }>(
          `SELECT row_to_json(r)::text AS row FROM "ScanRun" r WHERE id=$1`,
          [scan.id],
        );
        const everything = [
          startedText,
          claimedText,
          JSON.stringify(await overview(audit)),
          JSON.stringify(await getRepositories().activity.list(owner.orgId, { limit: 100 })),
          JSON.stringify(lines),
          rows[0]!.row,
        ];
        for (const text of everything) {
          expect(text).not.toContain('s3cr3t-c00kie-v4lue');
        }
        for (const text of [startedText, everything[2], everything[3]]) {
          expect(text).not.toContain('sealedHeader');
        }
      } finally {
        spies.forEach((spy) => spy.mockRestore());
      }
    });

    it('removes the stored header whatever ends the run', async () => {
      const audit = await createSignedPenTest(owner, { kinds });
      const cases: ((run: ScanRunDto) => Promise<string>)[] = [
        async (run) => {
          await stop(run.id, owner.jar);
          return 'stopped_by_person';
        },
        async (run) => {
          await db.query(`UPDATE "ScanRun" SET "queuedAt"=now() - interval '2 hours' WHERE id=$1`, [
            run.id,
          ]);
          await overview(audit);
          return 'not_started_in_time';
        },
        async () => {
          await send((await claim())!, { reason: 'finished', output: zapReport });
          return 'finished';
        },
        async () => {
          await send((await claim())!, { reason: 'scanner_error' });
          return 'scanner_error';
        },
        async (run) => {
          const job = (await claim())!;
          await stop(run.id, owner.jar);
          await send(job, { reason: 'finished', output: zapReport });
          return 'stopped_by_person';
        },
        async (run) => {
          await claim();
          await db.query(
            `UPDATE "ScanRun" SET "heartbeatAt"=now() - interval '2 minutes' WHERE id=$1`,
            [run.id],
          );
          await overview(audit);
          return 'worker_lost';
        },
      ];
      for (const end of cases) {
        const run = await queue(audit, login(audit.host));
        expect(await sealed(run.id)).not.toBeNull();
        const reason = await end(run);
        const ended = (await overview(audit)).runs.find((r) => r.id === run.id);
        expect(ended?.endReason).toBe(reason);
        expect(await sealed(run.id), reason).toBeNull();
      }
      // The database refuses to keep it on a run that has ended.
      const run = await queue(audit, login(audit.host));
      await expect(
        db.query(`UPDATE "ScanRun" SET status='FAILED' WHERE id=$1`, [run.id]),
      ).rejects.toThrow(/sealedHeader_active_check/);
    });

    it('asks for the test account, the right kind, an approved page and a signature', async () => {
      const audit = await createSignedPenTest(owner, { kinds });
      const refused = async (body: object, status: number, message: string) => {
        const res = await start(audit, owner.jar, body);
        const text = await res.text();
        expect(res.status, text).toBe(status);
        expect(text).toContain(message);
        expect(text).not.toContain('s3cr3t');
      };
      const active = {
        ...login(audit.host),
        kind: 'WEBSITE_ACTIVE',
        confirmedFormSubmission: true,
      };
      await refused(active, 422, 'test account');
      await refused({ ...login(audit.host), kind: 'KNOWN_VULNERABILITIES' }, 422, 'website scan');
      await refused(login(audit.host, { headerValue: `${secret}\r\nX-A: b` }), 422, 'one line');
      await refused(login(audit.host, { headerName: 'Host' }), 422, 'cannot be set');
      await refused(login('elsewhere.example'), 409, 'not on a site of this scan');
      await refused(
        login(audit.host, { checkUrl: `http://${audit.host}/account` }),
        409,
        'not on a site of this scan',
      );
      const optionOf = async (which: SignedPenTest) =>
        (await overview(which)).targets[0]!.options.find((o) => o.kind === 'WEBSITE_PASSIVE');
      expect(await optionOf(audit)).toMatchObject({ signedIn: { ready: true, message: null } });

      delete process.env.SCAN_WORKER_PUBLIC_KEY;
      resetEnvCacheForTesting();
      await refused(login(audit.host), 409, 'not set up on this server');
      expect(await optionOf(audit)).toMatchObject({ ready: true, signedIn: { ready: false } });

      const without = await createSignedPenTest(owner, { kinds: ['WEBSITE_PASSIVE'] });
      expect(await optionOf(without)).toMatchObject({ ready: true, signedIn: null });
      const res = await start(without, owner.jar, login(without.host));
      expect(res.status).toBe(409);
      expect(await res.text()).toContain('do not allow this kind of scan');
    });
  });

  describe('Task 11.2: who may scan', () => {
    it('refuses an organization that the server does not list, also with signed terms', async () => {
      const other = await createOwnerWithMfa('scan-other');
      const audit = await createSignedPenTest(other);
      const res = await start(audit, other.jar);
      expect(res.status).toBe(409);
      expect(await res.text()).toContain('not switched on for your organization');
      const overviewRes = await list(audit, other.jar);
      expect(await overviewRes.json()).toMatchObject({
        enabled: false,
        canStart: false,
        targets: [],
      });

      configure([]);
      const own = await createSignedPenTest(owner);
      expect((await start(own)).status).toBe(409);
      expect((await overview(own)).enabled).toBe(false);
    });

    it('explains unsigned terms, a missing kind, and asks for the confirmation', async () => {
      const unsigned = await createSignedPenTest(owner, { signed: false });
      const res = await start(unsigned);
      expect(res.status).toBe(409);
      expect(await res.text()).toContain('not signed yet');

      const audit = await createSignedPenTest(owner);
      const kind = await start(audit, owner.jar, { kind: 'OPEN_PORTS' });
      expect(kind.status).toBe(409);
      expect((await start(audit, owner.jar, { confirmedTerms: false })).status).toBe(422);
      expect((await start(audit, owner.jar, { kind: 'WEBSITE_ACTIVE' })).status).toBe(422);
      expect((await start(audit, owner.jar, { targetId: randomUUID() })).status).toBe(409);
    });

    it('runs one scan per site across organizations, without naming the other', async () => {
      const other = await createOwnerWithMfa('scan-second');
      configure([owner.orgId, other.orgId]);
      const mine = await createSignedPenTest(owner);
      const theirs = await createSignedPenTest(other, {
        inScope: () => [mine.host],
        urls: () => [`https://${mine.host}/shop`],
      });
      const results = await Promise.all([start(mine), start(theirs, other.jar)]);
      expect(results.map((r) => r.status).sort()).toEqual([200, 409]);
      const refused = results.find((r) => r.status === 409)!;
      expect(((await refused.json()) as { error: { message: string } }).error.message).toMatch(
        /^Another scan is already queued or running for this site\.?$/,
      );
    });

    it('queues at most five scans per organization', async () => {
      const audits: SignedPenTest[] = [];
      for (let i = 0; i < 6; i += 1) {
        audits.push(await createSignedPenTest(owner));
      }
      for (const audit of audits.slice(0, 5)) {
        await queue(audit);
      }
      const res = await start(audits[5]!);
      expect(res.status).toBe(409);
      expect(await res.text()).toContain('5 scans waiting');
    }, 60_000);

    it('lets an assigned auditor watch and stop, a lead start, and nobody else in', async () => {
      const audit = await createSignedPenTest(owner);
      const auditor = await inviteMember(harness, owner, 'AUDITOR', 'scan');
      const viewer = await inviteMember(harness, owner, 'VIEWER', 'scan');
      const responder = await inviteMember(harness, owner, 'VIEWER', 'scan-responder');
      await db.query(
        `UPDATE "Membership" SET role='AUDITEE_RESPONDER' WHERE "userId"=$1 AND "orgId"=$2`,
        [responder.userId, owner.orgId],
      );
      await db.query(`INSERT INTO "AuditResponder" ("auditId","userId") VALUES ($1,$2)`, [
        audit.auditId,
        responder.userId,
      ]);
      const run = await queue(audit);

      expect((await list(audit)).status).toBe(401);
      expect((await stop(run.id)).status).toBe(401);
      expect((await list(audit, auditor.jar)).status).toBe(403);
      expect((await stop(run.id, auditor.jar)).status).toBe(403);
      for (const outsider of [viewer, responder]) {
        expect((await list(audit, outsider.jar)).status).toBe(403);
        expect((await start(audit, outsider.jar)).status).toBe(403);
        expect((await stop(run.id, outsider.jar)).status).toBe(403);
      }

      await db.query(`INSERT INTO "AuditAssignee" ("auditId","userId") VALUES ($1,$2)`, [
        audit.auditId,
        auditor.userId,
      ]);
      expect(await (await list(audit, auditor.jar)).json()).toMatchObject({
        canStart: false,
        canStop: true,
        runs: [{ id: run.id }],
      });
      expect((await start(audit, auditor.jar)).status).toBe(403);

      const stranger = await createOwnerWithMfa('scan-stranger');
      const foreign = await stop(run.id, stranger.jar);
      expect(foreign.status).toBe(404);
      expect(await errorCode(foreign)).toBe('NOT_FOUND');
      expect((await list(audit, stranger.jar)).status).toBe(404);

      expect((await stop(run.id, auditor.jar)).status).toBe(200);
      expect(await latest(audit)).toMatchObject({
        status: 'STOPPED',
        stopRequestedBy: { id: auditor.userId },
      });
    });
  });
});
