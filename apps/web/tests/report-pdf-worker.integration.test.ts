/**
 * PLAN 7.2: PDF rendering split for serverless hosts.
 * - `REPORT_PDF_MODE=deferred`: the web tier never launches Chromium; publish does not render and a
 *   missing PDF answers 503 + Retry-After instead of rendering inline.
 * - The worker sweep renders every snapshot without a PDF, loading the HTML from
 *   `REPORT_RENDER_BASE_URL` with the render token, and gives up on a snapshot after 5 failures.
 */
import { randomUUID } from 'node:crypto';
import { readFileSync } from 'node:fs';
import http from 'node:http';
import { type AddressInfo } from 'node:net';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import pg from 'pg';
import { afterAll, beforeAll, beforeEach, describe, expect, it } from 'vitest';

import { disconnectDatabase, getRepositories } from '@auditdeck/db';

import { startS3TestServer, type RunningS3TestServer } from '../e2e/helpers/s3-test-server';
import { GET as getReportHtmlRoute } from '../src/app/api/v1/reports/[id]/html/route';
import { resetEnvCacheForTesting } from '../src/env';
import { ApiError } from '../src/server/errors';
import { REPORT_RENDER_TOKEN_HEADER } from '../src/server/report-render-token';
import {
  REPORT_PDF_WORKER_MAX_ATTEMPTS,
  resetReportPdfWorkerStateForTesting,
  sweepPendingReportPdfs,
} from '../src/server/services/report-pdf-worker';
import {
  enqueueReportPdfJob,
  PDF_NOT_READY_RETRY_AFTER_SECONDS,
  resolveSnapshotPdfBytesForOrg,
  setDeferredPdfWaitMsForTesting,
  setReportChromiumForTesting,
  waitForAllInFlightReportPdfJobsForTesting,
  type PlaywrightChromiumLike,
} from '../src/server/services/reports';
import { setEvidenceStorageConfigForTesting } from '../src/server/storage/s3';

const TEST_S3_BUCKET = 'evidence';
const TEST_S3_ACCESS_KEY = 'pdf_worker_s3_access_key';
const TEST_S3_SECRET_KEY = 'pdf_worker_s3_secret_key_value';
const FAKE_PDF = Buffer.from('%PDF-1.7\n% AuditDeck worker test\n%%EOF\n', 'utf8');
// Snapshot of buildReportModel() for packages/report's internal-vulnerability fixture.
const REPORT_MODEL_JSON = readFileSync(
  path.join(
    path.dirname(fileURLToPath(import.meta.url)),
    'fixtures/report-model.internal-vulnerability.json',
  ),
  'utf8',
);
const canRun = Boolean(process.env.CI) || Boolean(process.env.DATABASE_URL);

interface FakeChromiumLog {
  readonly fetchedUrls: string[];
  readonly htmlStatuses: number[];
  readonly htmlBodies: string[];
}

/** Stands in for Playwright: fetches the render URL with the render token, returns fixed bytes. */
function fakeChromium(log: FakeChromiumLog): PlaywrightChromiumLike {
  return {
    async launch() {
      return {
        async newContext(options) {
          const headers = options?.extraHTTPHeaders ?? {};
          return {
            async route() {},
            async newPage() {
              return {
                async goto(url: string) {
                  log.fetchedUrls.push(url);
                  const res = await fetch(url, { headers: { ...headers } });
                  log.htmlStatuses.push(res.status);
                  log.htmlBodies.push(await res.text());
                  return { status: () => res.status };
                },
                async pdf() {
                  return FAKE_PDF;
                },
              };
            },
            async close() {},
          };
        },
        async close() {},
      };
    },
  };
}

const brokenChromium: PlaywrightChromiumLike = {
  async launch() {
    throw new Error("browserType.launch: Executable doesn't exist");
  },
};

async function seedOrgWithSnapshots(
  db: pg.Pool,
  versions: number,
): Promise<{
  readonly orgId: string;
  readonly reportIds: readonly string[];
}> {
  const orgId = randomUUID();
  const userId = randomUUID();
  const auditeeId = randomUUID();
  const auditId = randomUUID();

  await db.query(`INSERT INTO "Organization" (id,name,slug) VALUES ($1,$2,$3)`, [
    orgId,
    'PDF worker org',
    `pdf-worker-${orgId}`,
  ]);
  await db.query(`INSERT INTO "User" (id,email,name) VALUES ($1,$2,$3)`, [
    userId,
    `pdf-worker-${userId}@example.test`,
    'PDF worker owner',
  ]);
  await db.query(`INSERT INTO "Auditee" (id,"orgId",name,"isSelf") VALUES ($1,$2,$3,true)`, [
    auditeeId,
    orgId,
    'Self',
  ]);
  await db.query(
    `INSERT INTO "Audit" (id,"orgId","auditeeId",title,status,"leadId",party,objectives,"partyDetails","objectiveDetails",scope)
     VALUES ($1,$2,$3,$4,'PUBLISHED',$5,'INTERNAL','{VULNERABILITY_CONFIGURATION}','{}','{}','{}')`,
    [auditId, orgId, auditeeId, 'PDF worker audit', userId],
  );

  const reportIds: string[] = [];
  for (let version = 1; version <= versions; version += 1) {
    const reportId = randomUUID();
    await db.query(
      `INSERT INTO "ReportSnapshot" (id,"orgId","auditId",version,data,markdown,"publishedById")
       VALUES ($1,$2,$3,$4,$5,$6,$7)`,
      [reportId, orgId, auditId, version, REPORT_MODEL_JSON, '# report', userId],
    );
    reportIds.push(reportId);
  }
  return { orgId, reportIds };
}

async function expectPdfNotReady(orgId: string, reportId: string): Promise<void> {
  const snapshot = await getRepositories().reports.getById(orgId, reportId);
  const err = await resolveSnapshotPdfBytesForOrg(orgId, snapshot).then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(ApiError);
  expect((err as ApiError).status).toBe(503);
  expect((err as ApiError).code).toBe('SERVICE_UNAVAILABLE');
  expect((err as ApiError).headers?.['Retry-After']).toBe(
    String(PDF_NOT_READY_RETRY_AFTER_SECONDS),
  );
}

describe.skipIf(!canRun)(
  'Task 7.2 deferred PDF rendering and the PDF worker sweep (PostgreSQL 16)',
  () => {
    let db: pg.Pool;
    let s3Server: RunningS3TestServer | null = null;
    let htmlRenderServer: http.Server | null = null;
    const savedEnv = {
      mode: process.env.REPORT_PDF_MODE,
      renderBase: process.env.REPORT_RENDER_BASE_URL,
    };

    beforeAll(async () => {
      process.env.APP_NAME ??= 'AuditDeck';
      // APP_URL deliberately points nowhere: rendering must use REPORT_RENDER_BASE_URL.
      process.env.APP_URL = 'http://127.0.0.1:9';
      process.env.BETTER_AUTH_URL = 'http://127.0.0.1:9';
      process.env.BETTER_AUTH_SECRET ??= 's'.repeat(48);
      process.env.S3_REGION = 'us-east-1';
      process.env.S3_BUCKET = TEST_S3_BUCKET;
      process.env.S3_ACCESS_KEY_ID = TEST_S3_ACCESS_KEY;
      process.env.S3_SECRET_ACCESS_KEY = TEST_S3_SECRET_KEY;
      process.env.S3_FORCE_PATH_STYLE = 'true';
      process.env.SMTP_HOST ??= '127.0.0.1';
      process.env.SMTP_PORT ??= '1025';
      process.env.EMAIL_FROM ??= 'noreply@example.test';

      s3Server = await startS3TestServer({
        port: 0,
        host: '127.0.0.1',
        bucket: TEST_S3_BUCKET,
        region: 'us-east-1',
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        reuseExternalIfListening: false,
      });
      process.env.S3_ENDPOINT = s3Server.endpoint;
      setEvidenceStorageConfigForTesting({
        endpoint: s3Server.endpoint,
        region: 'us-east-1',
        bucket: TEST_S3_BUCKET,
        accessKeyId: TEST_S3_ACCESS_KEY,
        secretAccessKey: TEST_S3_SECRET_KEY,
        forcePathStyle: true,
      });

      // The worker's own loopback HTTP server, serving only the snapshot HTML route.
      htmlRenderServer = http.createServer((req, res) => {
        void (async () => {
          const reqUrl = new URL(req.url ?? '/', 'http://127.0.0.1');
          const match = /^\/api\/v1\/reports\/([^/]+)\/html$/.exec(reqUrl.pathname);
          if (!match?.[1]) {
            res.writeHead(404).end('Not Found');
            return;
          }
          const headers = new Headers();
          const token = req.headers[REPORT_RENDER_TOKEN_HEADER];
          if (typeof token === 'string') {
            headers.set(REPORT_RENDER_TOKEN_HEADER, token);
          }
          const webRes = await getReportHtmlRoute(
            new Request(`http://127.0.0.1${reqUrl.pathname}`, { headers }),
            { params: Promise.resolve({ id: decodeURIComponent(match[1]) }) },
          );
          res.writeHead(webRes.status, { 'Content-Type': 'text/html; charset=utf-8' });
          res.end(await webRes.text());
        })().catch(() => {
          res.writeHead(500).end('Internal Error');
        });
      });
      await new Promise<void>((resolve) => {
        htmlRenderServer!.listen(0, '127.0.0.1', () => resolve());
      });
      const port = (htmlRenderServer.address() as AddressInfo).port;
      process.env.REPORT_RENDER_BASE_URL = `http://127.0.0.1:${String(port)}`;

      db = new pg.Pool({ connectionString: process.env.DATABASE_URL, max: 2 });
    });

    beforeEach(() => {
      process.env.REPORT_PDF_MODE = 'deferred';
      resetEnvCacheForTesting();
      resetReportPdfWorkerStateForTesting();
      setReportChromiumForTesting(null);
      setDeferredPdfWaitMsForTesting(0);
    });

    afterAll(async () => {
      await waitForAllInFlightReportPdfJobsForTesting();
      setReportChromiumForTesting(null);
      setDeferredPdfWaitMsForTesting(null);
      setEvidenceStorageConfigForTesting(null);
      if (savedEnv.mode === undefined) delete process.env.REPORT_PDF_MODE;
      else process.env.REPORT_PDF_MODE = savedEnv.mode;
      if (savedEnv.renderBase === undefined) delete process.env.REPORT_RENDER_BASE_URL;
      else process.env.REPORT_RENDER_BASE_URL = savedEnv.renderBase;
      resetEnvCacheForTesting();
      if (htmlRenderServer) {
        await new Promise<void>((resolve) => htmlRenderServer!.close(() => resolve()));
      }
      if (s3Server) {
        await s3Server.close();
      }
      await db?.end();
      await disconnectDatabase();
    });

    it('deferred mode never launches Chromium in the web tier and answers 503 + Retry-After until the worker has rendered', async () => {
      const { orgId, reportIds } = await seedOrgWithSnapshots(db, 1);
      const reportId = reportIds[0]!;
      let launches = 0;
      setReportChromiumForTesting({
        async launch() {
          launches += 1;
          throw new Error('the web tier must not launch Chromium in deferred mode');
        },
      });

      enqueueReportPdfJob({ orgId, reportId });
      await waitForAllInFlightReportPdfJobsForTesting();
      await expectPdfNotReady(orgId, reportId);
      expect(launches).toBe(0);
    });

    it('the worker sweep renders every pending snapshot from REPORT_RENDER_BASE_URL, after which the web tier serves the PDF', async () => {
      const { orgId, reportIds } = await seedOrgWithSnapshots(db, 2);
      const log: FakeChromiumLog = { fetchedUrls: [], htmlStatuses: [], htmlBodies: [] };
      setReportChromiumForTesting(fakeChromium(log));

      const result = await sweepPendingReportPdfs({ onlyOrgId: orgId });
      expect(result).toEqual({ rendered: 2, failed: 0, skipped: 0 });
      expect(log.fetchedUrls).toEqual(
        reportIds.map((id) => `${process.env.REPORT_RENDER_BASE_URL!}/api/v1/reports/${id}/html`),
      );
      expect(log.htmlStatuses).toEqual([200, 200]);
      expect(log.htmlBodies[0]).toContain('Website Security Audit Checklist for');

      // Back in the web tier (deferred): the stored PDF is served without any Chromium.
      setReportChromiumForTesting(brokenChromium);
      for (const reportId of reportIds) {
        const snapshot = await getRepositories().reports.getById(orgId, reportId);
        expect(snapshot.pdfKey).toMatch(/\.pdf$/);
        const downloaded = await resolveSnapshotPdfBytesForOrg(orgId, snapshot);
        expect(Buffer.from(downloaded.pdfBytes).equals(FAKE_PDF)).toBe(true);
      }

      // Nothing left to do on the next sweep.
      expect(await sweepPendingReportPdfs({ onlyOrgId: orgId })).toEqual({
        rendered: 0,
        failed: 0,
        skipped: 0,
      });
    });

    it('in deferred mode a download clicked right after publishing waits for the worker instead of failing', async () => {
      const { orgId, reportIds } = await seedOrgWithSnapshots(db, 1);
      const reportId = reportIds[0]!;
      setDeferredPdfWaitMsForTesting(10_000);
      setReportChromiumForTesting(
        fakeChromium({ fetchedUrls: [], htmlStatuses: [], htmlBodies: [] }),
      );

      const snapshot = await getRepositories().reports.getById(orgId, reportId);
      const started = Date.now();
      const download = resolveSnapshotPdfBytesForOrg(orgId, snapshot);
      // The worker picks the report up while the request is waiting.
      await new Promise((resolve) => setTimeout(resolve, 1_200));
      expect(await sweepPendingReportPdfs({ onlyOrgId: orgId })).toMatchObject({ rendered: 1 });

      const downloaded = await download;
      expect(Buffer.from(downloaded.pdfBytes).equals(FAKE_PDF)).toBe(true);
      expect(Date.now() - started).toBeLessThan(10_000);
    });

    it(`the worker stops retrying a snapshot after ${String(REPORT_PDF_WORKER_MAX_ATTEMPTS)} failed renders and leaves it downloadable as Markdown`, async () => {
      const { orgId, reportIds } = await seedOrgWithSnapshots(db, 1);
      setReportChromiumForTesting(brokenChromium);

      for (let attempt = 1; attempt <= REPORT_PDF_WORKER_MAX_ATTEMPTS; attempt += 1) {
        expect(await sweepPendingReportPdfs({ onlyOrgId: orgId })).toEqual({
          rendered: 0,
          failed: 1,
          skipped: 0,
        });
      }
      expect(await sweepPendingReportPdfs({ onlyOrgId: orgId })).toEqual({
        rendered: 0,
        failed: 0,
        skipped: 1,
      });
      await expectPdfNotReady(orgId, reportIds[0]!);
    });
  },
);
