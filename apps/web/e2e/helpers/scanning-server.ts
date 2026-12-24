import { spawn } from 'node:child_process';
import { createHash, generateKeyPairSync, randomBytes, randomUUID } from 'node:crypto';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

import { expect, type APIRequestContext, type Page } from '@playwright/test';

/** Documentation address (RFC 5737). No test sends anything to it. */
export const SCAN_SOURCE_IP = '203.0.113.42';

export interface ScanningServer {
  readonly url: string;
  /** Takes the next job, like the scan server does. */
  claim(): Promise<{ readonly runId: string; readonly lease: string; readonly signedIn?: unknown }>;
  heartbeat(
    job: { readonly runId: string; readonly lease: string },
    body?: object,
  ): Promise<unknown>;
  result(job: { readonly runId: string; readonly lease: string }, body: object): Promise<unknown>;
  close(): Promise<void>;
}

/**
 * Scanning works only for organizations that the server's settings name, and a test's organization
 * exists only after its sign-up. So these tests start a second web server of the same build, and
 * play the scan server themselves. The session cookie works on both, because cookies ignore ports.
 */
export async function startScanningServer(orgId: string): Promise<ScanningServer> {
  const port = 3100 + Math.floor(Math.random() * 800);
  const url = `http://127.0.0.1:${port}`;
  const token = randomBytes(32).toString('hex');
  const { publicKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });
  const webDir = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../..');
  const child = spawn(
    process.execPath,
    [path.join(webDir, 'node_modules/next/dist/bin/next'), 'start', '-p', String(port)],
    {
      cwd: webDir,
      stdio: 'ignore',
      env: {
        ...process.env,
        APP_URL: url,
        BETTER_AUTH_URL: url,
        SCAN_ORG_IDS: orgId,
        SCAN_WORKER_TOKEN: token,
        SCAN_SOURCE_IP,
        SCAN_WORKER_PUBLIC_KEY: publicKey
          .export({ type: 'spki', format: 'der' })
          .toString('base64'),
      },
    },
  );
  const kill = async () => {
    if (child.exitCode === null && child.signalCode === null) {
      const exited = new Promise((resolve) => child.once('exit', resolve));
      child.kill('SIGKILL');
      await exited;
    }
  };
  const deadline = Date.now() + 30_000;
  for (;;) {
    const ready = await fetch(`${url}/sign-in`).then(
      (res) => res.status < 500,
      () => false,
    );
    if (ready) {
      break;
    }
    if (Date.now() > deadline || child.exitCode !== null) {
      await kill();
      throw new Error('The second web server did not start. Run `next build` first.');
    }
    await new Promise((resolve) => setTimeout(resolve, 250));
  }

  const post = async (route: string, body: object, lease?: string) => {
    const res = await fetch(`${url}/api/v1/scan-worker${route}`, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${token}`,
        ...(lease ? { 'x-auditdeck-lease': lease } : {}),
      },
      body: JSON.stringify(body),
    });
    expect(res.status, `${route} should be accepted`).toBe(200);
    return (await res.json()) as unknown;
  };
  const claimed: { runId: string; lease: string }[] = [];
  return {
    url,
    claim: async () => {
      const { job } = (await post('/claim', {})) as {
        job: { runId: string; lease: string; signedIn?: unknown } | null;
      };
      expect(job, 'there should be a scan to run').not.toBeNull();
      claimed.push(job!);
      return job!;
    },
    heartbeat: (job, body = {}) => post(`/runs/${job.runId}/heartbeat`, body, job.lease),
    result: (job, body) => post(`/runs/${job.runId}/result`, body, job.lease),
    // One scan runs at a time in the whole database, so a failed test must not leave one behind.
    close: async () => {
      for (const job of claimed) {
        await post(`/runs/${job.runId}/result`, { reason: 'scanner_error' }, job.lease).catch(
          () => undefined,
        );
      }
      await kill();
    },
  };
}

function isoDay(offset: number): string {
  return new Date(Date.now() + offset * 86_400_000).toISOString().slice(0, 10);
}

/** A penetration test in progress, set up through the API with signed terms that allow scanning. */
export async function createSignedPenTest(
  page: Page,
  serverUrl: string,
  options: { readonly host: string; readonly kinds: readonly string[] },
): Promise<string> {
  const request: APIRequestContext = page.request;
  const call = async <T>(method: 'get' | 'post' | 'patch', route: string, data?: object) => {
    const res = await request[method](`${serverUrl}/api/v1${route}`, {
      headers: { Origin: serverUrl },
      ...(data ? { data } : {}),
    });
    expect(res.ok(), `${method} ${route}: ${await res.text()}`).toBe(true);
    return (await res.json()) as T;
  };

  const { auditee } = await call<{ auditee: { id: string } }>('post', '/auditees', {
    name: 'Halden Retail BV',
    isSelf: false,
    contacts: [{ name: 'Nora Visser', role: 'CISO', email: 'nora@halden.example' }],
  });
  const { target } = await call<{ target: { id: string } }>('post', '/targets', {
    auditeeId: auditee.id,
    name: 'Customer portal',
    type: 'WEBSITE',
    environment: 'staging',
    identifiers: { urls: [`https://${options.host}/`] },
  });
  const { templates } = await call<{
    templates: { key: string; versions: { id: string }[] }[];
  }>('get', '/templates');
  const { audit } = await call<{ audit: { id: string } }>('post', '/audits', {
    title: 'Customer portal penetration test',
    auditeeId: auditee.id,
    targetIds: [target.id],
    party: 'EXTERNAL',
    objectives: ['PENETRATION_SOCIAL_ENGINEERING'],
    partyDetails: {
      assessorFirm: 'Example Security Labs',
      accreditation: 'OTHER_ACCREDITED',
      engagementType: 'INDEPENDENT_PENTEST',
      independenceDeclaration: 'No conflicts of interest.',
      periodUnderReview: { start: isoDay(-10), end: isoDay(20) },
    },
    objectiveDetails: { PENETRATION_SOCIAL_ENGINEERING: { testApproach: 'BLACK_BOX' } },
    templateVersionIds: [templates.find((t) => t.key === 'owasp-wstg-4-2')!.versions[0]!.id],
    scope: {
      inScope: [options.host],
      outOfScope: ['The payment provider’s systems'],
      windowStart: isoDay(-5),
      windowEnd: isoDay(20),
    },
    authorization: { name: 'Nora Visser', role: 'CISO', date: isoDay(-6) },
    toolsUsed: [],
  });

  const document = Buffer.from(`%PDF-1.4\n% ${randomUUID()}\n%%EOF\n`);
  const sha256 = createHash('sha256').update(document).digest('hex');
  const presigned = await call<{
    uploadUrl: string;
    uploadToken: string;
    uploadHeaders: Record<string, string>;
  }>('post', '/evidence/presign', {
    auditId: audit.id,
    fileName: 'signed-rules-of-engagement.pdf',
    contentType: 'application/pdf',
    size: document.length,
    sha256,
    internalOnly: false,
  });
  const put = await fetch(presigned.uploadUrl, {
    method: 'PUT',
    headers: presigned.uploadHeaders,
    body: document,
  });
  expect(put.ok, 'the signed document should upload').toBe(true);
  const { evidence } = await call<{ evidence: { id: string } }>('post', '/evidence/confirm', {
    uploadToken: presigned.uploadToken,
  });

  await call('patch', `/audits/${audit.id}`, {
    objectiveDetails: {
      PENETRATION_SOCIAL_ENGINEERING: {
        rulesOfEngagement: {
          allowedTechniques: ['OWASP WSTG testing'],
          forbiddenTechniques: ['Denial of service', 'Password guessing'],
          testingWindows: 'Not during the monthly billing run.',
          stopConditions: 'Stop when the shop becomes slow, and call the emergency contact.',
          thirdPartyPermission: 'The hosting company agreed in writing on 3 December.',
          sourceIps: [SCAN_SOURCE_IP],
          emergencyStopContact: 'soc@halden.example',
          dataHandling: 'Destroy test logs within 14 days.',
          automatedScanning: { kinds: options.kinds, maxRequestsPerSecond: 10 },
          signedBy: 'Nora Visser, CISO',
          signedDate: isoDay(-6),
          documentEvidenceId: evidence.id,
        },
      },
    },
  });
  await call('post', `/audits/${audit.id}/transition`, { status: 'IN_PROGRESS' });
  return audit.id;
}
