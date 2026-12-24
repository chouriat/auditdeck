import { request as httpRequest } from 'node:http';
import { request as httpsRequest } from 'node:https';

import { SCAN_HEADER } from './tools/tool.js';

export interface SiteRequest {
  /** An approved URL. */
  readonly url: string;
  /** The checked address of its host. DNS is not asked again. */
  readonly address: string;
  readonly runId: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly timeoutMs?: number;
  /** Read this much of the body. By default the body is ignored. */
  readonly readBytes?: number;
}

export interface SiteAnswer {
  readonly status: number;
  readonly body: string;
}

/**
 * One GET to the pinned address. Redirects are not followed. The certificate is not checked: a test
 * site often has its own, and the answer is only used to see whether the site still works.
 */
export function getFromSite(options: SiteRequest): Promise<SiteAnswer> {
  const url = new URL(options.url);
  const secure = url.protocol === 'https:';
  const send = secure ? httpsRequest : httpRequest;
  return new Promise((resolve, reject) => {
    const request = send(
      {
        host: options.address,
        port: Number(url.port || (secure ? 443 : 80)),
        path: `${url.pathname}${url.search}`,
        method: 'GET',
        agent: false,
        headers: { ...options.headers, Host: url.host, [SCAN_HEADER]: options.runId },
        signal: AbortSignal.timeout(options.timeoutMs ?? 10_000),
        ...(secure ? { servername: url.hostname, rejectUnauthorized: false } : {}),
      },
      (response) => {
        const limit = options.readBytes ?? 0;
        const chunks: Buffer[] = [];
        let size = 0;
        const finish = () => {
          resolve({
            status: response.statusCode ?? 0,
            body: Buffer.concat(chunks).subarray(0, limit).toString('utf8'),
          });
          response.destroy();
        };
        if (limit === 0) {
          finish();
          return;
        }
        response.on('data', (chunk: Buffer) => {
          chunks.push(chunk);
          size += chunk.length;
          if (size >= limit) {
            finish();
          }
        });
        response.on('end', finish);
        response.on('error', reject);
      },
    );
    request.on('error', reject);
    request.end();
  });
}

/** A connection error, a timeout or a 5xx is a failure. A 403 or a 404 is a working site. */
export async function isSiteHealthy(options: SiteRequest): Promise<boolean> {
  try {
    const { status } = await getFromSite(options);
    return status > 0 && status < 500;
  } catch {
    return false;
  }
}
