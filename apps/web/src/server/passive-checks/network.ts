import 'server-only';

import { lookup as dnsLookup } from 'node:dns/promises';
import http from 'node:http';
import https from 'node:https';
import tls from 'node:tls';

import {
  classifyIpAddress,
  isHostInScope,
  PASSIVE_CHECK_EXPOSED_FILE_PATHS,
  PASSIVE_CHECK_LIMITS,
  type PassiveCheckExposedFilePath,
  type PassiveCheckScope,
  type PassiveHomePageObservation,
  type PassiveHostObservation,
  type PassiveHttpResponse,
  type PassiveNetworkError,
  type PassiveProbe,
  type PassiveTlsObservation,
} from '@auditdeck/core';

/**
 * Network side of the passive checks (FR-80, SPEC §7.3). Every request:
 * - resolves DNS first and refuses the host if any address is private, loopback, link-local,
 *   metadata or otherwise non-public (IPv4 and IPv6);
 * - connects to the vetted address itself (no second lookup, so DNS rebinding cannot swap it);
 * - sends one GET with no credentials, waits at most 10 s and reads at most 1 MB;
 * - follows redirects only on the HTTPS home page, at most 3, each re-checked against the
 *   audit scope and the IP guard.
 */

const USER_AGENT = 'AuditDeck-PassiveCheck/1.0 (authorized security audit)';
const BODY_PREFIX_BYTES = 2048;

export type ResolveHost = (host: string) => Promise<readonly { address: string; family: number }[]>;

export interface GuardedAddress {
  readonly address: string;
  readonly family: 4 | 6;
}

export class PassiveCheckRefusedError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'PassiveCheckRefusedError';
  }
}

const defaultResolve: ResolveHost = (host) => dnsLookup(host, { all: true, verbatim: true });

/** Resolves `host` and returns an address only when every answer is public. */
export async function resolvePublicAddress(
  host: string,
  resolve: ResolveHost = defaultResolve,
): Promise<GuardedAddress> {
  let answers: readonly { address: string; family: number }[];
  try {
    answers = await resolve(host);
  } catch {
    throw new PassiveCheckRefusedError(`DNS lookup for ${host} failed`);
  }
  if (answers.length === 0) {
    throw new PassiveCheckRefusedError(`${host} has no DNS records`);
  }
  for (const answer of answers) {
    const verdict = classifyIpAddress(answer.address);
    if (!verdict.allowed) {
      throw new PassiveCheckRefusedError(`${host} resolves to a ${verdict.reason}`);
    }
  }
  const first = answers[0]!;
  const verdict = classifyIpAddress(first.address);
  return { address: first.address, family: verdict.allowed ? verdict.family : 4 };
}

function toNetworkError(err: unknown): PassiveNetworkError {
  if (err instanceof PassiveCheckRefusedError) {
    return { error: 'refused', message: err.message };
  }
  const code = (err as { code?: string } | null)?.code ?? '';
  if (code === 'ECONNREFUSED') {
    return { error: 'connection_refused', message: 'connection refused' };
  }
  if (code === 'ETIMEDOUT' || code === 'ABORT_ERR' || (err as Error)?.name === 'TimeoutError') {
    return {
      error: 'timeout',
      message: `timed out after ${PASSIVE_CHECK_LIMITS.timeoutMs / 1000} s`,
    };
  }
  if (code.startsWith('ERR_TLS') || code.startsWith('ERR_SSL') || /SSL|TLS/i.test(code)) {
    return { error: 'tls', message: 'TLS handshake failed' };
  }
  if (code === 'ENOTFOUND' || code === 'EAI_AGAIN') {
    return { error: 'dns', message: 'host not found' };
  }
  return { error: 'network', message: code ? `network error (${code})` : 'network error' };
}

function lowerCaseHeaders(raw: http.IncomingHttpHeaders): Record<string, string> {
  const out: Record<string, string> = {};
  for (const [name, value] of Object.entries(raw)) {
    if (name === 'set-cookie' || value === undefined) {
      continue;
    }
    out[name.toLowerCase()] = (Array.isArray(value) ? value.join(', ') : value).slice(0, 4096);
  }
  return out;
}

export interface GuardedRequestOptions {
  readonly url: URL;
  readonly address: GuardedAddress;
}

/** One GET to the vetted address. Never sends cookies or credentials. */
export function guardedGet({ url, address }: GuardedRequestOptions): Promise<PassiveHttpResponse> {
  return new Promise((resolve, reject) => {
    const isHttps = url.protocol === 'https:';
    const port = isHttps ? 443 : 80;
    const transport = isHttps ? https : http;
    const request = transport.request(
      {
        host: address.address,
        family: address.family,
        port,
        method: 'GET',
        path: `${url.pathname}${url.search}`,
        headers: {
          Host: url.hostname,
          'User-Agent': USER_AGENT,
          Accept: '*/*',
          Connection: 'close',
        },
        agent: false,
        ...(isHttps
          ? {
              servername: url.hostname,
              // Certificate trust is reported by the TLS check; header checks still need the page.
              rejectUnauthorized: false,
            }
          : {}),
        signal: AbortSignal.timeout(PASSIVE_CHECK_LIMITS.timeoutMs),
      },
      (response) => {
        const chunks: Buffer[] = [];
        let bytes = 0;
        let truncated = false;
        response.on('data', (chunk: Buffer) => {
          if (truncated) {
            return;
          }
          bytes += chunk.length;
          if (bytes > PASSIVE_CHECK_LIMITS.maxResponseBytes) {
            truncated = true;
            const keep = chunk.length - (bytes - PASSIVE_CHECK_LIMITS.maxResponseBytes);
            chunks.push(chunk.subarray(0, Math.max(0, keep)));
            bytes = PASSIVE_CHECK_LIMITS.maxResponseBytes;
            response.destroy();
            finish();
            return;
          }
          chunks.push(chunk);
        });
        let finished = false;
        const finish = () => {
          if (finished) {
            return;
          }
          finished = true;
          const body = Buffer.concat(chunks);
          const rawCookies = response.headers['set-cookie'] ?? [];
          resolve({
            url: url.toString(),
            status: response.statusCode ?? 0,
            headers: lowerCaseHeaders(response.headers),
            setCookies: rawCookies.slice(0, 50),
            bodyPrefix: body.subarray(0, BODY_PREFIX_BYTES).toString('utf8'),
            bodyBytes: body.length,
            truncated,
          });
        };
        response.on('end', finish);
        response.on('error', (err) => (finished ? undefined : reject(err)));
      },
    );
    request.on('error', reject);
    request.end();
  });
}

/** TLS handshake details: protocol, trust and certificate dates. */
export function inspectTls(host: string, address: GuardedAddress): Promise<PassiveTlsObservation> {
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: address.address,
      port: 443,
      servername: host,
      rejectUnauthorized: false,
    });
    const timer = setTimeout(() => {
      socket.destroy();
      const err = new Error('timeout') as Error & { code: string };
      err.code = 'ETIMEDOUT';
      reject(err);
    }, PASSIVE_CHECK_LIMITS.timeoutMs);
    socket.once('secureConnect', () => {
      clearTimeout(timer);
      const cert = socket.getPeerCertificate();
      const identityError =
        socket.authorized && cert && Object.keys(cert).length > 0
          ? tls.checkServerIdentity(host, cert)
          : undefined;
      const authorizationError = socket.authorizationError
        ? String(socket.authorizationError)
        : identityError
          ? 'ERR_TLS_CERT_ALTNAME_INVALID'
          : null;
      const asDate = (value: string | undefined) =>
        value && Number.isFinite(Date.parse(value)) ? new Date(value).toISOString() : null;
      resolve({
        protocol: socket.getProtocol(),
        authorized: socket.authorized && !identityError,
        authorizationError,
        validFrom: asDate(cert?.valid_from),
        validTo: asDate(cert?.valid_to),
        subject: typeof cert?.subject?.CN === 'string' ? cert.subject.CN : null,
        issuer:
          typeof cert?.issuer?.O === 'string'
            ? cert.issuer.O
            : typeof cert?.issuer?.CN === 'string'
              ? cert.issuer.CN
              : null,
      });
      socket.end();
    });
    socket.once('error', (err) => {
      clearTimeout(timer);
      reject(err);
    });
  });
}

async function probe<T>(fn: () => Promise<T>): Promise<PassiveProbe<T>> {
  try {
    return { ok: true, value: await fn() };
  } catch (err) {
    return { ok: false, ...toNetworkError(err) };
  }
}

export interface PassiveCheckNetwork {
  observeHost(host: string, scope: PassiveCheckScope): Promise<PassiveHostObservation>;
}

export function createPassiveCheckNetwork(options?: {
  readonly resolve?: ResolveHost;
  readonly get?: typeof guardedGet;
  readonly tlsInspect?: typeof inspectTls;
}): PassiveCheckNetwork {
  const resolve = options?.resolve ?? defaultResolve;
  const get = options?.get ?? guardedGet;
  const tlsInspect = options?.tlsInspect ?? inspectTls;

  async function homePage(
    host: string,
    address: GuardedAddress,
    scope: PassiveCheckScope,
  ): Promise<PassiveHomePageObservation> {
    let url = new URL(`https://${host}/`);
    let currentAddress = address;
    const chain: string[] = [url.toString()];
    for (let hop = 0; ; hop += 1) {
      const response = await get({ url, address: currentAddress });
      const location = response.headers['location'];
      if (![301, 302, 303, 307, 308].includes(response.status) || !location) {
        return { response, chain, redirectStopped: null };
      }
      if (hop >= PASSIVE_CHECK_LIMITS.maxRedirects) {
        return { response, chain, redirectStopped: 'redirect limit reached' };
      }
      let next: URL;
      try {
        next = new URL(location, url);
      } catch {
        return { response, chain, redirectStopped: 'invalid redirect location' };
      }
      if (next.protocol !== 'https:' && next.protocol !== 'http:') {
        return { response, chain, redirectStopped: `redirect to ${next.protocol} not followed` };
      }
      if (next.port !== '') {
        return { response, chain, redirectStopped: 'redirect to a non-default port not followed' };
      }
      if (!isHostInScope(next.hostname, scope)) {
        return {
          response,
          chain,
          redirectStopped: `redirect to ${next.hostname}, which is not in scope`,
        };
      }
      try {
        currentAddress =
          next.hostname === url.hostname
            ? currentAddress
            : await resolvePublicAddress(next.hostname, resolve);
      } catch (err) {
        return {
          response,
          chain,
          redirectStopped: err instanceof Error ? err.message : 'redirect refused',
        };
      }
      url = next;
      chain.push(url.toString());
    }
  }

  return {
    async observeHost(host, scope) {
      if (!isHostInScope(host, scope)) {
        throw new PassiveCheckRefusedError(`${host} is not in the audit scope`);
      }
      const address = await resolvePublicAddress(host, resolve);
      const fileProbes = await Promise.all(
        PASSIVE_CHECK_EXPOSED_FILE_PATHS.map(
          async (path) =>
            [
              path,
              await probe(() => get({ url: new URL(`https://${host}${path}`), address })),
            ] as const,
        ),
      );
      const [tlsProbe, httpRedirect, home, securityTxt] = await Promise.all([
        probe(() => tlsInspect(host, address)),
        probe(() => get({ url: new URL(`http://${host}/`), address })),
        probe(() => homePage(host, address, scope)),
        probe(() => get({ url: new URL(`https://${host}/.well-known/security.txt`), address })),
      ]);
      return {
        host,
        address: address.address,
        tls: tlsProbe,
        httpRedirect,
        homePage: home,
        securityTxt,
        exposedFiles: Object.fromEntries(fileProbes) as Record<
          PassiveCheckExposedFilePath,
          PassiveProbe<PassiveHttpResponse>
        >,
      };
    },
  };
}

let networkOverride: PassiveCheckNetwork | null = null;

export function getPassiveCheckNetwork(): PassiveCheckNetwork {
  return networkOverride ?? createPassiveCheckNetwork();
}

export function setPassiveCheckNetworkForTesting(network: PassiveCheckNetwork | null): void {
  networkOverride = network;
}
