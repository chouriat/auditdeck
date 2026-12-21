/**
 * SC-07: the app only talks to an https server. Plain http is accepted for a local development
 * server (localhost, 127.0.0.1, 10.0.2.2 for the Android emulator) in development builds only.
 */
const DEV_HOSTS = new Set(['localhost', '127.0.0.1', '10.0.2.2']);

export class ServerUrlError extends Error {}

export function resolveServerUrl(raw: string | undefined | null, isDevBuild: boolean): string {
  const value = (raw ?? '').trim();
  if (value.length === 0) {
    throw new ServerUrlError('No server URL is configured.');
  }
  let url: URL;
  try {
    url = new URL(value);
  } catch {
    throw new ServerUrlError('The server URL is not valid.');
  }
  if (url.username || url.password) {
    throw new ServerUrlError('The server URL must not contain credentials.');
  }
  const isHttps = url.protocol === 'https:';
  const isDevHttp = url.protocol === 'http:' && isDevBuild && DEV_HOSTS.has(url.hostname);
  if (!isHttps && !isDevHttp) {
    throw new ServerUrlError('The server URL must use https.');
  }
  return url.origin;
}
