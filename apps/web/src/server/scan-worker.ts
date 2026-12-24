import 'server-only';

import { createHash, timingSafeEqual } from 'node:crypto';

import { NotFoundError } from '@auditdeck/db';

import { env } from '../env';
import { BadRequestError, UnauthorizedError } from './errors';

function digest(value: string): Buffer {
  return createHash('sha256').update(value, 'utf8').digest();
}

/**
 * Lets only the scan server through (FR-121). Without `SCAN_WORKER_TOKEN` the routes do not exist.
 * Comparing digests keeps the comparison time independent of the token and its length.
 */
export function requireScanWorker(request: Request): void {
  const expected = env.SCAN_WORKER_TOKEN;
  if (expected === undefined) {
    throw new NotFoundError('Not found');
  }
  const given = /^Bearer (\S+)$/.exec(request.headers.get('authorization') ?? '')?.[1] ?? '';
  if (!timingSafeEqual(digest(given), digest(expected))) {
    throw new UnauthorizedError();
  }
}

/** Reads a JSON body and stops as soon as it is larger than `maxBytes`. */
export async function readLimitedJson(
  request: Request,
  maxBytes: number,
): Promise<{ readonly tooLarge: true } | { readonly tooLarge: false; readonly value: unknown }> {
  const reader = request.body?.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  while (reader) {
    const { done, value } = (await reader.read()) as ReadableStreamReadResult<Uint8Array>;
    if (done) {
      break;
    }
    size += value.byteLength;
    if (size > maxBytes) {
      await reader.cancel();
      return { tooLarge: true };
    }
    chunks.push(value);
  }
  try {
    return { tooLarge: false, value: JSON.parse(Buffer.concat(chunks).toString('utf8')) };
  } catch {
    throw new BadRequestError('Request body must be valid JSON');
  }
}
