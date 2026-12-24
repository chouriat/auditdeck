import {
  constants,
  createCipheriv,
  generateKeyPairSync,
  publicEncrypt,
  randomBytes,
} from 'node:crypto';

import { sealedScanHeaderContext, type ScanJob } from '@auditdeck/core';

import { makeJob } from './job.js';

export const { publicKey, privateKey } = generateKeyPairSync('rsa', { modulusLength: 2048 });

/** A job behind a login, sealed the way AuditDeck does it (apps/web/src/server/scan-header.ts). */
export function makeSignedInJob(
  options: Omit<Parameters<typeof makeJob>[0], 'signedIn'> & {
    readonly headerName: string;
    readonly headerValue: string;
    readonly checkUrl: string;
    readonly checkText: string;
  },
): ScanJob {
  const { headerName, headerValue, checkUrl, checkText, ...rest } = options;
  const empty = { wrappedKey: '', iv: '', tag: '', ciphertext: '' };
  const job = makeJob({
    ...rest,
    signedIn: { headerName, checkUrl, checkText, sealedHeader: empty },
  });
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(
    Buffer.from(sealedScanHeaderContext({ runId: job.runId, headerName, hosts: job.plan.hosts })),
  );
  const ciphertext = Buffer.concat([cipher.update(headerValue, 'utf8'), cipher.final()]);
  const wrappedKey = publicEncrypt(
    { key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    key,
  );
  return {
    ...job,
    signedIn: {
      ...job.signedIn!,
      sealedHeader: {
        wrappedKey: wrappedKey.toString('base64'),
        iv: iv.toString('base64'),
        tag: cipher.getAuthTag().toString('base64'),
        ciphertext: ciphertext.toString('base64'),
      },
    },
  };
}
