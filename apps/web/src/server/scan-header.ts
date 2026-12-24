import 'server-only';

import {
  constants,
  createCipheriv,
  createPublicKey,
  publicEncrypt,
  randomBytes,
  type KeyObject,
} from 'node:crypto';

import { scanKeyToPem, type SealedScanHeader } from '@auditdeck/core';

import { env } from '../env';

/** Null when no usable key is set. Then nobody can scan behind a login. */
export function scanServerPublicKey(): KeyObject | null {
  const value = env.SCAN_WORKER_PUBLIC_KEY;
  if (value === undefined) {
    return null;
  }
  try {
    const key = createPublicKey(scanKeyToPem(value, 'PUBLIC KEY'));
    const isStrong = (key.asymmetricKeyDetails?.modulusLength ?? 0) >= 2048;
    return key.asymmetricKeyType === 'rsa' && isStrong ? key : null;
  } catch {
    return null;
  }
}

/**
 * Encrypts the header value for the scan server (FR-126). AuditDeck holds no key that opens it.
 * `context` ties it to one run (`sealedScanHeaderContext`).
 */
export function sealScanHeader(
  value: string,
  context: string,
  publicKey: KeyObject,
): SealedScanHeader {
  const key = randomBytes(32);
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key, iv);
  cipher.setAAD(Buffer.from(context, 'utf8'));
  const ciphertext = Buffer.concat([cipher.update(value, 'utf8'), cipher.final()]);
  const wrappedKey = publicEncrypt(
    { key: publicKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    key,
  );
  key.fill(0);
  return {
    wrappedKey: wrappedKey.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}
