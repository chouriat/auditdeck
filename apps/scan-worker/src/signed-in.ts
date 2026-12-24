import {
  constants,
  createDecipheriv,
  createPrivateKey,
  privateDecrypt,
  type KeyObject,
} from 'node:crypto';

import {
  isUrlInScanPlan,
  scanKeyToPem,
  sealedScanHeaderContext,
  type ScanJob,
} from '@auditdeck/core';

import { getFromSite } from './site-check.js';

/** The request header of a test account, only ever kept in memory and in the run's plan file. */
export interface SignedInHeader {
  readonly name: string;
  readonly value: string;
  /** The only scheme, host and port that may receive it. */
  readonly origin: string;
}

export class SealedHeaderError extends Error {
  public constructor(message: string) {
    super(message);
    this.name = 'SealedHeaderError';
  }
}

/** Throws without repeating any part of the key. */
export function readPrivateKey(value: string): KeyObject {
  let key: KeyObject;
  try {
    key = createPrivateKey(scanKeyToPem(value, 'PRIVATE KEY'));
  } catch {
    throw new SealedHeaderError('Not a private key');
  }
  if (key.asymmetricKeyType !== 'rsa' || (key.asymmetricKeyDetails?.modulusLength ?? 0) < 2048) {
    throw new SealedHeaderError('Not an RSA key of at least 2048 bits');
  }
  return key;
}

/** Opens the header that AuditDeck sealed for this run (FR-126). Null for a scan without login. */
export function openSignedInHeader(
  job: ScanJob,
  privateKey: KeyObject | null | undefined,
): SignedInHeader | null {
  if (!job.signedIn) {
    return null;
  }
  const { headerName, checkUrl, sealedHeader } = job.signedIn;
  if (!privateKey) {
    throw new SealedHeaderError('No private key is set');
  }
  if (!isUrlInScanPlan(checkUrl, job.plan.hosts)) {
    throw new SealedHeaderError('The page to check is not approved');
  }
  try {
    const key = privateDecrypt(
      { key: privateKey, padding: constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
      Buffer.from(sealedHeader.wrappedKey, 'base64'),
    );
    const decipher = createDecipheriv('aes-256-gcm', key, Buffer.from(sealedHeader.iv, 'base64'), {
      authTagLength: 16,
    });
    decipher.setAAD(
      Buffer.from(
        sealedScanHeaderContext({ runId: job.runId, headerName, hosts: job.plan.hosts }),
        'utf8',
      ),
    );
    decipher.setAuthTag(Buffer.from(sealedHeader.tag, 'base64'));
    const value = Buffer.concat([
      decipher.update(Buffer.from(sealedHeader.ciphertext, 'base64')),
      decipher.final(),
    ]).toString('utf8');
    // Checked again here: a line break would let the value add headers of its own.
    if (!/^[\x20-\x7e]{1,8000}$/.test(value)) {
      throw new SealedHeaderError('Not a header value');
    }
    return { name: headerName, value, origin: new URL(checkUrl).origin };
  } catch {
    throw new SealedHeaderError('The header could not be opened');
  }
}

export type SignInState = 'signed_in' | 'signed_out' | 'unknown';

/** Opens the agreed page once with the header and looks for the agreed text. */
export async function checkSignIn(options: {
  readonly job: ScanJob;
  readonly header: SignedInHeader;
  readonly address: string;
}): Promise<SignInState> {
  const { job, header, address } = options;
  if (!job.signedIn) {
    return 'unknown';
  }
  try {
    const answer = await getFromSite({
      url: job.signedIn.checkUrl,
      address,
      runId: job.runId,
      headers: { [header.name]: header.value },
      readBytes: 2_000_000,
    });
    if (answer.body.includes(job.signedIn.checkText)) {
      return 'signed_in';
    }
    // A busy or failing site says nothing about the account.
    return answer.status === 429 || answer.status >= 500 ? 'unknown' : 'signed_out';
  } catch {
    return 'unknown';
  }
}

// ---------------------------------------------------------------- redaction

export const REDACTED = '[redacted]';

/** Shorter values, such as `en` or `true`, occur everywhere and are only removed with their name. */
const MIN_SECRET_LENGTH = 6;

interface Secret {
  readonly name?: string;
  readonly value: string;
}

function decoded(value: string): string {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

function secretsIn(headerValue: string): readonly Secret[] {
  const secrets: Secret[] = [{ value: headerValue }];
  for (const part of headerValue.split(/[;,]\s*/)) {
    // `Bearer <token>` and `Basic <user and password>`. The scheme itself is not a secret.
    const words = part.trim().split(/\s+/);
    const hasScheme = words.length > 1 && !words[0]!.includes('=');
    for (const piece of [part.trim(), ...words.slice(hasScheme ? 1 : 0)]) {
      // The `=` at the end of a token is not a name and a value.
      const pair = /^([^=\s"]+)=([^=].*)$/.exec(piece);
      if (pair) {
        secrets.push({ name: pair[1]!, value: pair[2]!.replace(/^"(.*)"$/, '$1') });
      } else {
        secrets.push({ value: piece });
      }
    }
    if (/^basic$/i.test(words[0]!) && words[1]) {
      const credentials = Buffer.from(words[1], 'base64').toString('utf8');
      secrets.push({ value: credentials });
      secrets.push({ value: credentials.slice(credentials.indexOf(':') + 1) });
    }
  }
  return [
    ...secrets,
    ...secrets.map((secret) => ({ ...secret, value: decoded(secret.value) })),
    // A tool can quote one part of a token.
    ...secrets.flatMap(({ value }) =>
      value
        .split('.')
        .filter((piece) => piece.length >= 16)
        .map((piece) => ({ value: piece })),
    ),
  ];
}

const HTML_NAMES: Readonly<Record<string, string>> = {
  '"': '&quot;',
  '&': '&amp;',
  "'": '&apos;',
  '<': '&lt;',
  '>': '&gt;',
};

const literal = (text: string) =>
  [...text]
    .map((char) => (/[A-Za-z0-9]/.test(char) ? char : `\\u{${char.codePointAt(0)!.toString(16)}}`))
    .join('');

/** One character as text, URL-encoded (also twice), in HTML and in JSON. */
function anySpelling(char: string): string {
  if (/^[A-Za-z0-9]$/.test(char)) {
    return char;
  }
  const code = char.codePointAt(0)!;
  const hex = code.toString(16).padStart(2, '0');
  const anyCase = [...hex].map((c) => (/[a-f]/.test(c) ? `[${c}${c.toUpperCase()}]` : c)).join('');
  const spellings = [
    ...(char === '\\' ? ['\\\\\\\\'] : []),
    ...(char === '"' || char === '/' ? [`\\\\${literal(char)}`] : []),
    ...(HTML_NAMES[char] ? [HTML_NAMES[char]] : []),
    ...(code < 128 ? [`%(?:25)*${anyCase}`] : [literal(encodeURIComponent(char))]),
    ...(char === ' ' ? ['\\+'] : []),
    `&#[xX]0*${anyCase};`,
    `&#0*${code};`,
    `\\\\u${'0'.repeat(Math.max(0, 4 - hex.length))}${anyCase}`,
    literal(char),
  ];
  return `(?:${spellings.join('|')})`;
}

const spelled = (text: string) => [...text].map(anySpelling).join('');

/** Removes the header value, and every token and cookie value inside it, from scanner output. */
export function redactHeaderValue(text: string, headerValue: string): string {
  const seen = new Set<string>();
  return [...secretsIn(headerValue)]
    .sort((a, b) => b.value.length - a.value.length)
    .reduce((current, { name, value }) => {
      const long = value.length >= MIN_SECRET_LENGTH;
      const key = long ? value : `${name}=${value}`;
      if (value === '' || (!long && !name) || seen.has(key)) {
        return current;
      }
      seen.add(key);
      return long
        ? current.replace(new RegExp(spelled(value), 'gu'), REDACTED)
        : current.replace(
            new RegExp(`(${spelled(`${name}=`)})${spelled(value)}(?![A-Za-z0-9])`, 'gu'),
            `$1${REDACTED}`,
          );
    }, text);
}
